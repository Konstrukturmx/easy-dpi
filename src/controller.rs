//! App state that outlives the window: config, engine, counters, log, startup task state,
//! background jobs (doctor, updater, system DNS) and their results.

use crossbeam_channel::{Receiver, Sender};
use easy_dpi::config::Config;
use easy_dpi::doctor::{self, Finding};
use easy_dpi::engine::{Engine, Stats};
use easy_dpi::netenv::{self, VpnState};
use easy_dpi::selftest::{self, HostReport, Verdict};
use easy_dpi::{driver_file, launcher, startup, sysdns, updater};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

/// Messages from the background doctor worker to the main thread.
enum DoctorMsg {
    Progress(String),
    Hosts(Vec<HostReport>),
    /// Apply this config and restart the engine (only the main thread owns the engine).
    ApplyAndRestart(Box<Config>),
    Finished { verdict: Verdict, poisoned: bool },
}

/// Updater state shared with its background thread.
#[derive(Default)]
pub struct UpdateState {
    pub status: Mutex<String>,
    pub busy: AtomicBool,
    /// A verified update sits next to the exe (version, tag).
    pub pending: Mutex<Option<(updater::Version, String)>>,
    /// Install `pending` now (automatic updates, or the user clicked Install).
    pub ready: AtomicBool,
    pub enabled: AtomicBool,
    /// Tag of the last installed update (see `updater::already_tried`).
    pub last_tag: Mutex<String>,
}

pub struct Controller {
    pub cfg: Config,
    pub engine: Option<Engine>,
    pub stats: Arc<Stats>,
    log_tx: Sender<String>,
    log_rx: Receiver<String>,
    pub logs: VecDeque<String>,
    pub error: Option<String>,
    /// Whether the Task Scheduler logon task exists.
    pub autostart: bool,
    pub quit: bool,
    // --- doctor / auto-fix ---
    doctor_rx: Option<Receiver<DoctorMsg>>,
    doctor_ack: Option<Sender<()>>,
    pub doctor_busy: bool,
    pub findings: Vec<Finding>,
    pub host_reports: Vec<HostReport>,
    // --- environment ---
    pub vpn: VpnState,
    pub installs: Vec<launcher::Install>,
    // --- updater ---
    pub update: Arc<UpdateState>,
    // --- system DNS (Cloudflare encrypted DNS button) ---
    dns_rx: Option<Receiver<(DnsJob, Result<String, String>)>>,
    pub dns_busy: bool,
    /// Last result line, `true` = success.
    pub dns_result: Option<(bool, String)>,
    /// One-line description of the active adapter's DNS.
    pub dns_state: Option<String>,
    pub dns_backup_exists: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DnsJob {
    Read,
    Apply,
    Restore,
}

impl Controller {
    pub fn new() -> Self {
        let (log_tx, log_rx) = start_logger();
        let (cfg, cfg_warning) = Config::load_checked();
        if let Some(w) = cfg_warning {
            let _ = log_tx.try_send(w);
        }
        // A previous run that was killed (crash, power loss) may have left its DNS pins behind;
        // the engine re-pins on Start, so start from a clean hosts file.
        match easy_dpi::engine::hostsfile::remove() {
            Ok(true) => {
                let _ = log_tx.try_send("removed DNS pins left in the hosts file by an earlier run".into());
            }
            Ok(false) => {}
            Err(e) => {
                let _ = log_tx.try_send(format!("could not check the hosts file: {e}"));
            }
        }
        let update = Arc::new(UpdateState::default());
        update.enabled.store(cfg.auto_update, Relaxed);
        update.last_tag.lock().clone_from(&cfg.last_update_tag);
        Self {
            cfg,
            engine: None,
            stats: Arc::new(Stats::default()),
            log_tx,
            log_rx,
            logs: VecDeque::new(),
            error: None,
            autostart: startup::is_enabled(),
            quit: false,
            doctor_rx: None,
            doctor_ack: None,
            doctor_busy: false,
            findings: Vec::new(),
            host_reports: Vec::new(),
            vpn: VpnState::default(),
            installs: launcher::detect(),
            update,
            dns_rx: None,
            dns_busy: false,
            dns_result: None,
            dns_state: None,
            dns_backup_exists: sysdns::load_backup().is_some(),
        }
    }

    pub fn running(&self) -> bool {
        self.engine.is_some()
    }

    pub fn log(&self, msg: impl Into<String>) {
        let _ = self.log_tx.try_send(msg.into());
    }

    pub fn start(&mut self) {
        if self.running() {
            return;
        }
        self.error = None;
        if let Err(e) = driver_file::ensure_next_to_exe() {
            self.log(format!("driver file: {e}"));
            self.error = Some(format!("Driver file: {e}"));
            return;
        }
        match Engine::start(self.cfg.clone(), self.stats.clone(), self.log_tx.clone()) {
            Ok(e) => {
                self.engine = Some(e);
                self.cfg.was_running = true;
                self.save();
                self.warn_about_vpn();
                if self.cfg.launch_target {
                    let tx = self.log_tx.clone();
                    launcher::launch_in_background(self.cfg.target_path.clone(), move |m| {
                        let _ = tx.try_send(m);
                    });
                }
            }
            Err(e) => {
                self.log(format!("start failed: {e}"));
                self.error = Some(e);
            }
        }
    }

    /// `remember`: record "stopped" so the next launch doesn't auto-start (false when quitting).
    pub fn stop(&mut self, remember: bool) {
        if let Some(e) = self.engine.take() {
            self.harvest(&e);
            e.stop();
        }
        if remember {
            self.cfg.was_running = false;
        }
        self.save();
    }

    /// Keeps the target host names the engine learned, so the DNS fix pins them next time.
    fn harvest(&mut self, e: &Engine) {
        let mut names = e.discovered_names();
        names.truncate(easy_dpi::engine::discovery::MAX_NAMES);
        if names != self.cfg.learned_hosts {
            self.cfg.learned_hosts = names;
        }
    }

    pub fn toggle(&mut self) {
        if self.running() { self.stop(true) } else { self.start() }
    }

    pub fn save(&self) {
        if let Err(e) = self.cfg.save() {
            self.log(format!("could not save settings: {e}"));
        }
    }

    pub fn set_autostart(&mut self, on: bool) {
        let r = if on { startup::enable() } else { startup::disable() };
        if let Err(e) = r {
            self.error = Some(e);
        }
        self.autostart = startup::is_enabled();
    }

    pub fn drain_logs(&mut self) {
        while let Ok(line) = self.log_rx.try_recv() {
            if self.logs.len() >= 1000 {
                self.logs.pop_front();
            }
            self.logs.push_back(line);
        }
    }

    fn restart_engine(&mut self) {
        if let Some(e) = self.engine.take() {
            self.harvest(&e);
            e.stop();
        }
        self.start();
    }

    fn warn_about_vpn(&mut self) {
        self.vpn = netenv::detect();
        if let Some(a) = self.vpn.full_tunnel() {
            self.log(format!("note: VPN \"{}\" ({}) carries internet traffic; easy-dpi isn't needed while it's connected", a.name, a.product));
        }
    }

    // ------------------------------------------------------------ target app

    pub fn refresh_installs(&mut self) {
        self.installs = launcher::detect();
    }

    pub fn launch_target_now(&self) {
        let tx = self.log_tx.clone();
        launcher::launch_in_background(self.cfg.target_path.clone(), move |m| {
            let _ = tx.try_send(m);
        });
    }

    /// Adds a discovered host name as an extra target (takes effect on the next Start).
    pub fn add_extra_domain(&mut self, name: &str) {
        if !self.cfg.extra_domains.iter().any(|d| d.eq_ignore_ascii_case(name)) {
            self.cfg.extra_domains.push(name.to_string());
            self.save();
        }
        if let Some(e) = &self.engine {
            e.forget_candidate(name);
        }
        self.log(format!("added {name} to the target domains (applies on the next Start)"));
    }

    // ------------------------------------------------------------ doctor

    /// Run the end-to-end test once and report, changing nothing.
    pub fn diagnose(&mut self) {
        self.spawn_doctor(false);
    }

    /// Test, and if the target is blocked, change only our own settings (DNS fix, then presets)
    /// and re-test until it works.
    pub fn auto_fix(&mut self) {
        self.spawn_doctor(true);
    }

    fn spawn_doctor(&mut self, fix: bool) {
        if self.doctor_busy {
            return;
        }
        self.error = None;
        self.findings.clear();
        if !self.running() {
            self.start();
        }
        if !self.running() {
            self.log("doctor: engine isn't running, can't test");
            return;
        }
        let resolvers = self.cfg.dns_server_addrs().unwrap_or_default();
        let base = self.cfg.clone();
        let stats = self.stats.clone();
        let tracking = self.tracking();
        let log = self.log_tx.clone();
        let (tx, rx) = crossbeam_channel::unbounded();
        let (ack_tx, ack_rx) = crossbeam_channel::bounded(1);
        self.doctor_rx = Some(rx);
        self.doctor_ack = Some(ack_tx);
        self.doctor_busy = true;
        self.log(if fix { "auto-fix started" } else { "diagnosis started" });
        let spawned = std::thread::Builder::new()
            .name("doctor".into())
            .spawn(move || doctor_worker(fix, base, resolvers, stats, tracking, tx, ack_rx, log));
        if let Err(e) = spawned {
            self.doctor_busy = false;
            self.doctor_rx = None;
            self.doctor_ack = None;
            self.error = Some(format!("could not start the diagnosis: {e}"));
        }
    }

    /// Called every GUI frame / main-loop turn: applies the background jobs' results.
    pub fn pump(&mut self) {
        self.pump_doctor();
        self.pump_dns();
    }

    fn pump_doctor(&mut self) {
        let Some(rx) = &self.doctor_rx else { return };
        let mut msgs = Vec::new();
        let mut gone = false;
        loop {
            match rx.try_recv() {
                Ok(m) => msgs.push(m),
                Err(crossbeam_channel::TryRecvError::Empty) => break,
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    gone = true;
                    break;
                }
            }
        }
        for m in msgs {
            match m {
                DoctorMsg::Progress(s) => self.log(s),
                DoctorMsg::Hosts(r) => self.host_reports = r,
                DoctorMsg::ApplyAndRestart(cfg) => {
                    // keep what the engine learned and the user's non-engine settings current
                    let learned = std::mem::take(&mut self.cfg.learned_hosts);
                    self.cfg = *cfg;
                    self.cfg.learned_hosts = learned;
                    self.save();
                    self.restart_engine();
                    if let Some(a) = &self.doctor_ack {
                        let _ = a.send(());
                    }
                }
                DoctorMsg::Finished { verdict, poisoned } => self.finish_doctor(verdict, poisoned),
            }
        }
        // the worker ended without reporting (it panicked): don't stay "busy" forever
        if gone && self.doctor_busy {
            self.log("doctor: the diagnosis stopped unexpectedly");
            self.doctor_rx = None;
            self.doctor_ack = None;
            self.doctor_busy = false;
        }
    }

    fn finish_doctor(&mut self, verdict: Verdict, poisoned: bool) {
        self.doctor_rx = None;
        self.doctor_ack = None;
        self.doctor_busy = false;
        self.vpn = netenv::detect();
        self.set_findings(verdict, poisoned);
    }

    fn set_findings(&mut self, verdict: Verdict, poisoned: bool) {
        let mut findings = self.vpn.findings();
        findings.extend(doctor::advise(&verdict, doctor::kaspersky_active(), doctor::conflicting_windivert()));
        if poisoned && !self.cfg.dns_fix {
            findings.insert(
                0,
                Finding {
                    severity: doctor::Severity::Problem,
                    title: "Target DNS is poisoned".into(),
                    detail: "Your system resolver points the target at a block-page address. Turn on the DNS fix so the \
                             app answers target lookups itself."
                        .into(),
                },
            );
        }
        findings.extend(doctor::host_findings(&self.host_reports));
        findings.extend(doctor::isolation_findings(
            &self.cfg,
            self.stats.matched_by_ip.load(Relaxed),
            self.stats.matched_other_app.load(Relaxed),
        ));
        self.log(match verdict {
            Verdict::Working => "doctor: the target is getting through".into(),
            _ => format!("doctor: {} finding(s); see Diagnostics", findings.len()),
        });
        self.findings = findings;
    }

    /// Synchronous auto-fix used by `--auto-fix` (unattended test). The GUI uses the threaded
    /// path; this does the same steps inline on the calling thread.
    pub fn auto_fix_blocking(&mut self) {
        if !self.running() {
            self.start();
        }
        std::thread::sleep(Duration::from_millis(400));
        let resolvers = self.cfg.dns_server_addrs().unwrap_or_default();
        let (probe, worked) = probe_now(&resolvers, &self.stats, self.probe_ctx());
        if is_fixed(&probe, worked, self.cfg.dns_fix) {
            self.log("auto-fix: already working");
            self.set_findings(Verdict::Working, false);
            return;
        }
        let first = selftest::verdict(&probe, worked);
        if first == Verdict::NoConnectivity {
            self.log("auto-fix: no internet connection at all; settings unchanged");
            self.set_findings(first, false);
            return;
        }
        self.host_reports = selftest::probe_hosts(&resolvers);
        let block = selftest::dominant_block(&self.host_reports);
        self.log(format!("auto-fix: endpoints mostly {}", block.map_or("reachable", |b| b.describe())));
        let original = self.cfg.clone();
        let mut last = (first, probe.system_dns_poisoned());
        for remedy in doctor::remedy_plan_for(&self.cfg, block) {
            if !remedy.apply(&mut self.cfg) {
                continue;
            }
            self.log(format!("auto-fix: {}", remedy.describe()));
            self.save();
            self.restart_engine();
            std::thread::sleep(Duration::from_millis(600));
            let (probe, worked) = probe_now(&resolvers, &self.stats, self.probe_ctx());
            last = (selftest::verdict(&probe, worked), probe.system_dns_poisoned());
            if is_fixed(&probe, worked, self.cfg.dns_fix) {
                self.log("auto-fix: the target is getting through now");
                self.set_findings(Verdict::Working, false);
                return;
            }
        }
        self.log("auto-fix: no preset worked; previous settings restored");
        let learned = std::mem::take(&mut self.cfg.learned_hosts);
        self.cfg = original;
        self.cfg.learned_hosts = learned;
        self.save();
        self.restart_engine();
        self.set_findings(last.0, last.1);
    }

    fn tracking(&self) -> bool {
        self.engine.as_ref().is_some_and(Engine::tracking_processes)
    }

    fn probe_ctx(&self) -> ProbeCtx {
        ProbeCtx { tracking: self.tracking(), dns_fix: self.cfg.dns_fix }
    }

    /// Synchronous one-shot test used by `--self-test`: logs the verdict, every endpoint and findings.
    pub fn self_test_now(&mut self) {
        std::thread::sleep(Duration::from_millis(800));
        let resolvers = self.cfg.dns_server_addrs().unwrap_or_default();
        let (probe, worked) = probe_now(&resolvers, &self.stats, self.probe_ctx());
        let v = selftest::verdict(&probe, worked);
        self.log(format!(
            "self-test: target={:?} control={:?} dns_poisoned={} our_desync_worked={} verdict={:?}",
            probe.target,
            probe.control,
            probe.system_dns_poisoned(),
            worked,
            v
        ));
        self.host_reports = selftest::probe_hosts(&resolvers);
        for r in &self.host_reports {
            self.log(format!(
                "  endpoint {:<22} {:<28} system {:?} -> {:?}, trusted {:?} -> {:?}",
                r.host,
                r.block.describe(),
                r.system_ip,
                r.system,
                r.trusted_ip,
                r.trusted
            ));
        }
        self.vpn = netenv::detect();
        self.set_findings(v, probe.system_dns_poisoned());
        for f in &self.findings {
            self.log(format!("  [{:?}] {} — {}", f.severity, f.title, f.detail.replace('\n', " ")));
        }
    }

    pub fn open_kaspersky(&mut self) {
        #[cfg(windows)]
        if let Err(e) = doctor::open_kaspersky() {
            self.error = Some(e);
        }
    }

    // ------------------------------------------------------------ system DNS button

    /// Reads the active adapter's DNS settings (read-only) for the status line.
    pub fn refresh_dns_state(&mut self) {
        self.spawn_dns(DnsJob::Read);
    }

    /// Switches the active adapter to Cloudflare encrypted DNS (only on the user's click).
    pub fn apply_cloudflare_dns(&mut self) {
        self.spawn_dns(DnsJob::Apply);
    }

    pub fn restore_dns(&mut self) {
        self.spawn_dns(DnsJob::Restore);
    }

    fn spawn_dns(&mut self, job: DnsJob) {
        if self.dns_busy {
            return;
        }
        let (tx, rx) = crossbeam_channel::bounded(1);
        self.dns_rx = Some(rx);
        self.dns_busy = true;
        if job != DnsJob::Read {
            self.dns_result = None;
            self.log(if job == DnsJob::Apply { "system DNS: applying Cloudflare encrypted DNS" } else { "system DNS: restoring" });
        }
        let r = std::thread::Builder::new().name("system-dns".into()).spawn(move || {
            let res = match job {
                DnsJob::Read => sysdns::snapshot().map(|s| describe_dns(&s)),
                DnsJob::Apply => sysdns::apply_cloudflare(),
                DnsJob::Restore => sysdns::restore(),
            };
            let _ = tx.send((job, res));
            crate::tray::wake();
        });
        if r.is_err() {
            self.dns_busy = false;
            self.dns_rx = None;
        }
    }

    fn pump_dns(&mut self) {
        let Some(rx) = &self.dns_rx else { return };
        let (job, res) = match rx.try_recv() {
            Ok(r) => r,
            Err(crossbeam_channel::TryRecvError::Empty) => return, // still running
            Err(crossbeam_channel::TryRecvError::Disconnected) => {
                self.dns_rx = None;
                self.dns_busy = false;
                return;
            }
        };
        self.dns_rx = None;
        self.dns_busy = false;
        match job {
            DnsJob::Read => self.dns_state = Some(res.unwrap_or_else(|e| format!("couldn't read the adapter: {e}"))),
            DnsJob::Apply | DnsJob::Restore => {
                match &res {
                    Ok(m) => self.log(format!("system DNS: {m}")),
                    Err(e) => self.log(format!("system DNS failed: {e}")),
                }
                self.dns_result = Some((res.is_ok(), res.unwrap_or_else(|e| e)));
                self.dns_backup_exists = sysdns::load_backup().is_some();
                self.spawn_dns(DnsJob::Read);
            }
        }
    }

    // ------------------------------------------------------------ updater

    /// Starts the periodic background update check (first one ~45 s after launch).
    pub fn start_updater(&self) {
        let st = self.update.clone();
        let log = self.log_tx.clone();
        let _ = std::thread::Builder::new().name("updater".into()).spawn(move || {
            std::thread::sleep(Duration::from_secs(45));
            loop {
                if st.enabled.load(Relaxed) && st.pending.lock().is_none() {
                    run_update_check(&st, &log, true);
                }
                if st.pending.lock().is_some() {
                    return; // installed (or waiting to be) — nothing more to check this session
                }
                std::thread::sleep(updater::CHECK_INTERVAL);
            }
        });
    }

    /// "Check now" from the window: installs only when automatic updates are on; otherwise a
    /// found update waits for the user's "Install now".
    pub fn check_update_now(&self) {
        let st = self.update.clone();
        let log = self.log_tx.clone();
        let install = self.cfg.auto_update;
        let _ = std::thread::Builder::new().name("update-check".into()).spawn(move || run_update_check(&st, &log, install));
    }

    /// "Install now" for an update found while automatic updates are off.
    pub fn install_pending_update(&self) {
        if self.update.pending.lock().is_some() {
            self.update.ready.store(true, Relaxed);
        }
    }

    pub fn set_auto_update(&mut self, on: bool) {
        self.cfg.auto_update = on;
        self.update.enabled.store(on, Relaxed);
        self.save();
    }

    /// A verified update is waiting and nothing important is in progress.
    pub fn update_due(&self) -> bool {
        self.update.ready.load(Relaxed) && !self.doctor_busy && !self.dns_busy
    }

    /// Swaps the verified update in and restarts into it. On success `quit` is set.
    pub fn install_update(&mut self) {
        self.update.ready.store(false, Relaxed);
        let Some((version, tag)) = self.update.pending.lock().take() else { return };
        let paths = match updater::Paths::current() {
            Ok(p) => p,
            Err(e) => return self.log(format!("update: {e}")),
        };
        self.log(format!("update: installing {version} ({tag})"));
        // Remember the tag first: if this release's exe turns out older than its tag, the new
        // process won't download and install it again in a loop.
        let previous_tag = self.cfg.last_update_tag.clone();
        if !tag.is_empty() {
            self.cfg.last_update_tag = tag;
        }
        let was_running = self.running();
        self.stop(false); // keeps `was_running` and saves, so the new version restores the engine
        if let Err(e) = updater::swap(&paths) {
            self.log(format!("update: {e}; staying on {}", updater::Version::current()));
            *self.update.status.lock() = format!("Install failed: {e}");
            self.cfg.last_update_tag = previous_tag;
            self.save();
            if was_running {
                self.start();
            }
            return;
        }
        let mut args = vec!["--after-update".to_string(), startup::MINIMIZED_ARG.to_string()];
        if was_running {
            args.push("--start".into());
        }
        match std::process::Command::new(&paths.exe).args(&args).spawn() {
            Ok(_) => {
                self.log("update: installed; restarting into the new version");
                self.quit = true;
            }
            Err(e) => {
                // roll back so the next launch still works
                let _ = std::fs::rename(&paths.exe, &paths.new);
                let _ = std::fs::rename(&paths.old, &paths.exe);
                self.cfg.last_update_tag = previous_tag;
                self.save();
                self.log(format!("update: could not start the new version ({e}); rolled back"));
                if was_running {
                    self.start();
                }
            }
        }
    }

    /// Debug builds only (`--update-from-file <exe>`): stages a local signed exe as if it had
    /// been downloaded, so the swap + restart + single-instance handoff can be tested end to end.
    /// The signature check is the same one the real updater uses.
    #[cfg(debug_assertions)]
    pub fn stage_local_update(&mut self, file: &std::path::Path) {
        let staged = updater::Paths::current().and_then(|p| {
            std::fs::copy(file, &p.new).map_err(|e| format!("cannot stage {}: {e}", file.display()))?;
            updater::verify_signer(&p.new).inspect_err(|_| {
                let _ = std::fs::remove_file(&p.new);
            })
        });
        match staged {
            Ok(thumb) => {
                self.log(format!("update test: staged {} (signer {thumb})", file.display()));
                *self.update.pending.lock() = Some((updater::Version(99, 0, 0), String::new()));
                self.update.ready.store(true, Relaxed);
                crate::tray::wake();
            }
            Err(e) => self.log(format!("update test: rejected: {e}")),
        }
    }

    /// `--verify-startup`: creates, checks and removes the logon task, then restores the
    /// original state (verifies "the option adds and removes the task cleanly").
    pub fn verify_startup_task(&mut self) {
        let before = startup::is_enabled();
        let created = startup::enable();
        let present = startup::is_enabled();
        let removed = startup::disable();
        let gone = !startup::is_enabled();
        self.log(format!(
            "startup task test: before={before} create={created:?} present_after_create={present} remove={removed:?} gone_after_remove={gone}"
        ));
        if before {
            let _ = startup::enable();
        }
        self.autostart = startup::is_enabled();
    }

    /// `--check-update`: checks, downloads and verifies synchronously, logging the outcome,
    /// but never installs (used to test the update path).
    pub fn check_update_blocking(&self) {
        let log = |s: String| self.log(s);
        let last = self.cfg.last_update_tag.clone();
        match updater::Paths::current().and_then(|p| updater::prepare(&p, &last, &log).map(|v| (p, v))) {
            Ok((p, Some((v, _)))) => {
                self.log(format!("update check: {v} downloaded and verified (not installed in check mode)"));
                let _ = std::fs::remove_file(p.new);
            }
            Ok((_, None)) => self.log("update check: up to date"),
            Err(e) => self.log(format!("update check: {e}")),
        }
    }
}

fn run_update_check(st: &UpdateState, log: &Sender<String>, install: bool) {
    if st.busy.swap(true, Relaxed) {
        return;
    }
    let say = |s: String| {
        let _ = log.try_send(s);
    };
    *st.status.lock() = "Checking GitHub…".into();
    let last = st.last_tag.lock().clone();
    let outcome = updater::Paths::current().and_then(|p| updater::prepare(&p, &last, &say));
    let now = local_time();
    *st.status.lock() = match outcome {
        Ok(Some((v, tag))) => {
            *st.pending.lock() = Some((v, tag));
            if install {
                st.ready.store(true, Relaxed);
                crate::tray::wake();
                format!("Installing {v}…")
            } else {
                format!("{v} is downloaded and verified; click Install now")
            }
        }
        Ok(None) => format!("Up to date ({}), checked {now}", updater::Version::current()),
        Err(e) => {
            say(format!("update: {e}"));
            format!("Last check failed at {now}: {e}")
        }
    };
    st.busy.store(false, Relaxed);
}

/// `HH:MM` local time, for status lines.
fn local_time() -> String {
    #[cfg(windows)]
    {
        let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
        format!("{:02}:{:02}", t.wHour, t.wMinute)
    }
    #[cfg(not(windows))]
    String::new()
}

fn describe_dns(s: &sysdns::Snapshot) -> String {
    let fmt = |v: Vec<std::net::IpAddr>| if v.is_empty() { "automatic".to_string() } else { v.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ") };
    let enc = if s.is_cloudflare_doh() {
        "DoH On (automatic) for all four servers".to_string()
    } else if s.doh.is_empty() {
        "no DoH settings".into()
    } else {
        let others: Vec<String> =
            s.doh.iter().filter(|e| e.flags != sysdns::DOH_FLAGS_ON).map(|e| format!("{} flags={}", e.server, e.flags)).collect();
        format!("DoH On (automatic) for {} of {}; {}", s.doh_auto_count(), s.doh.len(), others.join(", "))
    };
    format!("{}: IPv4 {} · IPv6 {} · {}", s.alias, fmt(s.v4_servers()), fmt(s.v6_servers()), enc)
}

/// How a probe should be run against the current engine.
#[derive(Clone, Copy)]
struct ProbeCtx {
    /// The engine attributes connections to processes, so the probe's own handshakes are counted
    /// separately from the target app's (a busy target can't fake "our desync worked").
    tracking: bool,
    /// The DNS fix is on: wait for its first hosts-file round after a (re)start, or the probe
    /// would see the poisoned answer the fix is about to correct.
    dns_fix: bool,
}

/// Probes once: the probe sends a target ClientHello, so a matched+desynced delta here means
/// the engine's own part worked (and anything still blocking is downstream of us).
fn probe_now(resolvers: &[std::net::SocketAddr], stats: &Stats, ctx: ProbeCtx) -> (selftest::Probe, bool) {
    if ctx.dns_fix {
        let until = std::time::Instant::now() + Duration::from_secs(15);
        while stats.hosts_rounds.load(Relaxed) == 0 && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let own0 = stats.selftest_matched.load(Relaxed);
    let un0 = stats.unattributed.load(Relaxed);
    let m0 = stats.matched.load(Relaxed);
    let d0 = stats.desync_sent.load(Relaxed);
    let p = selftest::run(resolvers);
    let desynced = stats.desync_sent.load(Relaxed) > d0;
    let worked = if ctx.tracking {
        // the probe's own handshake was matched; if the tracker missed its connect event,
        // an unattributed match during the probe is the next best evidence
        let own = stats.selftest_matched.load(Relaxed) > own0;
        let unattributed = stats.unattributed.load(Relaxed) > un0;
        desynced && (own || unattributed)
    } else {
        stats.matched.load(Relaxed) > m0 && desynced
    };
    (p, worked)
}

/// Overall success: the target's handshake works AND the system isn't still being sent to a
/// poisoned DNS answer that the DNS fix would correct.
fn is_fixed(p: &selftest::Probe, worked: bool, dns_fix_on: bool) -> bool {
    selftest::verdict(p, worked) == Verdict::Working && !(p.system_dns_poisoned() && !dns_fix_on)
}

#[allow(clippy::too_many_arguments)]
fn doctor_worker(
    fix: bool,
    original: Config,
    resolvers: Vec<std::net::SocketAddr>,
    stats: Arc<Stats>,
    tracking: bool,
    tx: Sender<DoctorMsg>,
    ack_rx: Receiver<()>,
    log: Sender<String>,
) {
    // Every message also wakes the main thread: with the window closed it sleeps in GetMessage.
    let send = |m: DoctorMsg| {
        let ok = tx.send(m).is_ok();
        crate::tray::wake();
        ok
    };
    let p = |s: &str| {
        send(DoctorMsg::Progress(s.to_string()));
        let _ = log.try_send(format!("doctor: {s}"));
    };
    let finish = |verdict: Verdict, poisoned: bool| {
        send(DoctorMsg::Finished { verdict, poisoned });
    };
    // Asks the main thread (which owns the engine) to apply `c`; false if it didn't answer.
    let apply = |c: &Config| -> bool {
        send(DoctorMsg::ApplyAndRestart(Box::new(c.clone()))) && ack_rx.recv_timeout(Duration::from_secs(30)).is_ok()
    };
    let ctx = |c: &Config| ProbeCtx { tracking, dns_fix: c.dns_fix };

    std::thread::sleep(Duration::from_millis(400)); // let the engine warm up
    p("testing the target with the current settings");
    let (probe, worked) = probe_now(&resolvers, &stats, ctx(&original));
    p("checking each target endpoint");
    let hosts = selftest::probe_hosts(&resolvers);
    let block = selftest::dominant_block(&hosts);
    send(DoctorMsg::Hosts(hosts));
    let first = selftest::verdict(&probe, worked);
    if is_fixed(&probe, worked, original.dns_fix) || !fix {
        return finish(first, probe.system_dns_poisoned());
    }
    if first == Verdict::NoConnectivity {
        p("no internet connection at all; nothing for easy-dpi to fix, settings unchanged");
        return finish(first, false);
    }
    if let Some(b) = block {
        p(&format!("endpoints are mostly: {}; trying the presets that suit that first", b.describe()));
    }

    let mut cfg = original.clone();
    let mut last = (first, probe.system_dns_poisoned());
    for remedy in doctor::remedy_plan_for(&cfg, block) {
        if !remedy.apply(&mut cfg) {
            continue; // already in that state
        }
        p(&format!("trying: {}", remedy.describe()));
        if !apply(&cfg) {
            return finish(last.0, last.1); // main thread busy/gone: report what we know
        }
        std::thread::sleep(Duration::from_millis(600)); // engine restart settle
        let (probe, worked) = probe_now(&resolvers, &stats, ctx(&cfg));
        last = (selftest::verdict(&probe, worked), probe.system_dns_poisoned());
        if is_fixed(&probe, worked, cfg.dns_fix) {
            p("The target is getting through now");
            return finish(Verdict::Working, false);
        }
    }
    // Nothing worked: put the user's own settings back instead of leaving the last preset.
    p("no preset got the target through; your previous settings are restored; see the findings");
    apply(&original);
    finish(last.0, last.1);
}

/// Path of the log file (next to config.toml). Rewritten on every launch.
pub fn log_path() -> Option<std::path::PathBuf> {
    Config::path().and_then(|p| p.parent().map(|d| d.join("easy-dpi.log")))
}

/// Everything sent to the returned sender is written to the log file (capped at 5 MB)
/// and forwarded to the returned receiver for the window.
fn start_logger() -> (Sender<String>, Receiver<String>) {
    use std::io::Write;
    let (in_tx, in_rx) = crossbeam_channel::bounded::<String>(4096);
    let (out_tx, out_rx) = crossbeam_channel::bounded::<String>(4096);
    let mut file = log_path().and_then(|p| {
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        std::fs::File::create(p).ok().map(std::io::LineWriter::new)
    });
    std::thread::Builder::new()
        .name("logger".into())
        .spawn(move || {
            let mut written = 0usize;
            for line in in_rx {
                if let Some(f) = file.as_mut()
                    && written < 5 * 1024 * 1024
                {
                    written += line.len() + 1;
                    let _ = writeln!(f, "{line}");
                }
                let _ = out_tx.try_send(line);
            }
        })
        .expect("spawn logger");
    (in_tx, out_rx)
}
