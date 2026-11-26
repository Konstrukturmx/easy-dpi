//! App state that outlives the window: config, engine, counters, log, startup task state.

use crossbeam_channel::{Receiver, Sender};
use easy_dpi::config::Config;
use easy_dpi::doctor::{self, Finding};
use easy_dpi::engine::{Engine, Stats};
use easy_dpi::selftest::{self, Verdict};
use easy_dpi::{driver_file, launcher, startup};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

/// Messages from the background doctor worker to the main thread.
enum DoctorMsg {
    Progress(String),
    /// Apply this config and restart the engine (only the main thread owns the engine).
    ApplyAndRestart(Box<Config>),
    Finished { verdict: Verdict, poisoned: bool },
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
}

impl Controller {
    pub fn new() -> Self {
        let (log_tx, log_rx) = start_logger();
        Self {
            cfg: Config::load(),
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
            e.stop();
        }
        if remember {
            self.cfg.was_running = false;
            self.save();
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
            e.stop();
        }
        self.start();
    }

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
        let plan = if fix { doctor::remedy_plan(&base) } else { Vec::new() };
        let stats = self.stats.clone();
        let log = self.log_tx.clone();
        let (tx, rx) = crossbeam_channel::unbounded();
        let (ack_tx, ack_rx) = crossbeam_channel::bounded(1);
        self.doctor_rx = Some(rx);
        self.doctor_ack = Some(ack_tx);
        self.doctor_busy = true;
        self.log(if fix { "auto-fix started" } else { "diagnosis started" });
        std::thread::Builder::new()
            .name("doctor".into())
            .spawn(move || doctor_worker(fix, base, resolvers, plan, stats, tx, ack_rx, log))
            .expect("spawn doctor");
    }

    /// Called every GUI frame: applies the worker's requests on the main thread.
    pub fn pump_doctor(&mut self) {
        let msgs: Vec<DoctorMsg> = self.doctor_rx.as_ref().map(|rx| rx.try_iter().collect()).unwrap_or_default();
        for m in msgs {
            match m {
                DoctorMsg::Progress(s) => self.log(s),
                DoctorMsg::ApplyAndRestart(cfg) => {
                    self.cfg = *cfg;
                    self.save();
                    self.restart_engine();
                    if let Some(a) = &self.doctor_ack {
                        let _ = a.send(());
                    }
                }
                DoctorMsg::Finished { verdict, poisoned } => self.finish_doctor(verdict, poisoned),
            }
        }
    }

    fn finish_doctor(&mut self, verdict: Verdict, poisoned: bool) {
        self.doctor_rx = None;
        self.doctor_ack = None;
        self.doctor_busy = false;
        self.set_findings(verdict, poisoned);
    }

    fn set_findings(&mut self, verdict: Verdict, poisoned: bool) {
        let mut findings = doctor::advise(&verdict, doctor::kaspersky_active(), doctor::conflicting_windivert());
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
        let (probe, worked) = probe_now(&resolvers, &self.stats);
        if is_fixed(&probe, worked, self.cfg.dns_fix) {
            self.log("auto-fix: already working");
            self.set_findings(Verdict::Working, false);
            return;
        }
        let mut last = (selftest::verdict(&probe, worked), probe.system_dns_poisoned());
        for remedy in doctor::remedy_plan(&self.cfg) {
            if !remedy.apply(&mut self.cfg) {
                continue;
            }
            self.log(format!("auto-fix: {}", remedy.describe()));
            self.save();
            self.restart_engine();
            std::thread::sleep(Duration::from_millis(600));
            let (probe, worked) = probe_now(&resolvers, &self.stats);
            last = (selftest::verdict(&probe, worked), probe.system_dns_poisoned());
            if is_fixed(&probe, worked, self.cfg.dns_fix) {
                self.log("auto-fix: the target is getting through now");
                self.set_findings(Verdict::Working, false);
                return;
            }
        }
        self.log("auto-fix: no preset worked");
        self.set_findings(last.0, last.1);
    }

    /// Synchronous one-shot test used by `--self-test`: logs the verdict and findings.
    pub fn self_test_now(&self) {
        std::thread::sleep(Duration::from_millis(800));
        let resolvers = self.cfg.dns_server_addrs().unwrap_or_default();
        let (probe, worked) = probe_now(&resolvers, &self.stats);
        let v = selftest::verdict(&probe, worked);
        self.log(format!(
            "self-test: target={:?} control={:?} dns_poisoned={} our_desync_worked={} verdict={:?}",
            probe.target,
            probe.control,
            probe.system_dns_poisoned(),
            worked,
            v
        ));
        for f in doctor::advise(&v, doctor::kaspersky_active(), doctor::conflicting_windivert()) {
            self.log(format!("  [{:?}] {} — {}", f.severity, f.title, f.detail.replace('\n', " ")));
        }
    }

    pub fn open_kaspersky(&mut self) {
        #[cfg(windows)]
        if let Err(e) = doctor::open_kaspersky() {
            self.error = Some(e);
        }
    }
}

/// Probes once: the probe sends a target ClientHello, so a matched+desynced delta here means
/// the engine's own part worked (and anything still blocking is downstream of us).
fn probe_now(resolvers: &[std::net::SocketAddr], stats: &Stats) -> (selftest::Probe, bool) {
    let m0 = stats.matched.load(Relaxed);
    let d0 = stats.desync_sent.load(Relaxed);
    let p = selftest::run(resolvers);
    let worked = stats.matched.load(Relaxed) > m0 && stats.desync_sent.load(Relaxed) > d0;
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
    mut cfg: Config,
    resolvers: Vec<std::net::SocketAddr>,
    plan: Vec<doctor::Remedy>,
    stats: Arc<Stats>,
    tx: Sender<DoctorMsg>,
    ack_rx: Receiver<()>,
    log: Sender<String>,
) {
    let p = |s: &str| {
        let _ = tx.send(DoctorMsg::Progress(s.to_string()));
        let _ = log.try_send(format!("doctor: {s}"));
    };
    std::thread::sleep(Duration::from_millis(400)); // let the engine warm up
    p("testing the target with the current settings");
    let (probe, worked) = probe_now(&resolvers, &stats);
    if is_fixed(&probe, worked, cfg.dns_fix) || !fix {
        let _ = tx.send(DoctorMsg::Finished { verdict: selftest::verdict(&probe, worked), poisoned: probe.system_dns_poisoned() });
        return;
    }

    let mut last = (selftest::verdict(&probe, worked), probe.system_dns_poisoned());
    for remedy in plan {
        if !remedy.apply(&mut cfg) {
            continue; // already in that state
        }
        p(&format!("trying: {}", remedy.describe()));
        if tx.send(DoctorMsg::ApplyAndRestart(Box::new(cfg.clone()))).is_err() {
            return;
        }
        if ack_rx.recv_timeout(Duration::from_secs(20)).is_err() {
            return; // main thread gone
        }
        std::thread::sleep(Duration::from_millis(600)); // engine restart settle
        let (probe, worked) = probe_now(&resolvers, &stats);
        last = (selftest::verdict(&probe, worked), probe.system_dns_poisoned());
        if is_fixed(&probe, worked, cfg.dns_fix) {
            p("The target is getting through now");
            let _ = tx.send(DoctorMsg::Finished { verdict: Verdict::Working, poisoned: false });
            return;
        }
    }
    p("no preset got the target through; see the findings");
    let _ = tx.send(DoctorMsg::Finished { verdict: last.0, poisoned: last.1 });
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
