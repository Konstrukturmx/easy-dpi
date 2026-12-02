//! WinDivert handles and their worker threads.
//!
//! | handle   | opened when   | mode   | kernel filter catches                                   |
//! |----------|---------------|--------|---------------------------------------------------------|
//! | tls      | always        | divert | outbound :443 ClientHello starts + possible 2nd halves  |
//! | synack   | fake+auto TTL | sniff  | inbound SYN-ACK from :443                               |
//! | socket   | app-only mode | sniff  | TCP connect/close events to :443 (process ids)          |
//! | dns-seen | IP fallback   | sniff  | inbound DNS responses                                   |
//! | dns-fix  | DNS fix       | divert | outbound UDP/53 + replies from the alternate resolver   |
//!
//! Every diverted non-target packet is sent back byte-for-byte. Sniffed packets are copies.

pub mod desync;
pub mod discovery;
pub mod dns;
mod dnsproxy;
pub mod domains;
pub mod filters;
pub mod hold;
pub mod hostsfile;
pub mod packet;
pub mod process;
pub mod tls;

use crate::config::Config;
use crossbeam_channel::Sender;
use domains::DomainSet;
use hold::{Feed, FlowKey, Held, HoldTable, Segment};
use packet::Parsed;
use parking_lot::RwLock;
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windivert::prelude::*;
use windivert_sys::ChecksumFlags;

type Divert = WinDivert<NetworkLayer>;
type Packet<'a> = WinDivertPacket<'a, NetworkLayer>;
type Addr = WinDivertAddress<NetworkLayer>;

#[derive(Default)]
pub struct Stats {
    /// ClientHellos inspected
    pub hellos: AtomicU64,
    /// ClientHellos held until their second packet showed the host name
    pub held: AtomicU64,
    /// held hellos whose next packet never came (released unchanged unless matched)
    pub hold_timeouts: AtomicU64,
    /// non-target ClientHellos sent on unchanged
    pub passed: AtomicU64,
    /// other diverted packets (possible 2nd halves) sent on unchanged
    pub other_passed: AtomicU64,
    /// Target host name, but app-only mode and not opened by a target-app process
    pub skipped_not_app: AtomicU64,
    pub matched: AtomicU64,
    pub matched_by_ip: AtomicU64,
    /// Target host name opened by a known process that is NOT the target app (e.g. a browser tab)
    pub matched_other_app: AtomicU64,
    /// Target host names seen for the first time (endpoint discovery)
    pub discovered: AtomicU64,
    /// Target handshakes from easy-dpi's own self-test probes (proves the probe was desynced)
    pub selftest_matched: AtomicU64,
    /// Target handshakes whose connection the process tracker couldn't attribute
    pub unattributed: AtomicU64,
    /// Rounds the hosts-file DNS fix has completed since Start (0 = not pinned yet)
    pub hosts_rounds: AtomicU64,
    pub desync_sent: AtomicU64,
    pub dns_redirected: AtomicU64,
    pub dns_restored: AtomicU64,
    /// Target queries no resolver answered (Windows retries)
    pub dns_failed: AtomicU64,
    pub errors: AtomicU64,
}

impl Stats {
    pub fn summary(&self) -> String {
        let n = |a: &AtomicU64| a.load(Relaxed);
        format!(
            "stats: hellos={} passed={} matched={} by_ip={} other_app={} self_test={} unattributed={} not_app={} discovered={} \
             held={} hold_timeouts={} desync_pkts={} other_passed={} dns_redirected={} dns_answered={} dns_failed={} errors={}",
            n(&self.hellos),
            n(&self.passed),
            n(&self.matched),
            n(&self.matched_by_ip),
            n(&self.matched_other_app),
            n(&self.selftest_matched),
            n(&self.unattributed),
            n(&self.skipped_not_app),
            n(&self.discovered),
            n(&self.held),
            n(&self.hold_timeouts),
            n(&self.desync_sent),
            n(&self.other_passed),
            n(&self.dns_redirected),
            n(&self.dns_restored),
            n(&self.dns_failed),
            n(&self.errors)
        )
    }

    pub fn reset(&self) {
        for c in [
            &self.hellos,
            &self.held,
            &self.hold_timeouts,
            &self.passed,
            &self.other_passed,
            &self.skipped_not_app,
            &self.matched,
            &self.matched_by_ip,
            &self.matched_other_app,
            &self.discovered,
            &self.selftest_matched,
            &self.unattributed,
            &self.hosts_rounds,
            &self.desync_sent,
            &self.dns_redirected,
            &self.dns_restored,
            &self.dns_failed,
            &self.errors,
        ] {
            c.store(0, Relaxed);
        }
    }
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Relaxed);
}

struct Shared {
    cfg: Config,
    domains: DomainSet,
    stats: Arc<Stats>,
    log: Sender<String>,
    started: Instant,
    running: AtomicBool,
    /// fake ClientHello payload, built once
    fake: Vec<u8>,
    /// server IP -> router hops, from sniffed SYN-ACKs
    hops: RwLock<HashMap<IpAddr, u8>>,
    book: RwLock<dns::IpBook>,
    owners: RwLock<process::Owners>,
    /// Whether the socket tracker is feeding `owners` (always tried; required in app-only mode).
    tracking: AtomicBool,
    discovery: parking_lot::Mutex<discovery::Discovery>,
}

impl Shared {
    fn log(&self, msg: impl Into<String>) {
        let line = format!("[{:>7.1}s] {}", self.started.elapsed().as_secs_f32(), msg.into());
        let _ = self.log.try_send(line); // never blocks the packet path
    }
    fn verbose(&self, msg: impl FnOnce() -> String) {
        if self.cfg.verbose_log {
            self.log(msg());
        }
    }
}

pub struct Engine {
    shared: Arc<Shared>,
    shutdowns: Vec<ShutdownHandle>,
    threads: Vec<JoinHandle<()>>,
}

fn open_err(name: &str, e: WinDivertError) -> String {
    let hint = match &e {
        WinDivertError::Open(WinDivertOpenError::AccessDenied) => "Run easy-dpi.exe as administrator.",
        WinDivertError::Open(WinDivertOpenError::MissingSYS) => "WinDivert64.sys is missing next to easy-dpi.exe.",
        WinDivertError::Open(WinDivertOpenError::IncompatibleVersion) => {
            "Another WinDivert program (e.g. the GoodbyeDPI service) loaded a different driver. \
             Run goodbye-dpi\\service_remove.cmd as admin, then reboot."
        }
        WinDivertError::Open(WinDivertOpenError::DriverBlocked) => {
            "Security software blocks the driver (the GoodbyeDPI README names Kaspersky)."
        }
        WinDivertError::Open(WinDivertOpenError::BaseFilteringEngineDisabled) => {
            "Enable the Base Filtering Engine (BFE) service."
        }
        _ => "",
    };
    format!("Opening the {name} filter failed: {e}. {hint}")
}

fn open(name: &str, filter: &str, priority: i16, flags: WinDivertFlags) -> Result<Divert, String> {
    WinDivert::network(filter, priority, flags).map_err(|e| open_err(name, e))
}

impl Engine {
    pub fn start(cfg: Config, stats: Arc<Stats>, log: Sender<String>) -> Result<Self, String> {
        stats.reset();
        // The fake hello's host name ends up in a packet; keep it a short, valid name.
        let fake_sni = cfg.fake_sni.trim().to_ascii_lowercase();
        let fake_sni_ok = discovery::valid_hostname(&fake_sni);
        let fake_sni = if fake_sni_ok { fake_sni } else { Config::default().fake_sni };
        let domains = DomainSet::new(&cfg.extra_domains);
        let discovery = discovery::Discovery::with_seed(&cfg.learned_hosts, &domains);
        let shared = Arc::new(Shared {
            domains,
            discovery: parking_lot::Mutex::new(discovery),
            tracking: AtomicBool::new(false),
            fake: tls::fake_client_hello(&fake_sni),
            cfg,
            stats,
            log,
            started: Instant::now(),
            running: AtomicBool::new(true),
            hops: RwLock::new(HashMap::new()),
            book: RwLock::new(dns::IpBook::default()),
            owners: RwLock::new(process::Owners::default()),
        });
        let c = &shared.cfg;
        if !fake_sni_ok {
            shared.log(format!("fake host {:?} isn't a valid host name; using {}", c.fake_sni, Config::default().fake_sni));
        }
        let sniff = WinDivertFlags::new().set_sniff().set_recv_only();

        // Open every handle before starting threads, so a failure leaves nothing running.
        // Sniffers and the socket tracker open first so their data is there when hellos arrive.
        // The socket tracker (connect/close events, sniff only) tells which process opened each
        // connection. App-only mode needs it; otherwise it only feeds the isolation audit and
        // endpoint discovery, so a failure to open it is logged, not fatal.
        let socket_h = match WinDivert::socket(filters::SOCKET, 100, WinDivertFlags::new().set_sniff()) {
            Ok(h) => Some(h),
            Err(e) if c.app_only => return Err(open_err("Target-app tracker", e)),
            Err(e) => {
                shared.log(format!("process tracker unavailable ({e}); isolation audit limited"));
                None
            }
        };
        let synack_h =
            if c.fake_low_ttl && c.auto_ttl { Some(open("SYN-ACK sniffer", filters::SYNACK, 100, sniff)?) } else { None };
        let seen_h = if c.ip_fallback { Some(open("DNS sniffer", filters::DNS_SEEN, 100, sniff)?) } else { None };
        // Resolvers used by both DNS-fix paths (parsed once, validated here).
        let resolvers: Vec<SocketAddr> = if c.dns_fix { c.dns_server_addrs()? } else { Vec::new() };
        let fix = if c.dns_fix {
            let proxy = dnsproxy::Proxy::new(resolvers.clone())?;
            let h = open("DNS fix", &filters::dns_fix(proxy.local_port()), 0, WinDivertFlags::new())?;
            Some((Arc::new(h), Arc::new(proxy)))
        } else {
            None
        };
        let tls_h = open("TLS", filters::TLS, 0, WinDivertFlags::new())?;

        if c.flush_dns_on_start {
            flush_dns_cache(&shared);
        }

        let mut engine = Engine { shared: shared.clone(), shutdowns: Vec::new(), threads: Vec::new() };
        if let Some(h) = socket_h {
            shared.tracking.store(true, Relaxed);
            engine.shutdowns.push(h.shutdown_handle());
            engine.spawn("socket", move |sh| socket_thread(h, sh));
        }
        if let Some(h) = synack_h {
            engine.spawn_simple("synack", h, on_synack);
        }
        if let Some(h) = seen_h {
            engine.spawn_simple("dns-seen", h, on_dns_seen);
        }
        if let Some((wd, proxy)) = fix {
            engine.shutdowns.push(wd.shutdown_handle());
            let (wd2, proxy2) = (wd.clone(), proxy.clone());
            engine.spawn("dns-answers", move |sh| proxy2.run(&wd2, &sh));
            engine.spawn("dns-fix", move |sh| dns_fix_thread(&wd, &sh, &proxy));
        }
        // Hosts-file DNS fix: works even where the divert never sees the queries (AV/VPN that
        // owns DNS, IPv6 DNS, a loopback resolver). Pins the target names and refreshes them.
        if c.dns_fix {
            let res = resolvers.clone();
            engine.spawn("hosts", move |sh| hosts_thread(&sh, &res));
        }
        engine.shutdowns.push(tls_h.shutdown_handle());
        let tls_h = Arc::new(tls_h);
        let holds = Arc::new(Holds::default());
        let (h2, holds2) = (tls_h.clone(), holds.clone());
        engine.spawn("tls", move |sh| tls_thread(&tls_h, &sh, &holds));
        engine.spawn("hold-timer", move |sh| hold_timer(&h2, &sh, &holds2));
        if c.verbose_log {
            engine.spawn("stats", |sh| {
                let mut ticks = 0u32;
                while sh.running.load(Relaxed) {
                    std::thread::sleep(Duration::from_millis(250));
                    ticks += 1;
                    if ticks.is_multiple_of(40) {
                        sh.log(sh.stats.summary());
                    }
                }
            });
        }

        shared.log(format!(
            "started: split={} ({:?}, reverse={}), fake ttl={} auto={} badsum={} wrongseq={}; \
             app-only={} ip-fallback={} dns-fix={}",
            c.split,
            c.split_at,
            c.reverse_split,
            c.fake_low_ttl,
            c.auto_ttl,
            c.fake_bad_checksum,
            c.fake_wrong_seq,
            c.app_only,
            c.ip_fallback,
            c.dns_fix
        ));
        Ok(engine)
    }

    fn spawn(&mut self, name: &'static str, body: impl FnOnce(Arc<Shared>) + Send + 'static) {
        let sh = self.shared.clone();
        let t = std::thread::Builder::new().name(format!("divert-{name}")).spawn(move || body(sh)).expect("spawn thread");
        self.threads.push(t);
    }

    /// A handle whose packets are handled one at a time with a blocking recv (0% CPU when idle).
    fn spawn_simple<F>(&mut self, name: &'static str, wd: Divert, mut on_packet: F)
    where
        F: FnMut(&Divert, &Shared, Packet<'_>) + Send + 'static,
    {
        self.shutdowns.push(wd.shutdown_handle());
        self.spawn(name, move |sh| {
            let mut buf = vec![0u8; 0xFFFF + 40];
            let mut errors = ErrorBudget::default();
            loop {
                match wd.recv(&mut buf) {
                    Ok(pkt) => {
                        errors.ok();
                        on_packet(&wd, &sh, pkt);
                    }
                    Err(WinDivertError::Recv(WinDivertRecvError::NoData)) => break,
                    Err(e) => {
                        if !errors.failed(&sh, name, &e) {
                            break;
                        }
                    }
                }
            }
        });
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.shared.running.store(false, Relaxed);
        // Stop receiving only: threads drain their queues and release held packets, then exit.
        for s in self.shutdowns.drain(..) {
            let _ = s.shutdown_recv();
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        // Always remove our hosts block (idempotent; also clears any block a hard kill left).
        match hostsfile::remove() {
            Ok(true) => flush_dns_cache(&self.shared),
            Ok(false) => {}
            Err(e) => self.shared.log(format!("could not clean the hosts file: {e}")),
        }
        self.shared.log(self.shared.stats.summary());
        self.shared.log("stopped; all traffic flows normally again");
    }

    pub fn learned_target_ips(&self) -> usize {
        self.shared.book.read().target_count()
    }

    /// Target host names known so far (seed + discovered this run).
    pub fn discovered_names(&self) -> Vec<String> {
        self.shared.discovery.lock().names()
    }

    /// Non-target host names the target app connected to, most used first.
    pub fn candidates(&self) -> Vec<(String, u32)> {
        self.shared.discovery.lock().candidates()
    }

    pub fn forget_candidate(&self, name: &str) {
        self.shared.discovery.lock().forget_candidate(name);
    }

    /// Whether connections can be attributed to processes (isolation audit, candidates).
    pub fn tracking_processes(&self) -> bool {
        self.shared.tracking.load(Relaxed)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if !self.threads.is_empty() {
            self.shutdown();
        }
    }
}

#[derive(Default)]
struct ErrorBudget(u32);

impl ErrorBudget {
    fn ok(&mut self) {
        self.0 = 0;
    }
    /// Returns false when the thread should exit.
    fn failed(&mut self, sh: &Shared, name: &str, e: &WinDivertError) -> bool {
        if !sh.running.load(Relaxed) {
            return false;
        }
        inc(&sh.stats.errors);
        self.0 += 1;
        if self.0 <= 3 {
            sh.log(format!("{name}: recv error: {e}"));
        }
        if self.0 > 1000 {
            sh.log(format!("{name}: too many errors, stopping this handle"));
            return false;
        }
        true
    }
}

/// Drops cached DNS entries so target names are looked up again (affects the whole system cache).
fn flush_dns_cache(sh: &Shared) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let ok = std::process::Command::new(crate::winpath::system_tool("ipconfig.exe"))
            .arg("/flushdns")
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        sh.log(if ok { "DNS cache flushed" } else { "could not flush DNS cache (ipconfig /flushdns)" });
    }
}

fn send(wd: &Divert, sh: &Shared, pkt: &Packet<'_>) {
    if wd.send(pkt).is_err() {
        inc(&sh.stats.errors);
    }
}

fn send_raw(wd: &Divert, sh: &Shared, addr: &Addr, data: &[u8]) {
    send(wd, sh, &WinDivertPacket { address: addr.clone(), data: Cow::Borrowed(data) });
}

/// Recompute checksums for an edited packet and send it.
fn send_edited(wd: &Divert, sh: &Shared, address: &Addr, data: Vec<u8>) {
    let mut pkt = WinDivertPacket { address: address.clone(), data: Cow::Owned(data) };
    if pkt.recalculate_checksums(ChecksumFlags::new()).is_err() {
        inc(&sh.stats.errors);
    }
    send(wd, sh, &pkt);
}

// ---------------------------------------------------------------- TLS

/// Held hellos, shared by the TLS receive thread and the hold timer.
///
/// The receive thread blocks in a plain `recv`. (The crate's timed `recv_wait` cancels the
/// overlapped read on timeout without waiting for it, so a packet completing at that moment
/// is lost and the kernel can write into freed memory; it isn't used.) Hold deadlines are
/// served by a separate timer thread sleeping on a condvar: 0% CPU while nothing is held.
#[derive(Default)]
struct Holds {
    table: parking_lot::Mutex<HoldTable<Addr>>,
    wake: parking_lot::Condvar,
}

fn tls_thread(wd: &Divert, sh: &Shared, holds: &Holds) {
    let _stop = StopCapture { wd, sh, name: "tls" };
    let mut buf = vec![0u8; 0xFFFF + 40];
    let mut errors = ErrorBudget::default();
    loop {
        match wd.recv(&mut buf) {
            Ok(pkt) => {
                errors.ok();
                let mut t = holds.table.lock();
                let was_empty = t.is_empty();
                on_tls_packet(wd, sh, pkt, &mut t);
                // all holds last equally long, so the timer only needs a nudge for the first one
                if was_empty && !t.is_empty() {
                    holds.wake.notify_one();
                }
            }
            Err(WinDivertError::Recv(WinDivertRecvError::NoData)) => break,
            Err(e) => {
                if !errors.failed(sh, "tls", &e) {
                    break;
                }
            }
        }
    }
    let mut t = holds.table.lock();
    for h in t.drain() {
        release(wd, sh, h);
    }
    holds.wake.notify_all();
}

/// Ends the capture however the worker ends, including a panic: without it every new HTTPS
/// connection on the PC would stall until Stop.
struct StopCapture<'a> {
    wd: &'a Divert,
    sh: &'a Shared,
    name: &'static str,
}

impl Drop for StopCapture<'_> {
    fn drop(&mut self) {
        stop_capturing_if_still_running(self.wd, self.sh, self.name);
    }
}

/// A divert handle whose worker gave up (error budget, panic) would keep queueing — i.e. dropping —
/// every matching packet until Stop. Shut its receive side so that traffic flows normally.
fn stop_capturing_if_still_running(wd: &Divert, sh: &Shared, name: &str) {
    if sh.running.load(Relaxed) {
        let _ = wd.shutdown_handle().shutdown_recv();
        sh.log(format!("{name}: handler stopped unexpectedly; that traffic now flows unchanged"));
    }
}

/// Releases held hellos whose second packet never came (unchanged unless they match by IP).
fn hold_timer(wd: &Divert, sh: &Shared, holds: &Holds) {
    let mut t = holds.table.lock();
    while sh.running.load(Relaxed) {
        match t.next_deadline() {
            // nothing held: sleep until the receive thread holds something (1 s cap so Stop is seen)
            None => {
                holds.wake.wait_for(&mut t, Duration::from_secs(1));
            }
            Some(deadline) => {
                if deadline > Instant::now() {
                    holds.wake.wait_until(&mut t, deadline);
                }
                for h in t.expire(Instant::now()) {
                    inc(&sh.stats.hold_timeouts);
                    release(wd, sh, h);
                }
            }
        }
    }
}

fn is_hello_start(payload: &[u8]) -> bool {
    payload.len() > 5 && payload[0] == 0x16 && payload[1] == 0x03 && payload[5] == 0x01
}

fn on_tls_packet(wd: &Divert, sh: &Shared, pkt: Packet<'_>, holds: &mut HoldTable<Addr>) {
    let data: &[u8] = &pkt.data;
    let Some(p) = packet::parse(data).filter(|p| p.proto == packet::TCP) else {
        return send(wd, sh, &pkt);
    };
    let payload = p.payload(data);
    let key = FlowKey { src: p.src, sport: p.sport, dst: p.dst };

    if !is_hello_start(payload) {
        // A possible second half of a held hello; everything else goes straight back out.
        if holds.is_empty() {
            inc(&sh.stats.other_passed);
            return send(wd, sh, &pkt);
        }
        let seg = || Segment { packet: data[..p.end].to_vec(), addr: pkt.address.clone() };
        match holds.feed(&key, p.tcp_seq(data), payload, seg) {
            Feed::NotHeld => {
                inc(&sh.stats.other_passed);
                send(wd, sh, &pkt);
            }
            Feed::Waiting => {}
            Feed::Ready(h) => release(wd, sh, h),
        }
        return;
    }

    inc(&sh.stats.hellos);
    let hello = tls::parse_client_hello(payload);
    if hello == tls::Hello::Truncated {
        // Host name not in this packet: hold it until the next one arrives.
        let seg = Segment { packet: data[..p.end].to_vec(), addr: pkt.address.clone() };
        let (res, previous) = holds.start(key, p.tcp_seq(data), payload, seg, Instant::now());
        if let Some(prev) = previous {
            release(wd, sh, prev);
        }
        match res {
            Ok(()) => inc(&sh.stats.held),
            Err(seg) => {
                inc(&sh.stats.passed);
                send_raw(wd, sh, &seg.addr, &seg.packet);
            }
        }
        return;
    }

    if !is_target(sh, &p, payload, &hello) {
        inc(&sh.stats.passed);
        return send(wd, sh, &pkt);
    }
    desync_and_send(wd, sh, &[(data, p)], payload, &hello, &pkt.address);
}

/// Decide a held hello and send its segments (changed only if it is the target).
fn release(wd: &Divert, sh: &Shared, h: Held<Addr>) {
    let segs: Vec<(&[u8], Parsed)> =
        h.segments.iter().filter_map(|s| packet::parse(&s.packet).map(|p| (&s.packet[..], p))).collect();
    let hello = tls::parse_client_hello(&h.payload);
    if segs.len() == h.segments.len() && is_target(sh, &segs[0].1, &h.payload, &hello) {
        return desync_and_send(wd, sh, &segs, &h.payload, &hello, &h.segments[0].addr);
    }
    inc(&sh.stats.passed);
    for s in &h.segments {
        send_raw(wd, sh, &s.addr, &s.packet);
    }
}

fn is_target(sh: &Shared, p: &Parsed, payload: &[u8], hello: &tls::Hello) -> bool {
    use process::Owner;
    let host = hello.host(payload);
    let owner = || {
        if !sh.tracking.load(Relaxed) {
            return None;
        }
        let key = process::ConnKey { local_port: p.sport, remote: p.dst, remote_port: p.dport };
        sh.owners.read().owner(&key)
    };
    let by_name = match host {
        Some(h) if sh.domains.matches_bytes(h) => true,
        Some(h) => {
            // Not a target name. If the target app itself opened it, offer it as a candidate
            // (shown to the user only; never changed unless they add it).
            if owner() == Some(Owner::Target)
                && let Some(n) = sh.discovery.lock().learn_candidate(h)
            {
                sh.verbose(|| format!("target app uses non-target host {n}"));
            }
            false
        }
        None => {
            let hit = sh.cfg.ip_fallback && sh.book.read().is_target_only(&p.dst);
            if hit {
                inc(&sh.stats.matched_by_ip);
            }
            hit
        }
    };
    if !by_name {
        return false;
    }
    let owned = owner();
    if sh.cfg.app_only && !matches!(owned, Some(Owner::Target | Owner::SelfTest)) {
        inc(&sh.stats.skipped_not_app);
        return false;
    }
    match owned {
        Some(Owner::Other) => inc(&sh.stats.matched_other_app), // e.g. the target's site in a browser
        Some(Owner::SelfTest) => inc(&sh.stats.selftest_matched),
        Some(Owner::Target) => {}
        None if sh.tracking.load(Relaxed) => inc(&sh.stats.unattributed), // connect event missed/late
        None => {}
    }
    if let Some(h) = host
        && owned != Some(Owner::SelfTest)
    {
        learn_target(sh, h);
    }
    inc(&sh.stats.matched);
    true
}

/// Endpoint discovery: remembers a target host name the first time it's seen.
fn learn_target(sh: &Shared, host: &[u8]) {
    if let Some(n) = sh.discovery.lock().learn_target(host) {
        inc(&sh.stats.discovered);
        sh.verbose(|| format!("discovered endpoint {n}"));
    }
}

fn desync_and_send(wd: &Divert, sh: &Shared, segs: &[(&[u8], Parsed)], payload: &[u8], hello: &tls::Hello, addr: &Addr) {
    let p0 = segs[0].1;
    let hops = sh.hops.read().get(&p0.dst).copied();
    let sni = match *hello {
        tls::Hello::Sni { offset, len } => Some((offset, len)),
        _ => None,
    };
    for o in desync::build(segs, sni, &sh.cfg, hops, &sh.fake) {
        let mut out = WinDivertPacket { address: addr.clone(), data: Cow::Owned(o.data) };
        if out.recalculate_checksums(ChecksumFlags::new()).is_err() {
            inc(&sh.stats.errors);
        }
        if o.kind == desync::Kind::FakeBadChecksum {
            packet::break_tcp_checksum(out.data.to_mut(), &p0);
        }
        send(wd, sh, &out);
        inc(&sh.stats.desync_sent);
    }
    sh.verbose(|| {
        let host = hello.host(payload).map_or_else(|| format!("{} (by IP)", p0.dst), |h| String::from_utf8_lossy(h).into_owned());
        format!(
            "desync {host} -> {} ({} packet{}, hops {})",
            p0.dst,
            segs.len(),
            if segs.len() == 1 { "" } else { "s" },
            hops.map_or("?".into(), |h| h.to_string())
        )
    });
}

fn on_synack(_wd: &Divert, sh: &Shared, pkt: Packet<'_>) {
    if let Some(p) = packet::parse(&pkt.data) {
        let hops = desync::hops_from_ttl(p.ttl(&pkt.data));
        let mut map = sh.hops.write();
        if map.len() > 50_000 {
            map.clear();
        }
        map.insert(p.src, hops);
    }
}

// ---------------------------------------------------------------- target-app tracker

fn socket_thread(wd: WinDivert<SocketLayer>, sh: Arc<Shared>) {
    let mut pids = process::PidCache::default();
    let mut errors = ErrorBudget::default();
    loop {
        match wd.recv() {
            Ok(ev) => {
                errors.ok();
                let a = &ev.address;
                // A dual-stack socket reports an IPv4 peer as ::ffff:a.b.c.d, while its packets
                // are plain IPv4; normalise so both sides use the same key.
                let remote = match a.remote_address() {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
                    v4 => v4,
                };
                let key = process::ConnKey { local_port: a.local_port(), remote, remote_port: a.remote_port() };
                match a.event() {
                    // easy-dpi's own connections are the self-test's probes: they must be handled
                    // like the target (so app-only mode can be tested), but they aren't the app.
                    WinDivertEvent::SocketConnect if a.process_id() == std::process::id() => {
                        sh.owners.write().connected_as(key, process::Owner::SelfTest);
                    }
                    WinDivertEvent::SocketConnect => {
                        let target = pids.is_target(a.process_id());
                        sh.owners.write().connected(key, target);
                    }
                    WinDivertEvent::SocketClose => sh.owners.write().closed(&key),
                    _ => {}
                }
            }
            Err(WinDivertError::Recv(WinDivertRecvError::NoData)) => break,
            Err(e) => {
                if !errors.failed(&sh, "socket", &e) {
                    break;
                }
            }
        }
    }
}

// ---------------------------------------------------------------- DNS

fn on_dns_seen(_wd: &Divert, sh: &Shared, pkt: Packet<'_>) {
    let Some(p) = packet::parse(&pkt.data).filter(|p| p.proto == packet::UDP) else { return };
    let Some(m) = dns::parse(p.payload(&pkt.data)) else { return };
    if !m.is_response || m.answers.is_empty() {
        return;
    }
    let is_target = sh.domains.matches(&m.qname);
    sh.book.write().learn(is_target, &m.answers);
    if is_target {
        sh.verbose(|| format!("dns {} -> {:?}", m.qname, m.answers));
    }
}

/// Pins the target names in the hosts file on start, then refreshes every ~3 minutes while
/// running. Stops responsively and lets `Engine::shutdown` remove the block.
fn hosts_thread(sh: &Shared, resolvers: &[SocketAddr]) {
    let mut first = true;
    // A write that fails (e.g. an antivirus protecting the hosts file) fails the same way every
    // round, so it's logged once, not every 3 minutes for the whole session.
    let mut last_err: Option<String> = None;
    while sh.running.load(Relaxed) {
        // the fixed list plus names learned at runtime (voice/media hosts), bounded
        let extra = sh.discovery.lock().pin_list(hostsfile::PINNED, hostsfile::MAX_EXTRA);
        let keep_going = || sh.running.load(Relaxed);
        let result = hostsfile::apply(resolvers, &extra, &keep_going);
        if result.is_ok() && last_err.take().is_some() {
            sh.log("DNS fix: the hosts file is writable again");
        }
        match result {
            Ok(entries) if !entries.is_empty() => {
                if first {
                    sh.log(format!("DNS fix: pinned {} target names in the hosts file", entries.len()));
                    flush_dns_cache(sh);
                }
                sh.verbose(|| format!("hosts: pinned {entries:?}"));
            }
            Ok(_) => {
                if first && sh.running.load(Relaxed) {
                    sh.log("DNS fix: no target name resolved via the configured resolvers yet (will retry)");
                }
            }
            Err(e) => {
                let msg = e.to_string();
                if last_err.as_deref() != Some(msg.as_str()) {
                    sh.log(format!("DNS fix: could not write the hosts file: {msg} (retrying quietly)"));
                    last_err = Some(msg);
                }
            }
        }
        first = false;
        inc(&sh.stats.hosts_rounds); // the doctor waits for the first round before probing
        // ~180 s, checked in short steps so Stop is immediate.
        for _ in 0..720 {
            if !sh.running.load(Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

fn dns_fix_thread(wd: &Divert, sh: &Shared, proxy: &dnsproxy::Proxy) {
    let _stop = StopCapture { wd, sh, name: "dns-fix" };
    let mut buf = vec![0u8; 0xFFFF + 40];
    let mut errors = ErrorBudget::default();
    loop {
        match wd.recv(&mut buf) {
            Ok(pkt) => {
                errors.ok();
                on_dns_query(wd, sh, pkt, proxy);
            }
            Err(WinDivertError::Recv(WinDivertRecvError::NoData)) => break,
            Err(e) => {
                if !errors.failed(sh, "dns-fix", &e) {
                    break;
                }
            }
        }
    }
}

fn on_dns_query(wd: &Divert, sh: &Shared, pkt: Packet<'_>, proxy: &dnsproxy::Proxy) {
    let data: &[u8] = &pkt.data;
    let Some(p) = packet::parse(data).filter(|p| p.proto == packet::UDP) else {
        return send(wd, sh, &pkt);
    };
    let payload = p.payload(data);
    match dns::parse(payload) {
        Some(m) if !m.is_response && sh.domains.matches(&m.qname) => {
            learn_target(sh, m.qname.as_bytes());
            proxy.forward(sh, &data[..p.end], &pkt.address, payload);
            inc(&sh.stats.dns_redirected);
            sh.verbose(|| format!("dns query {} answered by the app", m.qname));
        }
        // every non-target query goes out exactly as it came in
        _ => send(wd, sh, &pkt),
    }
}
