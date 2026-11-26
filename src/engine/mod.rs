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
            "stats: hellos={} passed={} matched={} by_ip={} not_app={} held={} hold_timeouts={} desync_pkts={} \
             other_passed={} dns_redirected={} dns_answered={} dns_failed={} errors={}",
            n(&self.hellos),
            n(&self.passed),
            n(&self.matched),
            n(&self.matched_by_ip),
            n(&self.skipped_not_app),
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
        let shared = Arc::new(Shared {
            domains: DomainSet::new(&cfg.extra_domains),
            fake: tls::fake_client_hello(&cfg.fake_sni),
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
        let sniff = WinDivertFlags::new().set_sniff().set_recv_only();

        // Open every handle before starting threads, so a failure leaves nothing running.
        // Sniffers and the socket tracker open first so their data is there when hellos arrive.
        let socket_h = if c.app_only {
            Some(
                WinDivert::socket(filters::SOCKET, 100, WinDivertFlags::new().set_sniff())
                    .map_err(|e| open_err("Target-app tracker", e))?,
            )
        } else {
            None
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
        engine.spawn("tls", move |sh| tls_thread(tls_h, sh));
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
            Ok(()) => flush_dns_cache(&self.shared),
            Err(e) => self.shared.log(format!("could not clean the hosts file: {e}")),
        }
        self.shared.log(self.shared.stats.summary());
        self.shared.log("stopped; all traffic flows normally again");
    }

    pub fn learned_target_ips(&self) -> usize {
        self.shared.book.read().target_count()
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
        let ok = std::process::Command::new("ipconfig")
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

fn tls_thread(wd: Divert, sh: Arc<Shared>) {
    let mut buf = vec![0u8; 0xFFFF + 40];
    let mut holds: HoldTable<Addr> = HoldTable::default();
    let mut errors = ErrorBudget::default();
    loop {
        // Block indefinitely unless a hello is held; then wake up for its deadline.
        let res = match holds.next_deadline() {
            None => wd.recv(&mut buf).map(Some),
            Some(deadline) => {
                let ms = deadline.saturating_duration_since(Instant::now()).as_millis().clamp(1, 1000) as u32;
                wd.recv_wait(&mut buf, ms)
            }
        };
        match res {
            Ok(Some(pkt)) => {
                errors.ok();
                on_tls_packet(&wd, &sh, pkt, &mut holds);
            }
            Ok(None) => {}
            Err(WinDivertError::Recv(WinDivertRecvError::NoData)) => break,
            Err(e) => {
                if !errors.failed(&sh, "tls", &e) {
                    break;
                }
            }
        }
        if !holds.is_empty() {
            for h in holds.expire(Instant::now()) {
                inc(&sh.stats.hold_timeouts);
                release(&wd, &sh, h);
            }
        }
    }
    for h in holds.drain() {
        release(&wd, &sh, h);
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
    let by_name = match hello.host(payload) {
        Some(host) => sh.domains.matches_bytes(host),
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
    if sh.cfg.app_only {
        let key = process::ConnKey { local_port: p.sport, remote: p.dst, remote_port: p.dport };
        if sh.owners.read().owner_is_target(&key) != Some(true) {
            inc(&sh.stats.skipped_not_app);
            return false;
        }
    }
    inc(&sh.stats.matched);
    true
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
                let key = process::ConnKey { local_port: a.local_port(), remote: a.remote_address(), remote_port: a.remote_port() };
                match a.event() {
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
    while sh.running.load(Relaxed) {
        match hostsfile::apply(resolvers) {
            Ok(entries) if !entries.is_empty() => {
                if first {
                    sh.log(format!("DNS fix: pinned {} target names in the hosts file", entries.len()));
                    flush_dns_cache(sh);
                }
                sh.verbose(|| format!("hosts: pinned {entries:?}"));
            }
            Ok(_) => {
                if first {
                    sh.log("DNS fix: no target name resolved via the configured resolvers yet (will retry)");
                }
            }
            Err(e) => sh.log(format!("DNS fix: could not write the hosts file: {e}")),
        }
        first = false;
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
            proxy.forward(sh, &data[..p.end], &pkt.address, payload);
            inc(&sh.stats.dns_redirected);
            sh.verbose(|| format!("dns query {} answered by the app", m.qname));
        }
        // every non-target query goes out exactly as it came in
        _ => send(wd, sh, &pkt),
    }
}
