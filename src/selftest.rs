//! End-to-end "does the target actually get through right now" probe.
//!
//! It is read-only on the network: it resolves a target name through the configured
//! resolvers and opens a TCP+TLS handshake to a target server and to a control site,
//! then classifies the result. It changes nothing; the Doctor decides what to do about it.

use crate::engine::{dns, tls};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// A target endpoint and a neutral control endpoint, so a general outage can be told
/// apart from target-specific blocking.
pub const TARGET_HOST: &str = "discord.com";
pub const CONTROL_HOST: &str = "example.com";

/// What happened to one TLS handshake attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// A real TLS server answered with a Handshake record (ServerHello).
    Ok,
    /// The connection was reset/closed before any answer: classic DPI (injected RST) or AV block.
    Reset,
    /// The peer answered, but with something other than a ServerHello (a TLS alert, an HTTP
    /// block page): a block server behind a poisoned DNS answer, or DPI injecting an alert.
    Alert,
    /// TCP connected but nothing came back in time.
    Timeout,
    /// TCP connect itself failed (no route, refused).
    NoConnect,
    /// DNS gave us no address to try.
    NoAddress,
}

impl Reach {
    pub fn reached_server(&self) -> bool {
        matches!(self, Reach::Ok)
    }
}

/// Builds a standard recursive A query (id + RD flag + one question).
pub fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(17 + name.len());
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    b.extend_from_slice(&1u16.to_be_bytes()); // 1 question
    b.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // no answers/authority/additional
    for label in name.split('.').filter(|l| !l.is_empty()) {
        b.push(label.len() as u8);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    b.extend_from_slice(&1u16.to_be_bytes()); // type A
    b.extend_from_slice(&1u16.to_be_bytes()); // class IN
    b
}

/// Classifies the first read of a TLS response. `buf` holds the first `Ok(n)` bytes.
///
/// Only a TLS **Handshake** record (first byte 0x16, i.e. the ServerHello) counts as reaching
/// the real server. A DNS block IP like Türk Telekom's 195.175.254.2 completes TCP and answers
/// a valid ClientHello with a fatal TLS *alert* (0x15 …) — that must NOT read as "working", or
/// the self-test says the target is fine while the client is talking to a block server.
pub fn classify_read(result: std::io::Result<usize>, buf: &[u8]) -> Reach {
    match result {
        Ok(0) => Reach::Reset, // peer closed during the handshake
        Ok(_) if buf.first() == Some(&0x16) => Reach::Ok, // a real ServerHello
        Ok(_) => Reach::Alert, // answered, but not with a handshake (alert / block page)
        Err(e) => match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Reach::Timeout,
            _ => Reach::Reset, // ConnectionReset/ConnectionAborted and friends
        },
    }
}

/// Opens a TCP+TLS handshake to `ip:443` with SNI `host` and classifies the outcome.
/// Sends a real ClientHello and reads the server's reply; it never completes the handshake.
pub fn probe_tls(ip: Ipv4Addr, host: &str) -> Reach {
    let addr = SocketAddr::from((ip, 443));
    let mut stream = match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(_) => return Reach::NoConnect,
    };
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
    if stream.write_all(&tls::fake_client_hello(host)).is_err() {
        return Reach::Reset;
    }
    let mut buf = [0u8; 16];
    let r = stream.read(&mut buf);
    classify_read(r, &buf)
}

/// Resolves `name` to an IPv4 using ONLY the system resolver (what the target app would get).
fn resolve_system(name: &str) -> Option<Ipv4Addr> {
    (name, 443u16).to_socket_addrs().ok()?.find_map(|a| match a.ip() {
        IpAddr::V4(v4) => Some(v4),
        _ => None,
    })
}

/// Full probe: resolve + TLS to the target, plus a control site. The TLS test uses a trusted IP
/// (from the configured resolvers), so it measures handshake blocking, not DNS. DNS poisoning
/// is detected separately by comparing the system resolver's answer against the trusted one.
#[derive(Debug, Clone)]
pub struct Probe {
    /// Handshake to the SYSTEM-resolved target IP — the exact path the real client takes.
    pub target: Reach,
    /// Handshake to a trusted target IP (from the unfiltered resolvers). Tells "the real target is
    /// reachable but the client is sent elsewhere" (DNS) apart from "even the real target is blocked".
    pub trusted_reach: Reach,
    pub control: Reach,
    /// IP the system-path test used.
    pub target_ip: Option<Ipv4Addr>,
    /// The target's trusted addresses (from the configured resolvers).
    pub trusted_ips: Vec<Ipv4Addr>,
    /// What the system resolver returns for the target (may be a block-page IP).
    pub system_ip: Option<Ipv4Addr>,
}

/// Same /16 — enough to tell "another address in the target's Cloudflare block" (anycast rotates
/// the exact IP between lookups) from a foreign block-page address like 195.175.254.2.
fn same_network(a: Ipv4Addr, b: Ipv4Addr) -> bool {
    a.octets()[..2] == b.octets()[..2]
}

impl Probe {
    /// `true` when the system resolver points the target at an address outside the target's network —
    /// i.e. the ISP is poisoning DNS and the fix would correct it. A different IP *within* the
    /// same Cloudflare block (anycast rotation) is not poisoning.
    pub fn system_dns_poisoned(&self) -> bool {
        match self.system_ip {
            Some(sys) => !self.trusted_ips.is_empty() && !self.trusted_ips.iter().any(|&t| same_network(t, sys)),
            None => !self.trusted_ips.is_empty(), // resolves for us but not for the system
        }
    }
}

fn resolve_all(name: &str, resolvers: &[SocketAddr]) -> Vec<Ipv4Addr> {
    for &s in resolvers {
        let ips = resolve_all_via(name, s);
        if !ips.is_empty() {
            return ips;
        }
    }
    Vec::new()
}

fn resolve_all_via(name: &str, server: SocketAddr) -> Vec<Ipv4Addr> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return Vec::new() };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let id = (std::process::id() as u16) ^ 0x55aa;
    if sock.send_to(&build_query(id, name), server).is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 2048];
    let Ok((n, _)) = sock.recv_from(&mut buf) else { return Vec::new() };
    dns::parse(&buf[..n])
        .map(|m| m.answers.into_iter().filter_map(|ip| if let IpAddr::V4(v4) = ip { Some(v4) } else { None }).collect())
        .unwrap_or_default()
}

pub fn run(resolvers: &[SocketAddr]) -> Probe {
    let trusted_ips = resolve_all(TARGET_HOST, resolvers);
    let system_ip = resolve_system(TARGET_HOST);
    // The real client path: resolve via the system resolver (the hosts fix corrects this) and
    // handshake to that exact IP. A block/poison IP answers with a TLS alert, not a ServerHello.
    let target = match system_ip {
        Some(ip) => probe_tls(ip, TARGET_HOST),
        None => Reach::NoAddress,
    };
    // Dial the real target directly (trusted IP) to tell a DNS problem from a TLS block.
    let trusted_reach = match trusted_ips.first() {
        Some(&ip) => probe_tls(ip, TARGET_HOST),
        None => Reach::NoAddress,
    };
    let target_ip = system_ip.or_else(|| trusted_ips.first().copied());
    // The control uses only the system resolver: it should never need our help.
    let control = match resolve_system(CONTROL_HOST) {
        Some(ip) => probe_tls(ip, CONTROL_HOST),
        None => Reach::NoAddress,
    };
    Probe { target, trusted_reach, control, target_ip, trusted_ips, system_ip }
}

// ---------------------------------------------------------------- per-endpoint block classification

/// Target endpoints probed one by one: web/API, the realtime gateway, the CDN, media and the updater.
/// A DPI box often treats them differently (e.g. blocks the gateway but not the CDN).
pub const PROBE_HOSTS: &[&str] =
    &["discord.com", "gateway.discord.gg", "cdn.discordapp.com", "media.discordapp.net", "updates.discord.com"];

/// How one endpoint is blocked, from comparing the system path against the trusted path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Block {
    /// The real client path reaches the server.
    Open,
    /// The system resolver returns a foreign address (or nothing) while trusted resolvers
    /// return the real one: DNS poisoning.
    DnsPoisoned,
    /// Nobody can resolve the name (resolvers unreachable, or the name is gone).
    NoDns,
    /// The handshake to the real address is reset: DPI injecting RST (desync usually helps).
    TlsReset,
    /// The real address answers with a TLS alert/block page: DPI injecting a fake reply.
    TlsAlert,
    /// The handshake to the real address goes unanswered: DPI silently drops it (blackhole).
    Blackhole,
    /// Not even TCP connects to the real address: the IP itself is blocked; no DPI trick helps.
    IpBlocked,
}

impl Block {
    pub fn describe(self) -> &'static str {
        match self {
            Block::Open => "reachable",
            Block::DnsPoisoned => "DNS poisoned (fake address)",
            Block::NoDns => "can't be resolved",
            Block::TlsReset => "handshake reset by DPI",
            Block::TlsAlert => "fake TLS alert injected",
            Block::Blackhole => "handshake silently dropped",
            Block::IpBlocked => "IP address blocked",
        }
    }
}

/// The result for one endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostReport {
    pub host: &'static str,
    pub system_ip: Option<Ipv4Addr>,
    pub trusted_ip: Option<Ipv4Addr>,
    pub system: Reach,
    pub trusted: Reach,
    pub block: Block,
}

/// Classifies one endpoint. `system` is the handshake to the system-resolved IP, `trusted` the
/// handshake to the first trusted IP (`Reach::NoAddress` when there is none).
pub fn classify_host(system_ip: Option<Ipv4Addr>, trusted_ips: &[Ipv4Addr], system: &Reach, trusted: &Reach) -> Block {
    if system.reached_server() {
        return Block::Open;
    }
    let poisoned = match system_ip {
        Some(ip) => !trusted_ips.is_empty() && !trusted_ips.iter().any(|&t| same_network(t, ip)),
        None => !trusted_ips.is_empty(),
    };
    if poisoned {
        return Block::DnsPoisoned;
    }
    if system_ip.is_none() {
        return Block::NoDns;
    }
    // The address is genuine (or there's nothing to compare it with): judge the handshake.
    // Prefer the trusted path's result when it was measured, it's the cleaner signal.
    let r = if matches!(trusted, Reach::NoAddress) { system } else { trusted };
    match r {
        Reach::Ok => Block::DnsPoisoned, // the real server works; only the client's address is wrong
        Reach::Alert => Block::TlsAlert,
        Reach::Timeout => Block::Blackhole,
        Reach::NoConnect => Block::IpBlocked,
        Reach::Reset | Reach::NoAddress => Block::TlsReset,
    }
}

/// Probes every endpoint in `PROBE_HOSTS` in parallel (bounded by the probe timeouts).
pub fn probe_hosts(resolvers: &[SocketAddr]) -> Vec<HostReport> {
    std::thread::scope(|s| {
        let handles: Vec<_> = PROBE_HOSTS
            .iter()
            .map(|&host| {
                s.spawn(move || {
                    let trusted_ips = resolve_all(host, resolvers);
                    let system_ip = resolve_system(host);
                    let system = system_ip.map_or(Reach::NoAddress, |ip| probe_tls(ip, host));
                    let trusted = match (system.reached_server(), trusted_ips.first()) {
                        (true, _) | (_, None) => Reach::NoAddress,
                        (false, Some(&ip)) if Some(ip) == system_ip => system.clone(),
                        (false, Some(&ip)) => probe_tls(ip, host),
                    };
                    let block = classify_host(system_ip, &trusted_ips, &system, &trusted);
                    HostReport { host, system_ip, trusted_ip: trusted_ips.first().copied(), system, trusted, block }
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

/// The most common non-`Open` block among the reports (ties: the more serious kind first).
pub fn dominant_block(reports: &[HostReport]) -> Option<Block> {
    const ORDER: [Block; 6] =
        [Block::IpBlocked, Block::DnsPoisoned, Block::Blackhole, Block::TlsReset, Block::TlsAlert, Block::NoDns];
    ORDER.iter().copied().max_by_key(|b| {
        let n = reports.iter().filter(|r| r.block == *b).count();
        // more hits wins; on a tie the earlier entry in ORDER wins
        (n, std::cmp::Reverse(ORDER.iter().position(|x| x == b)))
    }).filter(|b| reports.iter().any(|r| r.block == *b))
}

/// Preset ids in the order most likely to beat `block`. Reset-style DPI usually falls to the
/// low-TTL fake + split; drop-style (blackhole) DPI more often needs checksum/SEQ fakes that it
/// accepts but the server ignores; alert-injecting DPI needs the host name split.
pub fn preset_order(block: Option<Block>) -> &'static [&'static str] {
    match block {
        Some(Block::Blackhole) => &["bad-checksum", "seq-checksum", "aggressive", "recommended", "split-host", "split-only"],
        Some(Block::TlsAlert) => &["split-host", "recommended", "aggressive", "seq-checksum", "bad-checksum", "split-only"],
        _ => &["recommended", "split-host", "bad-checksum", "seq-checksum", "aggressive", "split-only"],
    }
}

/// The overall reading of a probe, given whether our engine actually desynced any target
/// handshakes (matched and sent packets). `our_desync_worked` separates "our trick failed"
/// from "something downstream still reset the connection" (e.g. local AV inspection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The target reached the server.
    Working,
    /// Neither the target nor the control worked: general network problem, not DPI.
    NoConnectivity,
    /// The control works but the target can't be resolved: DNS blocking.
    DnsBlocked,
    /// The control works, the target resolves, but the TLS handshake is killed.
    TlsBlocked { our_desync_worked: bool },
}

pub fn verdict(p: &Probe, our_desync_worked: bool) -> Verdict {
    // The real client path works: a ServerHello came back from the system-resolved IP.
    if p.target.reached_server() {
        return Verdict::Working;
    }
    if !p.control.reached_server() {
        return Verdict::NoConnectivity;
    }
    // Control works but the client path doesn't. If dialling the real target directly DOES work,
    // the client is just being pointed at the wrong IP — DNS poisoning the fix hasn't corrected.
    if p.trusted_reach.reached_server() {
        return Verdict::DnsBlocked;
    }
    match p.target {
        Reach::NoAddress => Verdict::DnsBlocked,
        _ => Verdict::TlsBlocked { our_desync_worked },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_has_header_and_qname() {
        let q = build_query(0x1234, "discord.com");
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]); // RD
        assert_eq!(&q[4..6], &[0x00, 0x01]); // 1 question
        // qname: 7 "discord" 3 "com" 0
        assert_eq!(&q[12..13], &[7]);
        assert_eq!(&q[13..20], b"discord");
        assert_eq!(q[20], 3);
        assert_eq!(&q[21..24], b"com");
        assert_eq!(q[24], 0);
        assert_eq!(&q[25..], &[0, 1, 0, 1]); // A, IN
    }

    #[test]
    fn read_classification() {
        // a real ServerHello (TLS Handshake record)
        assert_eq!(classify_read(Ok(5), &[0x16, 0x03, 0x03, 0, 0]), Reach::Ok);
        // a TLS fatal alert (what a DNS block IP sends) must NOT count as reached
        assert_eq!(classify_read(Ok(7), &[0x15, 0x03, 0x03, 0, 2, 2, 40]), Reach::Alert);
        assert!(!Reach::Alert.reached_server());
        // an HTTP block page
        assert_eq!(classify_read(Ok(4), b"HTTP"), Reach::Alert);
        assert_eq!(classify_read(Ok(0), &[]), Reach::Reset);
        assert_eq!(classify_read(Err(std::io::ErrorKind::ConnectionReset.into()), &[]), Reach::Reset);
        assert_eq!(classify_read(Err(std::io::ErrorKind::TimedOut.into()), &[]), Reach::Timeout);
        assert_eq!(classify_read(Err(std::io::ErrorKind::WouldBlock.into()), &[]), Reach::Timeout);
    }

    fn probe(target: Reach, control: Reach) -> Probe {
        Probe { target, trusted_reach: Reach::Reset, control, target_ip: None, trusted_ips: vec![], system_ip: None }
    }

    #[test]
    fn poisoning_is_a_mismatch_against_trusted_ips() {
        let good: Ipv4Addr = "162.159.128.233".parse().unwrap();
        let block: Ipv4Addr = "195.175.254.2".parse().unwrap();
        let mut p = probe(Reach::Ok, Reach::Ok);
        p.trusted_ips = vec![good];
        p.system_ip = Some(block);
        assert!(p.system_dns_poisoned());
        p.system_ip = Some(good);
        assert!(!p.system_dns_poisoned());
        // a different IP in the same Cloudflare /16 (anycast rotation) is NOT poisoning
        p.system_ip = Some("162.159.135.232".parse().unwrap());
        assert!(!p.system_dns_poisoned());
        p.trusted_ips = vec![]; // nothing to compare against
        p.system_ip = Some(block);
        assert!(!p.system_dns_poisoned());
    }

    #[test]
    fn verdicts() {
        assert_eq!(verdict(&probe(Reach::Ok, Reach::Reset), false), Verdict::Working);
        assert_eq!(verdict(&probe(Reach::Reset, Reach::Reset), false), Verdict::NoConnectivity);
        assert_eq!(verdict(&probe(Reach::NoAddress, Reach::Ok), false), Verdict::DnsBlocked);
        assert_eq!(verdict(&probe(Reach::Reset, Reach::Ok), true), Verdict::TlsBlocked { our_desync_worked: true });
        assert_eq!(verdict(&probe(Reach::Timeout, Reach::Ok), false), Verdict::TlsBlocked { our_desync_worked: false });
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn hosts_are_classified_by_how_they_fail() {
        let real = [ip("162.159.128.233")];
        let poison = Some(ip("195.175.254.2"));
        let genuine = Some(ip("162.159.135.232")); // same /16: anycast rotation, not poisoning
        assert_eq!(classify_host(genuine, &real, &Reach::Ok, &Reach::NoAddress), Block::Open);
        assert_eq!(classify_host(poison, &real, &Reach::Alert, &Reach::Ok), Block::DnsPoisoned);
        assert_eq!(classify_host(None, &real, &Reach::NoAddress, &Reach::Ok), Block::DnsPoisoned, "NXDOMAIN-style block");
        assert_eq!(classify_host(None, &[], &Reach::NoAddress, &Reach::NoAddress), Block::NoDns);
        assert_eq!(classify_host(genuine, &real, &Reach::Reset, &Reach::Reset), Block::TlsReset);
        assert_eq!(classify_host(genuine, &real, &Reach::Alert, &Reach::Alert), Block::TlsAlert);
        assert_eq!(classify_host(genuine, &real, &Reach::Timeout, &Reach::Timeout), Block::Blackhole);
        assert_eq!(classify_host(genuine, &real, &Reach::NoConnect, &Reach::NoConnect), Block::IpBlocked);
        // nothing trusted to compare with: judge by the system path alone
        assert_eq!(classify_host(genuine, &[], &Reach::Timeout, &Reach::NoAddress), Block::Blackhole);
        // the client path fails but the real server works: the address is the problem
        assert_eq!(classify_host(genuine, &real, &Reach::Reset, &Reach::Ok), Block::DnsPoisoned);
    }

    fn report(block: Block) -> HostReport {
        HostReport { host: "x", system_ip: None, trusted_ip: None, system: Reach::Reset, trusted: Reach::Reset, block }
    }

    #[test]
    fn dominant_block_is_the_most_common_failure() {
        assert_eq!(dominant_block(&[]), None);
        assert_eq!(dominant_block(&[report(Block::Open), report(Block::Open)]), None);
        let r = [report(Block::TlsReset), report(Block::Blackhole), report(Block::Blackhole), report(Block::Open)];
        assert_eq!(dominant_block(&r), Some(Block::Blackhole));
        // tie: the more serious kind wins (an IP block can't be fixed by presets)
        assert_eq!(dominant_block(&[report(Block::TlsReset), report(Block::IpBlocked)]), Some(Block::IpBlocked));
    }

    #[test]
    fn preset_order_covers_every_preset_once() {
        for b in [None, Some(Block::Blackhole), Some(Block::TlsAlert), Some(Block::TlsReset), Some(Block::DnsPoisoned)] {
            let order = preset_order(b);
            assert_eq!(order.len(), crate::presets::PRESETS.len(), "{b:?}");
            for p in crate::presets::PRESETS {
                assert_eq!(order.iter().filter(|id| **id == p.id).count(), 1, "{b:?} {}", p.id);
            }
        }
        assert_eq!(preset_order(Some(Block::Blackhole))[0], "bad-checksum");
        assert_eq!(preset_order(Some(Block::TlsReset))[0], "recommended");
    }

    #[test]
    fn client_path_blocked_but_real_target_reachable_is_dns_poisoning() {
        // system-resolved IP is a block server (ServerHello never came back), but dialling a
        // trusted target IP directly works → the fix hasn't corrected a poisoned lookup.
        let mut p = probe(Reach::Reset, Reach::Ok);
        p.trusted_reach = Reach::Ok;
        assert_eq!(verdict(&p, true), Verdict::DnsBlocked);
    }
}
