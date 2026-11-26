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
    /// The connection was reset/closed, or the peer answered with something other than a
    /// ServerHello (a TLS alert, an HTTP block page): classic DPI/AV block or a DNS block IP.
    Reset,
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
        Ok(_) => Reach::Reset, // answered, but not with a handshake (alert / block page)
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
        assert_eq!(classify_read(Ok(7), &[0x15, 0x03, 0x03, 0, 2, 2, 40]), Reach::Reset);
        // an HTTP block page
        assert_eq!(classify_read(Ok(4), b"HTTP"), Reach::Reset);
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

    #[test]
    fn client_path_blocked_but_real_target_reachable_is_dns_poisoning() {
        // system-resolved IP is a block server (ServerHello never came back), but dialling a
        // trusted target IP directly works → the fix hasn't corrected a poisoned lookup.
        let mut p = probe(Reach::Reset, Reach::Ok);
        p.trusted_reach = Reach::Ok;
        assert_eq!(verdict(&p, true), Verdict::DnsBlocked);
    }
}
