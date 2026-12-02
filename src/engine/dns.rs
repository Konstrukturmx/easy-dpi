//! DNS message parsing (question name + A/AAAA answers) and the target IP book.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub struct Message {
    pub id: u16,
    pub is_response: bool,
    /// 0 = no error, 3 = the name doesn't exist
    pub rcode: u8,
    pub qname: String,
    pub answers: Vec<IpAddr>,
}

fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Reads a (possibly compressed) name starting at `pos`; returns the name and the position after it.
fn read_name(b: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut after = None;
    let mut terminated = false;
    for _ in 0..128 {
        let len = *b.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            terminated = true;
            break;
        }
        if len & 0xC0 == 0x40 || len & 0xC0 == 0x80 {
            return None; // reserved label types
        }
        if len & 0xC0 == 0xC0 {
            let ptr = (be16(b, pos)? & 0x3FFF) as usize;
            after.get_or_insert(pos + 2);
            pos = ptr;
            continue;
        }
        let label = b.get(pos + 1..pos + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + len;
    }
    // A pointer loop or an over-long name never reaches the terminator: reject it rather than
    // return a partial name and a wrong position (which would misalign every answer after it).
    if !terminated {
        return None;
    }
    Some((labels.join("."), after.unwrap_or(pos)))
}

pub fn parse(b: &[u8]) -> Option<Message> {
    let id = be16(b, 0)?;
    let flags = be16(b, 2)?;
    let qd = be16(b, 4)?;
    let an = be16(b, 6)?;
    if qd == 0 {
        return None;
    }
    let (qname, mut pos) = read_name(b, 12)?;
    pos += 4; // qtype + qclass
    for _ in 1..qd {
        let (_, p) = read_name(b, pos)?;
        pos = p + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let Some((_, p)) = read_name(b, pos) else { break };
        let (Some(ty), Some(rdlen)) = (be16(b, p), be16(b, p + 8)) else { break };
        let rd = p + 10;
        let Some(data) = b.get(rd..rd + rdlen as usize) else { break };
        match (ty, data.len()) {
            (1, 4) => answers.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
            (28, 16) => answers.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?))),
            _ => {}
        }
        pos = rd + rdlen as usize;
    }
    Some(Message { id, is_response: flags & 0x8000 != 0, rcode: (flags & 0x0f) as u8, qname, answers })
}

/// A standard recursive A question.
pub fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(18 + name.len());
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    b.extend_from_slice(&1u16.to_be_bytes()); // one question
    b.extend_from_slice(&[0; 6]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        b.push(label.len() as u8);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    b.extend_from_slice(&[0, 1, 0, 1]); // A, IN
    b
}

/// An id that can't be guessed from earlier ones (std's hasher keys come from the OS RNG).
pub fn random_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u16
}

/// `true` if `m` is a reply to the question `id`/`name`.
pub fn answers_question(m: &Message, id: u16, name: &str) -> bool {
    m.is_response && m.id == id && m.qname.eq_ignore_ascii_case(name.trim_end_matches('.'))
}

/// Asks `server` for the IPv4 addresses of `name`. `None` = no usable answer (timeout, server
/// error); an empty list = the name has none. Replies from another address, or that don't match
/// the question, are ignored, so a forged packet neither counts nor ends the wait.
pub fn query_a(name: &str, server: SocketAddr, timeout: Duration) -> Option<Vec<Ipv4Addr>> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect(server).ok()?; // the OS then drops packets from anyone else
    let id = random_id();
    sock.send(&build_query(id, name)).ok()?;
    let until = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    loop {
        let left = until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
        sock.set_read_timeout(Some(left.max(Duration::from_millis(1)))).ok()?;
        let n = sock.recv(&mut buf).ok()?;
        let Some(m) = parse(&buf[..n]).filter(|m| answers_question(m, id, name)) else { continue };
        if m.rcode != 0 && m.rcode != 3 {
            return None;
        }
        return Some(m.answers.into_iter().filter_map(|ip| if let IpAddr::V4(v4) = ip { Some(v4) } else { None }).collect());
    }
}

/// IPs learned from DNS answers. Used only when a ClientHello is too large for the SNI
/// to be in its first segment. An IP that any non-target name also resolved to is
/// "shared" (e.g. a Cloudflare IP used by other sites) and is never used as a fallback.
#[derive(Default)]
pub struct IpBook {
    target: HashMap<IpAddr, Instant>,
    shared: HashSet<IpAddr>,
}

const KEEP: Duration = Duration::from_secs(60 * 60);
const MAX_SHARED: usize = 100_000;

impl IpBook {
    pub fn learn(&mut self, target_name: bool, ips: &[IpAddr]) {
        let now = Instant::now();
        for ip in ips {
            if target_name {
                self.target.insert(*ip, now);
            } else {
                if self.shared.len() >= MAX_SHARED {
                    // Forgetting which IPs are shared would make shared IPs look target-only,
                    // so forget the target IPs too: the IP fallback then matches nothing until
                    // it has relearned both sides (never a non-target site by mistake).
                    self.shared.clear();
                    self.target.clear();
                }
                self.shared.insert(*ip);
            }
        }
    }

    pub fn is_target_only(&self, ip: &IpAddr) -> bool {
        !self.shared.contains(ip) && self.target.get(ip).is_some_and(|t| t.elapsed() < KEEP)
    }

    pub fn target_count(&self) -> usize {
        self.target.len()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn query_is_a_well_formed_a_question() {
        let q = build_query(0x2222, "discord.com");
        assert_eq!(&q[..6], &[0x22, 0x22, 0x01, 0x00, 0x00, 0x01]);
        assert_eq!(&q[12..], b"\x07discord\x03com\x00\x00\x01\x00\x01");
    }

    #[test]
    fn ids_vary() {
        let ids: HashSet<u16> = (0..64).map(|_| random_id()).collect();
        assert!(ids.len() > 32);
    }

    #[test]
    fn forged_and_mismatched_replies_are_ignored() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let forger = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut b = [0u8; 512];
            let (_, from) = server.recv_from(&mut b).unwrap();
            let id = u16::from_be_bytes([b[0], b[1]]);
            forger.send_to(&response(id, "discord.com", &[[6, 6, 6, 1]]), from).unwrap(); // wrong sender
            server.send_to(&response(id ^ 1, "discord.com", &[[6, 6, 6, 2]]), from).unwrap(); // wrong id
            server.send_to(&response(id, "evil.com", &[[6, 6, 6, 3]]), from).unwrap(); // wrong name
            server.send_to(b"junk", from).unwrap();
            server.send_to(&response(id, "discord.com", &[[1, 2, 3, 4]]), from).unwrap();
        });
        assert_eq!(query_a("discord.com", addr, Duration::from_secs(5)), Some(vec![Ipv4Addr::new(1, 2, 3, 4)]));
        t.join().unwrap();
    }

    #[test]
    fn no_answer_is_not_the_same_as_no_address() {
        let reply = |rcode: u8| {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();
            let t = std::thread::spawn(move || {
                let mut b = [0u8; 512];
                let (_, from) = server.recv_from(&mut b).unwrap();
                let mut r = response(u16::from_be_bytes([b[0], b[1]]), "a.discord.media", &[]);
                r[3] = r[3] & 0xf0 | rcode;
                server.send_to(&r, from).unwrap();
            });
            let got = query_a("a.discord.media", addr, Duration::from_secs(5));
            t.join().unwrap();
            got
        };
        assert_eq!(reply(3), Some(vec![]), "NXDOMAIN");
        assert_eq!(reply(2), None, "SERVFAIL");
    }

    /// Builds a DNS response for `name` with the given A records (answers use a name pointer).
    pub fn response(id: u16, name: &str, ips: &[[u8; 4]]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&id.to_be_bytes());
        b.extend_from_slice(&0x8180u16.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&(ips.len() as u16).to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0]);
        for l in name.split('.') {
            b.push(l.len() as u8);
            b.extend_from_slice(l.as_bytes());
        }
        b.push(0);
        b.extend_from_slice(&[0, 1, 0, 1]);
        for ip in ips {
            b.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            b.extend_from_slice(ip);
        }
        b
    }

    #[test]
    fn parses_answers() {
        let r = response(0x1234, "Discord.com", &[[162, 159, 128, 233], [162, 159, 135, 232]]);
        let m = parse(&r).unwrap();
        assert!(m.is_response);
        assert_eq!(m.id, 0x1234);
        assert_eq!(m.qname, "discord.com");
        assert_eq!(m.answers.len(), 2);
    }

    #[test]
    fn pointer_loops_and_truncated_names_are_rejected() {
        // header (1 question) + a name that is a pointer to itself
        let mut looped = vec![0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        looped.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        assert!(parse(&looped).is_none());
        // a label running past the end of the message
        let mut cut = vec![0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        cut.extend_from_slice(&[7, b'd', b'i', b's']);
        assert!(parse(&cut).is_none());
        // reserved label type 0x40
        let mut reserved = vec![0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        reserved.extend_from_slice(&[0x41, b'a', 0, 0, 1, 0, 1]);
        assert!(parse(&reserved).is_none());
    }

    #[test]
    fn a_full_shared_table_never_makes_shared_ips_look_target_only() {
        let a: IpAddr = "162.159.128.233".parse().unwrap();
        let mut book = IpBook::default();
        book.learn(true, &[a]);
        book.learn(false, &[a]);
        let filler: Vec<IpAddr> = (0..MAX_SHARED as u32).map(|i| IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i))).collect();
        book.learn(false, &filler);
        assert!(!book.is_target_only(&a));
    }

    #[test]
    fn shared_ips_are_not_trusted() {
        let a: IpAddr = "162.159.128.233".parse().unwrap();
        let mut book = IpBook::default();
        book.learn(true, &[a]);
        assert!(book.is_target_only(&a));
        book.learn(false, &[a]);
        assert!(!book.is_target_only(&a));
    }
}
