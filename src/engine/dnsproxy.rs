//! DNS fix: target queries (IPv4 or IPv6 packets) are answered by the app itself.
//! It forwards the question over its own IPv4 UDP socket to resolvers on ports the ISP
//! doesn't filter, and injects the answer back as if the original DNS server had replied.
//! Every other query is sent on unchanged by the caller.

use super::{Addr, Divert, Shared, inc, packet, send_edited};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

/// How long to wait for one resolver before asking the next.
const PER_SERVER_TIMEOUT: Duration = Duration::from_millis(800);

const MAX_PENDING: usize = 4096;

struct Pending {
    orig_id: u16,
    /// the original outbound query packet (IP + UDP + DNS) and its WinDivert address
    packet: Vec<u8>,
    addr: Addr,
    /// question as sent to the resolver (with our id)
    question: Vec<u8>,
    server: usize,
    sent: Instant,
}

pub(super) struct Proxy {
    socket: UdpSocket,
    servers: Vec<SocketAddr>,
    pending: Mutex<HashMap<u16, Pending>>,
}

/// `true` if `reply` is a DNS response to `question` (same name; the id was matched already).
fn is_answer(reply: &[u8], question: &[u8]) -> bool {
    match (super::dns::parse(reply), super::dns::parse(question)) {
        (Some(r), Some(q)) => super::dns::answers_question(&r, q.id, &q.qname),
        _ => false,
    }
}

impl Proxy {
    pub fn new(servers: Vec<SocketAddr>) -> Result<Self, String> {
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("DNS fix socket: {e}"))?;
        socket.set_read_timeout(Some(Duration::from_millis(250))).map_err(|e| e.to_string())?;
        Ok(Self { socket, servers, pending: Mutex::new(HashMap::new()) })
    }

    /// Our socket's port, excluded from the divert filter so the proxy never catches itself.
    pub fn local_port(&self) -> u16 {
        self.socket.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// Takes over a target query packet (the caller does not reinject it).
    pub fn forward(&self, sh: &Shared, packet: &[u8], addr: &Addr, payload: &[u8]) {
        if payload.len() < 12 {
            return;
        }
        let orig_id = u16::from_be_bytes([payload[0], payload[1]]);
        let mut question = payload.to_vec();
        // Register before sending: a fast (or local) resolver can answer before `send_to` returns.
        let wire = {
            let mut pending = self.pending.lock();
            if pending.len() >= MAX_PENDING {
                inc(&sh.stats.dns_failed); // Windows will ask again
                return;
            }
            // random, so a forged answer can't guess it
            let id = loop {
                let id = super::dns::random_id();
                if !pending.contains_key(&id) {
                    break id;
                }
            };
            question[..2].copy_from_slice(&id.to_be_bytes());
            let wire = question.clone();
            pending.insert(
                id,
                Pending { orig_id, packet: packet.to_vec(), addr: addr.clone(), question, server: 0, sent: Instant::now() },
            );
            wire
        };
        if self.socket.send_to(&wire, self.servers[0]).is_err() {
            inc(&sh.stats.errors);
        }
    }

    /// Receives resolver answers and injects them; retries the next resolver on timeout.
    pub fn run(&self, wd: &Divert, sh: &Shared) {
        // without answers, diverted queries must not pile up either
        let _stop = super::StopCapture { wd, sh, name: "dns-answers" };
        let mut buf = [0u8; 4096];
        while sh.running.load(Relaxed) {
            if let Ok((n, from)) = self.socket.recv_from(&mut buf)
                && n >= 12
                && self.servers.contains(&from)
            {
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                // only a real answer to that very question may take it
                let pending = {
                    let mut pending = self.pending.lock();
                    let ok = pending.get(&id).is_some_and(|pd| is_answer(&buf[..n], &pd.question));
                    if ok { pending.remove(&id) } else { None }
                };
                if let Some(pd) = pending {
                    self.answer(wd, sh, pd, &mut buf[..n]);
                }
            }
            self.retry_or_give_up(sh);
        }
    }

    fn answer(&self, wd: &Divert, sh: &Shared, pd: Pending, reply: &mut [u8]) {
        reply[..2].copy_from_slice(&pd.orig_id.to_be_bytes());
        if let Some(m) = super::dns::parse(reply) {
            if sh.cfg.ip_fallback {
                sh.book.write().learn(true, &m.answers);
            }
            sh.verbose(|| format!("dns {} -> {:?} (via {})", m.qname, m.answers, self.servers[pd.server]));
        }
        let Some(p) = packet::parse(&pd.packet) else { return };
        let mut addr = pd.addr;
        addr.set_outbound(false); // inject as an inbound reply on the same interface
        send_edited(wd, sh, &addr, packet::udp_reply(&pd.packet, &p, reply));
        inc(&sh.stats.dns_restored);
    }

    fn retry_or_give_up(&self, sh: &Shared) {
        let mut pending = self.pending.lock();
        if pending.is_empty() {
            return;
        }
        let now = Instant::now();
        pending.retain(|_, pd| {
            if now.duration_since(pd.sent) < PER_SERVER_TIMEOUT {
                return true;
            }
            if pd.server + 1 < self.servers.len() {
                pd.server += 1;
                pd.sent = now;
                let _ = self.socket.send_to(&pd.question, self.servers[pd.server]);
                return true;
            }
            inc(&sh.stats.dns_failed); // Windows will ask again
            false
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::dns::{build_query, tests::response};

    #[test]
    fn only_a_response_to_the_same_question_counts() {
        let q = build_query(7, "gateway.discord.gg");
        assert!(is_answer(&response(7, "gateway.discord.gg", &[[1, 2, 3, 4]]), &q));
        assert!(is_answer(&response(7, "Gateway.Discord.gg", &[]), &q));
        assert!(!is_answer(&response(7, "evil.com", &[[1, 2, 3, 4]]), &q));
        assert!(!is_answer(&response(8, "gateway.discord.gg", &[]), &q));
        assert!(!is_answer(&q, &q), "a question isn't an answer");
        assert!(!is_answer(b"junk", &q));
    }
}
