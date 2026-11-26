//! Holds the first packet(s) of a ClientHello whose host name isn't in the first TCP segment,
//! until the next segment arrives and the name can be read. Pure logic; the engine decides
//! what to do with the released segments.

use super::tls::{self, Hello};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// How long a hello may be held waiting for its next segment. The next segment normally
/// follows within microseconds (same `send()`); this only bites if it never shows up.
pub const HOLD_TIMEOUT: Duration = Duration::from_millis(60);
/// Give up after this many segments (tiny MSS) or this much data.
pub const MAX_SEGMENTS: usize = 4;
pub const MAX_BYTES: usize = 16 * 1024;
/// Bound on simultaneously held handshakes.
pub const MAX_FLOWS: usize = 512;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct FlowKey {
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
}

/// One held TCP segment: the whole IP packet plus whatever the engine needs to resend it.
pub struct Segment<A> {
    pub packet: Vec<u8>,
    pub addr: A,
}

pub struct Held<A> {
    pub segments: Vec<Segment<A>>,
    /// Concatenated TCP payloads of `segments`.
    pub payload: Vec<u8>,
    next_seq: u32,
    since: Instant,
}

pub enum Feed<A> {
    /// Not a continuation of a held handshake: send it on now, unchanged.
    NotHeld,
    /// Added; still waiting for more.
    Waiting,
    /// Enough data to decide (name found, hello complete, or limits reached).
    Ready(Held<A>),
}

pub struct HoldTable<A> {
    flows: HashMap<FlowKey, Held<A>>,
}

impl<A> Default for HoldTable<A> {
    fn default() -> Self {
        Self { flows: HashMap::new() }
    }
}

impl<A> HoldTable<A> {
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Starts holding a truncated hello. Returns `Err(segment)` if the table is full
    /// (caller sends it on unchanged) and any previously held entry for the same flow.
    pub fn start(
        &mut self,
        key: FlowKey,
        seq: u32,
        payload: &[u8],
        seg: Segment<A>,
        now: Instant,
    ) -> (Result<(), Segment<A>>, Option<Held<A>>) {
        let previous = self.flows.remove(&key);
        if self.flows.len() >= MAX_FLOWS {
            return (Err(seg), previous);
        }
        let held = Held {
            segments: vec![seg],
            payload: payload.to_vec(),
            next_seq: seq.wrapping_add(payload.len() as u32),
            since: now,
        };
        self.flows.insert(key, held);
        (Ok(()), previous)
    }

    /// Offers a possible continuation segment.
    pub fn feed(&mut self, key: &FlowKey, seq: u32, payload: &[u8], seg: impl FnOnce() -> Segment<A>) -> Feed<A> {
        let Some(h) = self.flows.get_mut(key) else { return Feed::NotHeld };
        if seq != h.next_seq {
            return Feed::NotHeld; // retransmission or unrelated data: leave it alone
        }
        h.segments.push(seg());
        h.payload.extend_from_slice(payload);
        h.next_seq = seq.wrapping_add(payload.len() as u32);
        let done = !matches!(tls::parse_client_hello(&h.payload), Hello::Truncated)
            || h.segments.len() >= MAX_SEGMENTS
            || h.payload.len() >= MAX_BYTES;
        if done { Feed::Ready(self.flows.remove(key).unwrap()) } else { Feed::Waiting }
    }

    /// Earliest moment a held entry times out.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.flows.values().map(|h| h.since + HOLD_TIMEOUT).min()
    }

    /// Removes and returns entries held longer than [`HOLD_TIMEOUT`].
    pub fn expire(&mut self, now: Instant) -> Vec<Held<A>> {
        let keys: Vec<FlowKey> =
            self.flows.iter().filter(|(_, h)| now.duration_since(h.since) >= HOLD_TIMEOUT).map(|(k, _)| *k).collect();
        keys.into_iter().filter_map(|k| self.flows.remove(&k)).collect()
    }

    /// Everything still held (used on shutdown to release packets).
    pub fn drain(&mut self) -> Vec<Held<A>> {
        self.flows.drain().map(|(_, h)| h).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> FlowKey {
        FlowKey { src: "10.0.0.2".parse().unwrap(), sport: 50000, dst: "162.159.1.1".parse().unwrap() }
    }
    fn seg(tag: u8) -> Segment<u8> {
        Segment { packet: vec![tag], addr: tag }
    }

    #[test]
    fn releases_when_second_segment_completes_the_name() {
        let hello = tls::fake_client_hello("gateway.discord.gg");
        let Hello::Sni { offset, .. } = tls::parse_client_hello(&hello) else { panic!() };
        let cut = offset + 3; // name split across segments
        let mut t = HoldTable::default();
        let now = Instant::now();
        assert!(t.start(key(), 1000, &hello[..cut], seg(1), now).0.is_ok());
        assert!(matches!(t.feed(&key(), 999, &hello[cut..], || seg(9)), Feed::NotHeld)); // wrong seq
        match t.feed(&key(), 1000 + cut as u32, &hello[cut..], || seg(2)) {
            Feed::Ready(h) => {
                assert_eq!(h.payload, hello);
                assert_eq!(h.segments.iter().map(|s| s.addr).collect::<Vec<_>>(), vec![1, 2]);
                assert_eq!(tls::parse_client_hello(&h.payload).host(&h.payload), Some(&b"gateway.discord.gg"[..]));
            }
            _ => panic!("expected Ready"),
        }
        assert!(t.is_empty());
    }

    #[test]
    fn unknown_flow_is_not_held_and_entries_expire() {
        let mut t: HoldTable<u8> = HoldTable::default();
        assert!(matches!(t.feed(&key(), 1, b"x", || seg(0)), Feed::NotHeld));
        let now = Instant::now();
        let _ = t.start(key(), 1, b"\x16\x03\x01", seg(1), now);
        assert!(t.expire(now).is_empty());
        assert_eq!(t.next_deadline(), Some(now + HOLD_TIMEOUT));
        assert_eq!(t.expire(now + HOLD_TIMEOUT).len(), 1);
        assert!(t.is_empty());
    }
}
