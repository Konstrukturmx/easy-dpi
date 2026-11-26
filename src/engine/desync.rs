//! Turns the packet(s) of one target ClientHello into the packets we actually send.

use super::packet::{self, Parsed};
use crate::config::{Config, SplitAt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Real,
    FakeTtl,
    FakeBadChecksum,
    FakeWrongSeq,
}

#[derive(Debug)]
pub struct Out {
    pub data: Vec<u8>,
    pub kind: Kind,
}

/// TTL for the low-TTL fake: enough to reach the ISP's DPI box, not the server.
/// `hops` is the router count measured from the server's SYN-ACK.
pub fn fake_ttl(cfg: &Config, hops: Option<u8>) -> Option<u8> {
    if cfg.auto_ttl
        && let Some(h) = hops
    {
        if h < 2 {
            return None; // server too close: a fake could reach it
        }
        let t = if h <= 5 { h - 1 } else { h - 2 };
        return Some(t.clamp(1, 10));
    }
    Some(cfg.fixed_ttl.max(1))
}

/// Router count from a received TTL, assuming the sender started at 64, 128 or 255.
pub fn hops_from_ttl(ttl: u8) -> u8 {
    let initial: u16 = if ttl <= 64 {
        64
    } else if ttl <= 128 {
        128
    } else {
        255
    };
    (initial - ttl as u16) as u8
}

/// `segs`: the hello's TCP segments in order (usually 1, or 2 for large post-quantum hellos).
/// `sni`: (offset, len) of the host name in the *concatenated* payload, if known.
/// `fake`: fake ClientHello payload (built once per engine start).
pub fn build(segs: &[(&[u8], Parsed)], sni: Option<(usize, usize)>, cfg: &Config, hops: Option<u8>, fake: &[u8]) -> Vec<Out> {
    let Some(&(first, p0)) = segs.first() else { return Vec::new() };
    let seq0 = p0.tcp_seq(first);
    let ack0 = p0.tcp_ack(first);
    let mut outs = Vec::with_capacity(segs.len() + 2 + 3 * cfg.fake_repeats as usize);

    // 1. fakes first, so the DPI box sees them before the real hello
    if cfg.fake_low_ttl || cfg.fake_bad_checksum || cfg.fake_wrong_seq {
        let base = packet::tcp_segment(first, &p0, fake, seq0);
        let ttl = if cfg.fake_low_ttl { fake_ttl(cfg, hops) } else { None };
        for _ in 0..cfg.fake_repeats.max(1) {
            if let Some(t) = ttl {
                let mut d = base.clone();
                packet::set_ttl(&mut d, p0.v6, t);
                outs.push(Out { data: d, kind: Kind::FakeTtl });
            }
            if cfg.fake_bad_checksum {
                outs.push(Out { data: base.clone(), kind: Kind::FakeBadChecksum });
            }
            if cfg.fake_wrong_seq {
                let mut d = base.clone();
                packet::set_tcp_seq_ack(&mut d, &p0, seq0.wrapping_sub(10_000), ack0.wrapping_sub(66_000));
                outs.push(Out { data: d, kind: Kind::FakeWrongSeq });
            }
        }
    }

    // 2. the real hello; one segment is cut in two
    let total: usize = segs.iter().map(|(d, p)| p.payload(d).len()).sum();
    let cut = if cfg.split && total >= 2 {
        let k = match (cfg.split_at, sni) {
            (SplitAt::MidSni, Some((off, len))) => off + len / 2,
            (SplitAt::Bytes(n), _) => n as usize,
            (SplitAt::MidSni, None) => 2,
        };
        Some(k.clamp(1, total - 1))
    } else {
        None
    };

    let mut start = 0usize; // offset of this segment's payload within the whole hello
    for &(d, p) in segs {
        let pl = p.payload(d);
        let seq = p.tcp_seq(d);
        match cut {
            Some(c) if c > start && c < start + pl.len() => {
                let k = c - start;
                let a = Out { data: packet::tcp_segment(d, &p, &pl[..k], seq), kind: Kind::Real };
                let b = Out { data: packet::tcp_segment(d, &p, &pl[k..], seq.wrapping_add(k as u32)), kind: Kind::Real };
                if cfg.reverse_split {
                    outs.push(b);
                    outs.push(a);
                } else {
                    outs.push(a);
                    outs.push(b);
                }
            }
            _ => outs.push(Out { data: d[..p.end].to_vec(), kind: Kind::Real }),
        }
        start += pl.len();
    }
    outs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::packet::{parse, tests::ipv4_tcp};
    use crate::engine::tls;

    fn cfg() -> Config {
        Config { fake_low_ttl: false, ..Config::default() }
    }

    fn one(d: &[u8]) -> Vec<(&[u8], Parsed)> {
        vec![(d, parse(d).unwrap())]
    }

    fn real_payload_in_seq_order(outs: &[Out]) -> Vec<u8> {
        let mut parts: Vec<(u32, Vec<u8>)> = outs
            .iter()
            .filter(|o| o.kind == Kind::Real)
            .map(|o| {
                let p = parse(&o.data).unwrap();
                (p.tcp_seq(&o.data), p.payload(&o.data).to_vec())
            })
            .collect();
        parts.sort_by_key(|(s, _)| *s);
        parts.into_iter().flat_map(|(_, b)| b).collect()
    }

    #[test]
    fn split_reverse_covers_payload_exactly() {
        let hello = tls::fake_client_hello("discord.com");
        let d = ipv4_tcp(&hello);
        let outs = build(&one(&d), None, &cfg(), None, b"");
        assert_eq!(outs.len(), 2);
        let (a, b) = (parse(&outs[0].data).unwrap(), parse(&outs[1].data).unwrap());
        assert_eq!(a.tcp_seq(&outs[0].data), 1002); // reversed: second part first
        assert_eq!(b.tcp_seq(&outs[1].data), 1000);
        assert_eq!(real_payload_in_seq_order(&outs), hello);
    }

    #[test]
    fn two_segment_hello_is_cut_inside_the_name_in_the_second_segment() {
        let hello = tls::fake_client_hello("gateway.discord.gg");
        let tls::Hello::Sni { offset, len } = tls::parse_client_hello(&hello) else { panic!() };
        let first_len = offset - 10; // name lies entirely in segment 2
        let s1 = ipv4_tcp(&hello[..first_len]);
        let mut s2 = ipv4_tcp(&hello[first_len..]);
        let p2 = parse(&s2).unwrap();
        s2[p2.l4 + 4..p2.l4 + 8].copy_from_slice(&(1000 + first_len as u32).to_be_bytes());
        let segs = vec![(&s1[..], parse(&s1).unwrap()), (&s2[..], parse(&s2).unwrap())];
        let c = Config { split_at: SplitAt::MidSni, reverse_split: false, ..cfg() };
        let outs = build(&segs, Some((offset, len)), &c, None, b"");
        assert_eq!(outs.len(), 3); // s1 untouched + s2 in two pieces
        assert_eq!(real_payload_in_seq_order(&outs), hello);
        let cut_seq = parse(&outs[2].data).unwrap().tcp_seq(&outs[2].data) - 1000;
        assert!((cut_seq as usize) > offset && (cut_seq as usize) < offset + len);
    }

    #[test]
    fn fakes_come_first_with_low_ttl() {
        let d = ipv4_tcp(&tls::fake_client_hello("discord.com"));
        let c = Config { fake_low_ttl: true, ..Config::default() };
        let fake = tls::fake_client_hello("www.google.com");
        let outs = build(&one(&d), None, &c, Some(12), &fake);
        assert_eq!(outs[0].kind, Kind::FakeTtl);
        assert_eq!(parse(&outs[0].data).unwrap().ttl(&outs[0].data), 10);
        assert!(outs[1..].iter().all(|o| o.kind == Kind::Real));
    }

    #[test]
    fn hop_math() {
        assert_eq!(hops_from_ttl(52), 12);
        assert_eq!(hops_from_ttl(119), 9);
        assert_eq!(fake_ttl(&Config::default(), Some(1)), None);
        assert_eq!(fake_ttl(&Config::default(), None), Some(5));
    }
}
