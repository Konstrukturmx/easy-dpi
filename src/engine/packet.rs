//! Just enough IPv4/IPv6 + TCP/UDP header handling for WinDivert packets.
//! Checksums are recomputed by WinDivert (`recalculate_checksums`) after any edit.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

#[derive(Debug, Clone, Copy)]
pub struct Parsed {
    pub v6: bool,
    pub proto: u8,
    /// Offset of the TCP/UDP header.
    pub l4: usize,
    /// Offset of the TCP/UDP payload.
    pub payload: usize,
    /// End of the IP packet (may be shorter than the buffer).
    pub end: usize,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
}

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

pub fn parse(d: &[u8]) -> Option<Parsed> {
    let ver = d.first()? >> 4;
    let (v6, proto, l4, end, src, dst) = match ver {
        4 => {
            if d.len() < 20 {
                return None;
            }
            let ihl = ((d[0] & 0x0f) as usize) * 4;
            if ihl < 20 {
                return None; // malformed: header shorter than the minimum
            }
            let total = (be16(d, 2) as usize).min(d.len());
            let src = IpAddr::V4(Ipv4Addr::new(d[12], d[13], d[14], d[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(d[16], d[17], d[18], d[19]));
            (false, d[9], ihl, total, src, dst)
        }
        6 => {
            if d.len() < 40 {
                return None;
            }
            let total = (40 + be16(d, 4) as usize).min(d.len());
            let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&d[8..24]).ok()?));
            let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&d[24..40]).ok()?));
            // Extension headers are not followed; outbound TCP/UDP from Windows rarely has them.
            (true, d[6], 40, total, src, dst)
        }
        _ => return None,
    };
    let payload = match proto {
        TCP => {
            if end < l4 + 20 {
                return None;
            }
            let doff = ((d[l4 + 12] >> 4) as usize) * 4;
            if doff < 20 {
                return None; // malformed: TCP header shorter than the minimum
            }
            l4 + doff
        }
        UDP => l4 + 8,
        _ => return None,
    };
    if payload > end {
        return None;
    }
    Some(Parsed { v6, proto, l4, payload, end, src, dst, sport: be16(d, l4), dport: be16(d, l4 + 2) })
}

impl Parsed {
    pub fn payload<'a>(&self, d: &'a [u8]) -> &'a [u8] {
        &d[self.payload..self.end]
    }
    pub fn ttl(&self, d: &[u8]) -> u8 {
        if self.v6 { d[7] } else { d[8] }
    }
    pub fn tcp_seq(&self, d: &[u8]) -> u32 {
        be32(d, self.l4 + 4)
    }
    pub fn tcp_ack(&self, d: &[u8]) -> u32 {
        be32(d, self.l4 + 8)
    }
}

/// Copy the IP+TCP headers of `orig` and attach `payload`, fixing lengths.
pub fn tcp_segment(orig: &[u8], p: &Parsed, payload: &[u8], seq: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.payload + payload.len());
    out.extend_from_slice(&orig[..p.payload]);
    out.extend_from_slice(payload);
    set_ip_len(&mut out, p.v6);
    out[p.l4 + 4..p.l4 + 8].copy_from_slice(&seq.to_be_bytes());
    out
}

pub fn set_ip_len(d: &mut [u8], v6: bool) {
    if v6 {
        let n = (d.len() - 40) as u16;
        d[4..6].copy_from_slice(&n.to_be_bytes());
    } else {
        let n = d.len() as u16;
        d[2..4].copy_from_slice(&n.to_be_bytes());
    }
}

pub fn set_ttl(d: &mut [u8], v6: bool, ttl: u8) {
    if v6 { d[7] = ttl } else { d[8] = ttl }
}

pub fn set_tcp_seq_ack(d: &mut [u8], p: &Parsed, seq: u32, ack: u32) {
    d[p.l4 + 4..p.l4 + 8].copy_from_slice(&seq.to_be_bytes());
    d[p.l4 + 8..p.l4 + 12].copy_from_slice(&ack.to_be_bytes());
}

/// Corrupt the TCP checksum (call after checksums were computed).
pub fn break_tcp_checksum(d: &mut [u8], p: &Parsed) {
    let c = be16(d, p.l4 + 16).wrapping_sub(1);
    d[p.l4 + 16..p.l4 + 18].copy_from_slice(&c.to_be_bytes());
}

pub fn set_dst(d: &mut [u8], p: &Parsed, ip: IpAddr, port: u16) -> bool {
    match (p.v6, ip) {
        (false, IpAddr::V4(a)) => d[16..20].copy_from_slice(&a.octets()),
        (true, IpAddr::V6(a)) => d[24..40].copy_from_slice(&a.octets()),
        _ => return false,
    }
    d[p.l4 + 2..p.l4 + 4].copy_from_slice(&port.to_be_bytes());
    true
}

pub fn set_src(d: &mut [u8], p: &Parsed, ip: IpAddr, port: u16) -> bool {
    match (p.v6, ip) {
        (false, IpAddr::V4(a)) => d[12..16].copy_from_slice(&a.octets()),
        (true, IpAddr::V6(a)) => d[8..24].copy_from_slice(&a.octets()),
        _ => return false,
    }
    d[p.l4..p.l4 + 2].copy_from_slice(&port.to_be_bytes());
    true
}

/// Turns an outbound UDP packet into the matching inbound reply carrying `payload`:
/// addresses and ports swapped, lengths fixed (checksums are recomputed by WinDivert).
pub fn udp_reply(query: &[u8], p: &Parsed, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.l4 + 8 + payload.len());
    out.extend_from_slice(&query[..p.l4 + 8]);
    out.extend_from_slice(payload);
    if p.v6 {
        let (src, dst) = (query[8..24].to_vec(), query[24..40].to_vec());
        out[8..24].copy_from_slice(&dst);
        out[24..40].copy_from_slice(&src);
        out[7] = 64;
    } else {
        let (src, dst) = (query[12..16].to_vec(), query[16..20].to_vec());
        out[12..16].copy_from_slice(&dst);
        out[16..20].copy_from_slice(&src);
        out[8] = 64;
    }
    out[p.l4..p.l4 + 2].copy_from_slice(&p.dport.to_be_bytes());
    out[p.l4 + 2..p.l4 + 4].copy_from_slice(&p.sport.to_be_bytes());
    out[p.l4 + 4..p.l4 + 6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    set_ip_len(&mut out, p.v6);
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// IPv4 + TCP (20+20) packet to 162.159.128.233:443 with the given payload.
    pub fn ipv4_tcp(payload: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; 40];
        d[0] = 0x45;
        d[8] = 128;
        d[9] = TCP;
        d[12..16].copy_from_slice(&[192, 168, 1, 10]);
        d[16..20].copy_from_slice(&[162, 159, 128, 233]);
        d[20..22].copy_from_slice(&50000u16.to_be_bytes());
        d[22..24].copy_from_slice(&443u16.to_be_bytes());
        d[24..28].copy_from_slice(&1000u32.to_be_bytes());
        d[28..32].copy_from_slice(&7u32.to_be_bytes());
        d[32] = 5 << 4;
        d[33] = 0x18; // PSH+ACK
        d.extend_from_slice(payload);
        set_ip_len(&mut d, false);
        d
    }

    #[test]
    fn parses_ipv4_tcp() {
        let d = ipv4_tcp(b"hello");
        let p = parse(&d).unwrap();
        assert_eq!(p.proto, TCP);
        assert_eq!(p.dport, 443);
        assert_eq!(p.payload(&d), b"hello");
        assert_eq!(p.tcp_seq(&d), 1000);
    }

    #[test]
    fn udp_reply_swaps_endpoints_v4_and_v6() {
        // IPv4 query 192.168.1.10:51000 -> 1.1.1.1:53
        let mut q = vec![0u8; 28];
        q[0] = 0x45;
        q[8] = 128;
        q[9] = UDP;
        q[12..16].copy_from_slice(&[192, 168, 1, 10]);
        q[16..20].copy_from_slice(&[1, 1, 1, 1]);
        q[20..22].copy_from_slice(&51000u16.to_be_bytes());
        q[22..24].copy_from_slice(&53u16.to_be_bytes());
        q.extend_from_slice(b"question");
        q[24..26].copy_from_slice(&16u16.to_be_bytes());
        set_ip_len(&mut q, false);
        let p = parse(&q).unwrap();
        let r = udp_reply(&q, &p, b"a longer answer");
        let rp = parse(&r).unwrap();
        assert_eq!((rp.src.to_string().as_str(), rp.sport), ("1.1.1.1", 53));
        assert_eq!((rp.dst.to_string().as_str(), rp.dport), ("192.168.1.10", 51000));
        assert_eq!(rp.payload(&r), b"a longer answer");
        assert_eq!(be16(&r, 24) as usize, 8 + 15);

        // IPv6 query fe80::2 -> fe80::1
        let mut q6 = vec![0u8; 48];
        q6[0] = 0x60;
        q6[6] = UDP;
        q6[7] = 255;
        q6[8..24].copy_from_slice(&"fe80::2".parse::<Ipv6Addr>().unwrap().octets());
        q6[24..40].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        q6[40..42].copy_from_slice(&52000u16.to_be_bytes());
        q6[42..44].copy_from_slice(&53u16.to_be_bytes());
        q6[44..46].copy_from_slice(&8u16.to_be_bytes());
        set_ip_len(&mut q6, true);
        let p6 = parse(&q6).unwrap();
        let r6 = udp_reply(&q6, &p6, b"ans");
        let rp6 = parse(&r6).unwrap();
        assert_eq!(rp6.src.to_string(), "fe80::1");
        assert_eq!(rp6.dst.to_string(), "fe80::2");
        assert_eq!(rp6.dport, 52000);
        assert_eq!(rp6.payload(&r6), b"ans");
    }

    #[test]
    fn segment_fixes_length_and_seq() {
        let d = ipv4_tcp(b"abcdef");
        let p = parse(&d).unwrap();
        let s = tcp_segment(&d, &p, b"cdef", 1002);
        let q = parse(&s).unwrap();
        assert_eq!(q.payload(&s), b"cdef");
        assert_eq!(q.tcp_seq(&s), 1002);
        assert_eq!(be16(&s, 2) as usize, s.len());
    }
}
