//! Minimal TLS ClientHello parsing (SNI only) and a fake ClientHello generator.

/// Result of looking for the SNI in the first TCP segment of a ClientHello.
#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    /// SNI found at `payload[offset..offset + len]` (no allocation; use [`Hello::host`]).
    Sni { offset: usize, len: usize },
    /// The ClientHello is complete in this segment but has no SNI.
    NoSni,
    /// The segment ended before the SNI was reached. Large post-quantum ClientHellos
    /// (Chromium/Electron) span two TCP segments, and extension order is randomized.
    Truncated,
    /// Not a ClientHello.
    NotHello,
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.b.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        if self.pos + n > self.b.len() {
            return None;
        }
        self.pos += n;
        Some(())
    }
}

impl Hello {
    /// The host-name bytes, if this is [`Hello::Sni`].
    pub fn host<'a>(&self, payload: &'a [u8]) -> Option<&'a [u8]> {
        match *self {
            Hello::Sni { offset, len } => payload.get(offset..offset + len),
            _ => None,
        }
    }
}

pub fn parse_client_hello(payload: &[u8]) -> Hello {
    if payload.len() < 6 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
        return Hello::NotHello;
    }
    find_sni(payload).unwrap_or(Hello::Truncated)
}

/// `None` means the segment ended before the SNI (or the end of the extensions) was reached.
fn find_sni(payload: &[u8]) -> Option<Hello> {
    let mut r = Reader { b: payload, pos: 9 }; // 5 record header + 4 handshake header
    r.skip(2 + 32)?; // client_version + random
    let sid = r.u8()? as usize;
    r.skip(sid)?;
    let cs = r.u16()? as usize;
    r.skip(cs)?;
    let comp = r.u8()? as usize;
    r.skip(comp)?;
    let ext_total = r.u16()? as usize;
    let ext_end = r.pos + ext_total;
    while r.pos + 4 <= ext_end {
        let ty = r.u16()?;
        let len = r.u16()? as usize;
        if ty == 0x0000 {
            let _list_len = r.u16()?;
            let name_type = r.u8()?;
            let name_len = r.u16()? as usize;
            let start = r.pos;
            r.skip(name_len)?;
            if name_type != 0 {
                return Some(Hello::NoSni);
            }
            return Some(Hello::Sni { offset: start, len: name_len });
        }
        r.skip(len)?;
    }
    if ext_end <= payload.len() { Some(Hello::NoSni) } else { None }
}

/// Tiny xorshift so the fake's random/session/key bytes differ per packet (no crypto needed).
fn pseudo_random(n: usize) -> Vec<u8> {
    let mut x = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15)
        | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn push_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}

/// A plausible TLS 1.3 ClientHello for `host`, padded to 517 bytes (Chrome's classic size).
/// The DPI box reads it; the server never accepts it (low TTL / bad checksum / old SEQ).
pub fn fake_client_hello(host: &str) -> Vec<u8> {
    client_hello(host, 0)
}

/// A ClientHello as large as a post-quantum browser's (~1.9 KB), so it leaves in two TCP segments
/// with the host name in the second one. That's what the real app sends, and it exercises the
/// hold-and-release path, which a one-packet hello never touches.
pub fn large_client_hello(host: &str) -> Vec<u8> {
    client_hello(host, 1400)
}

/// `lead`: bytes of padding extension placed before the host name (0 = none, total 517 bytes).
fn client_hello(host: &str, lead: usize) -> Vec<u8> {
    let h = host.as_bytes();
    let mut ext = Vec::new();
    if lead > 0 {
        push_u16(&mut ext, 0x0015);
        push_u16(&mut ext, lead as u16);
        ext.resize(ext.len() + lead, 0);
    }
    // server_name
    push_u16(&mut ext, 0x0000);
    push_u16(&mut ext, (h.len() + 5) as u16);
    push_u16(&mut ext, (h.len() + 3) as u16);
    ext.push(0);
    push_u16(&mut ext, h.len() as u16);
    ext.extend_from_slice(h);
    // supported_groups: x25519, secp256r1
    ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // ec_point_formats: uncompressed
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256
    ext.extend_from_slice(&[0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01]);
    // alpn: h2, http/1.1
    ext.extend_from_slice(&[0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08]);
    ext.extend_from_slice(b"http/1.1");
    // supported_versions: TLS 1.3, 1.2
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // key_share: x25519 with 32 pseudo-random bytes
    ext.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    ext.extend_from_slice(&pseudo_random(32));

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&pseudo_random(32)); // random
    body.push(32);
    body.extend_from_slice(&pseudo_random(32)); // legacy session id
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0xc0, 0x2b]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression: null

    // padding extension so the whole record is 517 bytes
    const TARGET: usize = 517;
    let base = 5 + 4 + body.len() + 2 + ext.len();
    if base + 4 < TARGET {
        let pad = TARGET - base - 4;
        push_u16(&mut ext, 0x0015);
        push_u16(&mut ext, pad as u16);
        ext.resize(ext.len() + pad, 0);
    }
    push_u16(&mut body, ext.len() as u16);
    body.extend_from_slice(&ext);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    push_u16(&mut rec, hs.len() as u16);
    rec.extend_from_slice(&hs);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_hello_parses_back() {
        let f = fake_client_hello("www.google.com");
        assert_eq!(f.len(), 517);
        let h = parse_client_hello(&f);
        assert_eq!(h.host(&f), Some(&b"www.google.com"[..]));
    }

    #[test]
    fn large_hello_puts_the_name_in_the_second_segment() {
        let f = large_client_hello("gateway.discord.gg");
        assert_eq!(parse_client_hello(&f).host(&f), Some(&b"gateway.discord.gg"[..]));
        assert!(f.len() > 1460 && f.len() < 2 * 1300, "two segments: {}", f.len());
        assert_eq!(parse_client_hello(&f[..1460]), Hello::Truncated);
    }

    #[test]
    fn truncated_hello_is_reported() {
        let f = fake_client_hello("gateway.discord.gg");
        // cut inside the extensions, before SNI bytes end
        let Hello::Sni { offset, .. } = parse_client_hello(&f) else { panic!() };
        assert_eq!(parse_client_hello(&f[..offset + 3]), Hello::Truncated);
    }

    #[test]
    fn non_hello_is_rejected() {
        assert_eq!(parse_client_hello(b"GET / HTTP/1.1\r\n"), Hello::NotHello);
    }
}
