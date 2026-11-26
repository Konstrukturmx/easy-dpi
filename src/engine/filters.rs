//! WinDivert kernel filters. These decide what ever reaches user space, so they are kept narrow.
//! The tests compile and evaluate them with WinDivert's own filter helpers (no driver, no admin).

/// Outbound TLS ClientHello starts, plus packets that *could* be the second half of a
/// large hello: data packets that don't start with a TLS record header, and that are either
/// the end of an application write (PSH) or small. Typical HTTPS data (records starting
/// 0x17 0x03 0x03), full-size bulk segments, and every inbound packet never match.
pub const TLS: &str = "outbound and !loopback and !impostor and tcp.DstPort == 443 and tcp.PayloadLength > 0 and (\
     (tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01) \
     or (tcp.PayloadLength > 1 and (tcp.Psh or tcp.PayloadLength < 1000) and \
         (tcp.Payload[0] < 0x14 or tcp.Payload[0] > 0x17 or tcp.Payload[1] != 0x03 or tcp.Payload[2] > 0x04)))";
// (WinDivert's parser rejects `!( ... )`, so "not a TLS record header" is written out with De Morgan.)

/// Copies of SYN-ACKs from :443, to measure hop distance for the low-TTL fake.
pub const SYNACK: &str = "inbound and !loopback and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack";

/// Socket-layer connect/close events of TCP connections to :443 (process ids for app-only mode).
pub const SOCKET: &str = "!loopback and tcp and remotePort == 443 and (event == CONNECT or event == CLOSE)";

/// Copies of DNS replies (for the optional IP fallback).
pub const DNS_SEEN: &str = "inbound and !loopback and udp and udp.SrcPort == 53";

/// Outbound DNS queries, except the app's own resolver socket (`proxy_port`).
/// Replies are injected by the app, so no inbound packets are diverted.
pub fn dns_fix(proxy_port: u16) -> String {
    format!("outbound and !loopback and !impostor and udp and udp.DstPort == 53 and udp.SrcPort != {proxy_port}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::packet::{set_ip_len, tests::ipv4_tcp};
    use crate::engine::tls;
    use std::ffi::{CStr, CString, c_char};
    use windivert_sys::address::WINDIVERT_ADDRESS;
    use windivert_sys::{WinDivertHelperCompileFilter, WinDivertHelperEvalFilter, WinDivertLayer};

    fn compile(filter: &str, layer: WinDivertLayer) -> Result<(), String> {
        let f = CString::new(filter).unwrap();
        let mut obj = vec![0 as c_char; 8192];
        let mut err: *const c_char = std::ptr::null();
        let mut pos = 0u32;
        let ok = unsafe {
            WinDivertHelperCompileFilter(f.as_ptr(), layer, obj.as_mut_ptr(), obj.len() as u32, &mut err, &mut pos)
        };
        if ok != 0 {
            Ok(())
        } else {
            let msg = if err.is_null() { "?".into() } else { unsafe { CStr::from_ptr(err) }.to_string_lossy().into_owned() };
            Err(format!("{msg} at {pos}: {filter}"))
        }
    }

    fn matches(filter: &str, packet: &[u8], outbound: bool) -> bool {
        let f = CString::new(filter).unwrap();
        let mut addr = WINDIVERT_ADDRESS::default();
        addr.set_layer(WinDivertLayer::Network);
        addr.set_outbound(outbound);
        let r = unsafe { WinDivertHelperEvalFilter(f.as_ptr(), packet.as_ptr().cast(), packet.len() as u32, &addr) };
        r != 0
    }

    fn with_flags(mut d: Vec<u8>, flags: u8) -> Vec<u8> {
        d[33] = flags;
        set_ip_len(&mut d, false);
        d
    }

    #[test]
    fn every_filter_compiles() {
        compile(TLS, WinDivertLayer::Network).unwrap();
        compile(SYNACK, WinDivertLayer::Network).unwrap();
        compile(DNS_SEEN, WinDivertLayer::Network).unwrap();
        compile(&dns_fix(50123), WinDivertLayer::Network).unwrap();
        compile(SOCKET, WinDivertLayer::Socket).unwrap();
    }

    #[test]
    fn tls_filter_takes_hellos_and_possible_second_halves_only() {
        let hello = tls::fake_client_hello("gateway.discord.gg");
        assert!(matches(TLS, &ipv4_tcp(&hello), true), "ClientHello start");
        assert!(!matches(TLS, &ipv4_tcp(&hello), false), "inbound never");

        // second half of a large hello: random-looking bytes, end of the write (PSH)
        let tail: Vec<u8> = (0..400u32).map(|i| (i * 37 + 11) as u8).collect();
        assert!(matches(TLS, &with_flags(ipv4_tcp(&tail), 0x18), true), "possible continuation");

        // ordinary HTTPS data: starts with an application-data record header
        let mut app = vec![0x17, 0x03, 0x03, 0x01, 0x00];
        app.resize(300, 0xAB);
        assert!(!matches(TLS, &with_flags(ipv4_tcp(&app), 0x18), true), "app data record");

        // full-size bulk segment in the middle of a record (no PSH)
        let bulk: Vec<u8> = (0..1460u32).map(|i| (i * 13 + 5) as u8).collect();
        assert!(!matches(TLS, &with_flags(ipv4_tcp(&bulk), 0x10), true), "bulk segment");

        // pure ACK, and a 1-byte TCP keepalive
        assert!(!matches(TLS, &with_flags(ipv4_tcp(&[]), 0x10), true), "empty ACK");
        assert!(!matches(TLS, &with_flags(ipv4_tcp(&[0]), 0x10), true), "keepalive");
    }

    #[test]
    fn dns_fix_filter_skips_the_apps_own_socket() {
        assert!(dns_fix(50123).ends_with("udp.SrcPort != 50123"));
    }

    fn ipv4_udp(dst_port: u16, src_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; 28];
        d[0] = 0x45;
        d[8] = 128;
        d[9] = 17; // UDP
        d[12..16].copy_from_slice(&[192, 168, 1, 10]);
        d[16..20].copy_from_slice(&[8, 8, 8, 8]);
        d[20..22].copy_from_slice(&src_port.to_be_bytes());
        d[22..24].copy_from_slice(&dst_port.to_be_bytes());
        d[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        d.extend_from_slice(payload);
        set_ip_len(&mut d, false);
        d
    }

    #[test]
    fn dns_fix_matches_a_real_outbound_udp53_query() {
        let q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07discord\x03com\x00\x00\x01\x00\x01";
        // an ordinary outbound DNS query (ephemeral src port) must match
        assert!(matches(&dns_fix(50123), &ipv4_udp(53, 40000, q), true), "outbound udp/53 should match");
        // the app's own resolver socket must NOT be re-captured
        assert!(!matches(&dns_fix(50123), &ipv4_udp(53, 50123, q), true), "own socket excluded");
        // inbound and non-53 never match
        assert!(!matches(&dns_fix(50123), &ipv4_udp(53, 40000, q), false), "inbound never");
        assert!(!matches(&dns_fix(50123), &ipv4_udp(443, 40000, q), true), "udp/443 never");
    }
}
