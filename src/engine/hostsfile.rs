//! Hosts-file DNS fix.
//!
//! The WinDivert DNS fix can only correct poisoned lookups it actually *sees* as outbound
//! UDP/53 packets. On some machines it never does: a security product or VPN that owns DNS
//! (Kaspersky's network filter was observed doing exactly this), DNS sent over IPv6 to the
//! router, or the Windows DNS client talking to a local proxy over loopback — all bypass the
//! divert. The Windows `hosts` file sits in front of every one of those paths, so pinning the
//! the real target IPs there defeats the poisoning no matter who owns DNS.
//!
//! It stays narrow and reversible: only the exact target names below are written, inside a
//! clearly marked block that is rewritten on Start and removed on Stop/exit. It never touches
//! any line outside that block.

use crate::engine::dns;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

pub const BEGIN: &str = "# >>> easy-dpi (auto-generated; removed when the engine stops) >>>";
pub const END: &str = "# <<< easy-dpi <<<";

/// Exact target host names to pin. The `hosts` file has no wildcards, so dynamic voice
/// servers (per-region media hosts) can't be covered here; those rely on the WinDivert fix
/// where it works. These cover connect, login, the updater, the gateway and media/CDN.
pub const PINNED: &[&str] = &[
    "discord.com",
    "www.discord.com",
    "ptb.discord.com",
    "canary.discord.com",
    "updates.discord.com",
    "discordapp.com",
    "www.discordapp.com",
    "gateway.discord.gg",
    "discord.gg",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "cdn.discord.com",
    "discordstatus.com",
    "status.discord.com",
];

/// `%SystemRoot%\System32\drivers\etc\hosts`.
pub fn path() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32").join("drivers").join("etc").join("hosts")
}

fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(17 + name.len());
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    b.extend_from_slice(&1u16.to_be_bytes()); // one question
    b.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        b.push(label.len() as u8);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    b.extend_from_slice(&1u16.to_be_bytes()); // A
    b.extend_from_slice(&1u16.to_be_bytes()); // IN
    b
}

/// Resolves one name to its IPv4 answers over the unfiltered resolvers, in order.
fn resolve(name: &str, resolvers: &[SocketAddr]) -> Vec<Ipv4Addr> {
    for &server in resolvers {
        if let Some(ips) = query_via(name, server)
            && !ips.is_empty()
        {
            return ips;
        }
    }
    Vec::new()
}

fn query_via(name: &str, server: SocketAddr) -> Option<Vec<Ipv4Addr>> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(800))).ok()?;
    let id = (std::process::id() as u16) ^ 0x7c3a;
    sock.send_to(&build_query(id, name), server).ok()?;
    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    let m = dns::parse(&buf[..n])?;
    Some(m.answers.into_iter().filter_map(|ip| if let IpAddr::V4(v4) = ip { Some(v4) } else { None }).collect())
}

/// Everything in `text` except our block (BEGIN..END inclusive). Line endings normalised to CRLF.
fn strip_block(text: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for line in text.lines() {
        let t = line.trim();
        if t == BEGIN {
            skip = true;
            continue;
        }
        if t == END {
            skip = false;
            continue;
        }
        if !skip {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out
}

/// Renders the full file: the user's lines, then our block (only if `entries` is non-empty).
pub fn render(existing: &str, entries: &[(String, Ipv4Addr)]) -> String {
    let mut base = strip_block(existing);
    while base.ends_with("\r\n\r\n") {
        base.truncate(base.len() - 2);
    }
    if entries.is_empty() {
        return base;
    }
    if !base.is_empty() && !base.ends_with("\r\n") {
        base.push_str("\r\n");
    }
    base.push_str(BEGIN);
    base.push_str("\r\n");
    for (name, ip) in entries {
        base.push_str(&format!("{ip}\t{name}\r\n"));
    }
    base.push_str(END);
    base.push_str("\r\n");
    base
}

fn write_file(text: &str) -> io::Result<()> {
    // Write beside the real file, then copy over it, so a crash can't leave hosts half-written.
    let p = path();
    let tmp = p.with_extension("ddpi.tmp");
    std::fs::write(&tmp, text)?;
    let r = std::fs::copy(&tmp, &p).map(|_| ());
    let _ = std::fs::remove_file(&tmp);
    r
}

/// Resolves every pinned name and writes the block. Returns how many names were pinned.
/// Names that don't resolve are left out (so a stale poisoned entry is never written).
pub fn apply(resolvers: &[SocketAddr]) -> io::Result<Vec<(String, Ipv4Addr)>> {
    let mut entries = Vec::new();
    for &name in PINNED {
        if let Some(&ip) = resolve(name, resolvers).first() {
            entries.push((name.to_string(), ip));
        }
    }
    // Only rewrite the file when we actually resolved something; never wipe a working block
    // with an empty one just because the resolvers were briefly unreachable.
    if !entries.is_empty() {
        let existing = std::fs::read_to_string(path()).unwrap_or_default();
        write_file(&render(&existing, &entries))?;
    }
    Ok(entries)
}

/// Removes our block, leaving every other line untouched. Safe to call when none exists.
pub fn remove() -> io::Result<()> {
    let p = path();
    let Ok(existing) = std::fs::read_to_string(&p) else { return Ok(()) };
    if existing.contains(BEGIN) {
        write_file(&render(&existing, &[]))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn query_is_a_well_formed_a_question() {
        let q = build_query(0x2222, "discord.com");
        assert_eq!(&q[..2], &[0x22, 0x22]);
        assert_eq!(&q[2..6], &[0x01, 0x00, 0x00, 0x01]);
        assert_eq!(&q[12..13], &[7]);
        assert_eq!(&q[13..20], b"discord");
        assert_eq!(&q[q.len() - 4..], &[0, 1, 0, 1]);
    }

    #[test]
    fn render_adds_a_marked_block_and_keeps_user_lines() {
        let existing = "127.0.0.1\tlocalhost\r\n::1\tlocalhost\r\n";
        let out = render(existing, &[("discord.com".into(), ip("162.159.128.233"))]);
        assert!(out.contains("127.0.0.1\tlocalhost"));
        assert!(out.contains(BEGIN) && out.contains(END));
        assert!(out.contains("162.159.128.233\tdiscord.com"));
    }

    #[test]
    fn render_is_idempotent_and_replaces_the_old_block() {
        let existing = "10.0.0.1\tkeep.me\r\n";
        let first = render(existing, &[("discord.com".into(), ip("1.1.1.1"))]);
        let second = render(&first, &[("discord.com".into(), ip("2.2.2.2"))]);
        assert_eq!(second.matches(BEGIN).count(), 1, "one block only");
        assert!(second.contains("2.2.2.2\tdiscord.com"));
        assert!(!second.contains("1.1.1.1"), "old pin gone");
        assert!(second.contains("10.0.0.1\tkeep.me"), "user line kept");
    }

    #[test]
    fn removing_restores_the_original_lines() {
        let existing = "127.0.0.1\tlocalhost\r\n";
        let with = render(existing, &[("discord.com".into(), ip("1.2.3.4"))]);
        let without = render(&with, &[]);
        assert!(!without.contains(BEGIN) && !without.contains("discord.com"));
        assert!(without.contains("127.0.0.1\tlocalhost"));
    }

    #[test]
    fn empty_entries_never_add_a_block() {
        assert!(!render("a\tb\r\n", &[]).contains(BEGIN));
    }
}
