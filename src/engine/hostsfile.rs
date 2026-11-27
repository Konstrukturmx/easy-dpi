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
/// A BEGIN without a later END (hand edit, truncation) only loses the marker line itself:
/// the lines after it are the user's and are kept.
fn strip_block(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if t == BEGIN {
            if let Some(end) = lines[i + 1..].iter().position(|l| l.trim() == END) {
                i += end + 2; // skip BEGIN..=END
            } else {
                i += 1; // orphan marker: drop it, keep everything after
            }
            continue;
        }
        if t != END {
            out.push_str(lines[i]);
            out.push_str("\r\n");
        }
        i += 1;
    }
    out
}

/// Reads the hosts file. Refuses (instead of guessing) when it can't be read or isn't UTF-8,
/// so a locked or legacy-encoded file is never replaced by one that lost the user's lines.
fn read_existing() -> io::Result<Option<String>> {
    match std::fs::read(path()) {
        Ok(bytes) => {
            let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes).to_vec();
            String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the hosts file isn't UTF-8 text; left untouched"))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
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

/// At most this many runtime-discovered names are pinned in addition to `PINNED`.
pub const MAX_EXTRA: usize = 48;

/// The names to pin: `PINNED`, then valid, distinct `extra` names (bounded by `MAX_EXTRA`).
pub fn names_to_pin(extra: &[String]) -> Vec<String> {
    let mut out: Vec<String> = PINNED.iter().map(|s| (*s).to_string()).collect();
    for e in extra {
        if out.len() >= PINNED.len() + MAX_EXTRA {
            break;
        }
        // Discovered names come from the network; only well-formed host names reach the file.
        if crate::engine::discovery::valid_hostname(e) && !out.contains(e) {
            out.push(e.clone());
        }
    }
    out
}

/// Resolves every name to pin and writes the block. Returns the entries written.
/// Names that don't resolve are left out (so a stale poisoned entry is never written).
/// `keep_going` is checked between lookups so Stop never waits for a slow resolver round.
pub fn apply(resolvers: &[SocketAddr], extra: &[String], keep_going: &dyn Fn() -> bool) -> io::Result<Vec<(String, Ipv4Addr)>> {
    let mut entries = Vec::new();
    for name in names_to_pin(extra) {
        if !keep_going() {
            return Ok(Vec::new()); // stopping: don't write a partial block
        }
        if let Some(&ip) = resolve(&name, resolvers).first() {
            entries.push((name, ip));
        }
    }
    // Only rewrite the file when we actually resolved something; never wipe a working block
    // with an empty one just because the resolvers were briefly unreachable.
    if !entries.is_empty() {
        let existing = read_existing()?.unwrap_or_default();
        let text = render(&existing, &entries);
        if text != existing {
            write_file(&text)?;
        }
    }
    Ok(entries)
}

/// Removes our block, leaving every other line untouched. Safe to call when none exists.
/// Returns whether the file changed.
pub fn remove() -> io::Result<bool> {
    let Some(existing) = read_existing()? else { return Ok(false) };
    if !existing.lines().any(|l| l.trim() == BEGIN) {
        return Ok(false);
    }
    write_file(&render(&existing, &[]))?;
    Ok(true)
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
    fn discovered_names_are_validated_deduplicated_and_bounded() {
        let extra: Vec<String> = vec![
            "frankfurt1.discord.media".into(),
            "discord.com".into(),                     // already pinned
            "bad name\r\n1.2.3.4 evil.com".into(),    // would inject a hosts line
            "frankfurt1.discord.media".into(),        // duplicate
        ];
        let names = names_to_pin(&extra);
        assert_eq!(names.len(), PINNED.len() + 1);
        assert_eq!(names.last().unwrap(), "frankfurt1.discord.media");
        let many: Vec<String> = (0..200).map(|i| format!("v{i}.discord.media")).collect();
        assert_eq!(names_to_pin(&many).len(), PINNED.len() + MAX_EXTRA);
    }

    #[test]
    fn an_orphan_begin_marker_never_eats_the_users_lines() {
        let broken = format!("127.0.0.1\tlocalhost\r\n{BEGIN}\r\n1.2.3.4\tdiscord.com\r\n10.0.0.5\tmy.nas\r\n");
        let out = render(&broken, &[]);
        assert!(!out.contains(BEGIN));
        assert!(out.contains("10.0.0.5\tmy.nas") && out.contains("127.0.0.1\tlocalhost"));
        // a complete block after an orphan marker is still removed
        let two = format!("{BEGIN}\r\na\tb\r\n{BEGIN}\r\n1.1.1.1\tdiscord.com\r\n{END}\r\nkeep\tme\r\n");
        let out = render(&two, &[]);
        assert!(!out.contains("discord.com") && out.contains("keep\tme"));
    }

    #[test]
    fn empty_entries_never_add_a_block() {
        assert!(!render("a\tb\r\n", &[]).contains(BEGIN));
    }
}
