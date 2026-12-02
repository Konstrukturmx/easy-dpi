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
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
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
    "discordstatus.com",
    "status.discord.com",
];

/// `%SystemRoot%\System32\drivers\etc\hosts`.
pub fn path() -> PathBuf {
    crate::winpath::system32().join("drivers").join("etc").join("hosts")
}

const LOOKUP_TIMEOUT: Duration = Duration::from_millis(800);
/// Lookups running at the same time.
const LOOKUP_WORKERS: usize = 8;

/// Resolves one name over the unfiltered resolvers, in order. `None` = nobody answered;
/// an empty list = the name has no IPv4 address.
fn resolve(name: &str, resolvers: &[SocketAddr]) -> Option<Vec<Ipv4Addr>> {
    let mut answered = None;
    for &server in resolvers {
        match dns::query_a(name, server, LOOKUP_TIMEOUT) {
            Some(ips) if !ips.is_empty() => return Some(ips),
            Some(none) => answered = Some(none),
            None => {}
        }
    }
    answered
}

/// `f` of every item, a few at a time, results in order.
fn parallel<T: Send>(items: &[String], f: impl Fn(&str) -> Option<T> + Sync) -> Vec<Option<T>> {
    let next = AtomicUsize::new(0);
    let mut out: Vec<Option<T>> = items.iter().map(|_| None).collect();
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..LOOKUP_WORKERS.min(items.len()))
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(i) else { return mine };
                        mine.push((i, f(item)));
                    }
                })
            })
            .collect();
        for (i, r) in workers.into_iter().filter_map(|w| w.join().ok()).flatten() {
            out[i] = r;
        }
    });
    out
}

/// Which address to pin. The target's DNS rotates its answers on every lookup, so "the first one"
/// would rewrite the hosts file every round: the pinned address stays while it's still among the
/// answers (or nobody answered this time), otherwise the lowest one is taken.
fn choose(previous: Option<Ipv4Addr>, answers: Option<&[Ipv4Addr]>) -> Option<Ipv4Addr> {
    match (previous, answers) {
        (prev, None) => prev,
        (Some(p), Some(a)) if a.contains(&p) => Some(p),
        (_, Some(a)) => a.iter().min().copied(),
    }
}

/// The entries of our block in `text`.
fn pinned_in(text: &str) -> HashMap<String, Ipv4Addr> {
    let mut lines = text.lines().map(str::trim);
    if !lines.any(|l| l == BEGIN) {
        return HashMap::new();
    }
    lines
        .take_while(|l| *l != END)
        .filter_map(|l| {
            let (ip, name) = l.split_once('\t')?;
            Some((name.trim().to_string(), ip.parse().ok()?))
        })
        .collect()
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

/// The names to pin: `PINNED`, then valid, distinct `extra` names (bounded by `MAX_EXTRA`). The
/// extras are sorted: `extra` comes in recency order, which changes all the time, and a different
/// order would mean rewriting the file.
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
    out[PINNED.len()..].sort_unstable();
    out
}

/// Resolves every name to pin and writes the block if it changed. Returns the pinned entries.
/// `keep_going` is checked between lookups so Stop never waits for a slow resolver round.
pub fn apply(
    resolvers: &[SocketAddr],
    extra: &[String],
    keep_going: &(dyn Fn() -> bool + Sync),
) -> io::Result<Vec<(String, Ipv4Addr)>> {
    let names = names_to_pin(extra);
    let answers = parallel(&names, |n| if keep_going() { resolve(n, resolvers) } else { None });
    if !keep_going() {
        return Ok(Vec::new()); // stopping: don't write a partial block
    }
    let existing = read_existing()?.unwrap_or_default();
    let previous = pinned_in(&existing);
    let entries: Vec<(String, Ipv4Addr)> = names
        .into_iter()
        .zip(answers)
        .filter_map(|(name, a)| {
            let ip = choose(previous.get(&name).copied(), a.as_deref())?;
            Some((name, ip))
        })
        .collect();
    // Only rewrite the file when there is something to pin; never wipe a working block
    // with an empty one just because the resolvers were briefly unreachable.
    if !entries.is_empty() {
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
    fn rotating_answers_do_not_rewrite_the_file() {
        let (a, b, c) = (ip("162.159.128.233"), ip("162.159.135.232"), ip("162.159.138.232"));
        assert_eq!(choose(None, Some(&[c, a, b])), Some(a), "lowest, whatever the order");
        assert_eq!(choose(Some(b), Some(&[c, a, b])), Some(b), "still valid: kept");
        assert_eq!(choose(Some(b), Some(&[c, a])), Some(a), "gone: replaced");
        assert_eq!(choose(Some(b), None), Some(b), "nobody answered: kept");
        assert_eq!(choose(Some(b), Some(&[])), None, "the name has no address any more");
        assert_eq!(choose(None, None), None);
        // the same round in another order renders the same file
        let first = render("127.0.0.1\tlocalhost\r\n", &[("discord.com".into(), choose(None, Some(&[c, a])).unwrap())]);
        let prev = pinned_in(&first);
        let again = choose(prev.get("discord.com").copied(), Some(&[a, c]));
        assert_eq!(render(&first, &[("discord.com".into(), again.unwrap())]), first);
        // recency order of learned names doesn't matter either
        let n = |v: &[&str]| names_to_pin(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(n(&["b.discord.media", "a.discord.media"]), n(&["a.discord.media", "b.discord.media"]));
    }

    #[test]
    fn only_our_own_block_is_read_back() {
        let t = format!("9.9.9.9\tdiscord.com\r\n{BEGIN}\r\n1.2.3.4\tdiscord.gg\r\n{END}\r\n8.8.8.8\tdis.gd\r\n");
        assert_eq!(pinned_in(&t), HashMap::from([("discord.gg".to_string(), ip("1.2.3.4"))]));
        assert!(pinned_in("9.9.9.9\tdiscord.com\r\n").is_empty());
    }

    #[test]
    fn parallel_keeps_order_and_really_overlaps() {
        let items: Vec<String> = (0..20).map(|i| i.to_string()).collect();
        let busy = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let r = parallel(&items, |s| {
            peak.fetch_max(busy.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(20));
            busy.fetch_sub(1, Ordering::SeqCst);
            s.parse::<usize>().ok()
        });
        assert_eq!(r, (0..20).map(Some).collect::<Vec<_>>());
        let peak = peak.load(Ordering::SeqCst);
        assert!((2..=LOOKUP_WORKERS).contains(&peak), "{peak}");
        assert!(parallel(&[], |_| Some(())).is_empty());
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
