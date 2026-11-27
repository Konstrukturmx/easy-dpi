//! Runtime endpoint discovery.
//!
//! - **Target names**: every target host name seen in a handshake or DNS query (voice servers like
//!   `frankfurt1234.discord.media`, new CDN hosts). Suffix matching already desyncs them; learning
//!   the exact names lets the hosts-file DNS fix pin them too (the hosts file has no wildcards),
//!   so they survive DNS poisoning. They're remembered across restarts.
//! - **Candidates**: host names the target *app's own processes* connect to that are NOT target
//!   domains. They're only shown to the user, who can add one with a click; nothing outside the
//!   target domains is ever changed automatically.

use super::domains::DomainSet;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_NAMES: usize = 256;
pub const MAX_CANDIDATES: usize = 64;

/// A plain DNS host name: 1..=253 chars, at least two labels, each 1..=63 of `[a-z0-9-]`
/// not starting or ending with `-`. Lower-case only (callers normalise first).
pub fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.contains('.')
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Lower-cases raw SNI/DNS bytes and drops a trailing dot; `None` if it isn't a valid host name.
pub fn normalize(raw: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(raw).ok()?.trim_end_matches('.').to_ascii_lowercase();
    valid_hostname(&s).then_some(s)
}

#[derive(Debug, Default, Clone)]
pub struct Discovery {
    names: BTreeSet<String>,
    candidates: BTreeMap<String, u32>,
}

impl Discovery {
    /// Starts from previously learned names, keeping only valid target names.
    pub fn with_seed(seed: &[String], domains: &DomainSet) -> Self {
        let mut d = Self::default();
        for s in seed {
            if d.names.len() >= MAX_NAMES {
                break;
            }
            if let Some(n) = normalize(s.as_bytes())
                && domains.matches(&n)
            {
                d.names.insert(n);
            }
        }
        d
    }

    /// Records a target host name. Returns the name if it was new.
    pub fn learn_target(&mut self, raw: &[u8]) -> Option<String> {
        if self.names.len() >= MAX_NAMES {
            return None;
        }
        let n = normalize(raw)?;
        if self.names.contains(&n) {
            return None;
        }
        self.names.insert(n.clone());
        Some(n)
    }

    /// Records a non-target host name used by the target app. Returns it the first time.
    pub fn learn_candidate(&mut self, raw: &[u8]) -> Option<String> {
        let n = normalize(raw)?;
        if let Some(c) = self.candidates.get_mut(&n) {
            *c = c.saturating_add(1);
            return None;
        }
        if self.candidates.len() >= MAX_CANDIDATES {
            return None;
        }
        self.candidates.insert(n.clone(), 1);
        Some(n)
    }

    pub fn names(&self) -> Vec<String> {
        self.names.iter().cloned().collect()
    }

    /// Candidates, most used first.
    pub fn candidates(&self) -> Vec<(String, u32)> {
        let mut v: Vec<(String, u32)> = self.candidates.iter().map(|(k, v)| (k.clone(), *v)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    }

    /// Learned names worth pinning in the hosts file besides `already` (up to `limit`).
    pub fn pin_list(&self, already: &[&str], limit: usize) -> Vec<String> {
        self.names.iter().filter(|n| !already.contains(&n.as_str())).take(limit).cloned().collect()
    }

    pub fn forget_candidate(&mut self, name: &str) {
        self.candidates.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames_are_validated() {
        for ok in ["discord.com", "frankfurt1234.discord.media", "a-b.c0.discord.gg"] {
            assert!(valid_hostname(ok), "{ok}");
        }
        let long_label = format!("{}.com", "a".repeat(64));
        for bad in ["", "com", "Discord.com", "-a.com", "a-.com", "a..com", "a.com.", "a b.com", "a_b.com", "a.com\r\n1.2.3.4 evil", &long_label] {
            assert!(!valid_hostname(bad), "{bad:?}");
        }
        assert_eq!(normalize(b"Gateway.Discord.GG."), Some("gateway.discord.gg".into()));
        assert_eq!(normalize(&[0xff, b'.', b'c']), None);
    }

    #[test]
    fn targets_are_learned_once_and_bounded() {
        let mut d = Discovery::default();
        assert_eq!(d.learn_target(b"Frankfurt1.discord.media"), Some("frankfurt1.discord.media".into()));
        assert_eq!(d.learn_target(b"frankfurt1.discord.media."), None, "already known");
        for i in 0..MAX_NAMES + 10 {
            d.learn_target(format!("v{i}.discord.media").as_bytes());
        }
        assert_eq!(d.names().len(), MAX_NAMES);
    }

    #[test]
    fn seed_keeps_only_valid_target_names() {
        let dom = DomainSet::new(&[]);
        let seed: Vec<String> = ["frankfurt1.discord.media", "evil.example.com", "bad name.discord.com", "CDN.discordapp.com"].map(String::from).into();
        let d = Discovery::with_seed(&seed, &dom);
        assert_eq!(d.names(), vec!["cdn.discordapp.com".to_string(), "frankfurt1.discord.media".to_string()]);
    }

    #[test]
    fn candidates_are_counted_and_sorted() {
        let mut d = Discovery::default();
        assert!(d.learn_candidate(b"sentry.io").is_some());
        d.learn_candidate(b"tenor.googleapis.com");
        d.learn_candidate(b"tenor.googleapis.com");
        assert!(d.learn_candidate(b"sentry.io").is_none());
        d.learn_candidate(b"tenor.googleapis.com");
        assert_eq!(d.candidates()[0], ("tenor.googleapis.com".to_string(), 3));
        d.forget_candidate("sentry.io");
        assert_eq!(d.candidates().len(), 1);
        for i in 0..MAX_CANDIDATES + 5 {
            d.learn_candidate(format!("h{i}.example.net").as_bytes());
        }
        assert_eq!(d.candidates().len(), MAX_CANDIDATES);
    }

    #[test]
    fn pin_list_skips_already_pinned_names() {
        let mut d = Discovery::default();
        d.learn_target(b"discord.com");
        d.learn_target(b"a.discord.media");
        d.learn_target(b"b.discord.media");
        assert_eq!(d.pin_list(&["discord.com"], 1), vec!["a.discord.media".to_string()]);
    }
}
