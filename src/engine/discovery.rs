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
use std::collections::{BTreeMap, HashMap};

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
    /// name -> last-seen tick (higher = more recent)
    names: HashMap<String, u64>,
    tick: u64,
    candidates: BTreeMap<String, u32>,
}

impl Discovery {
    /// Starts from previously learned names (most recent first), keeping only valid target names.
    pub fn with_seed(seed: &[String], domains: &DomainSet) -> Self {
        let mut d = Self::default();
        // oldest first, so the first seed entry ends up the most recent
        for s in seed.iter().take(MAX_NAMES).rev() {
            if let Some(n) = normalize(s.as_bytes())
                && domains.matches(&n)
            {
                d.touch(n);
            }
        }
        d
    }

    fn touch(&mut self, name: String) -> bool {
        self.tick += 1;
        let is_new = self.names.insert(name, self.tick).is_none();
        if self.names.len() > MAX_NAMES
            && let Some(oldest) = self.names.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone())
        {
            self.names.remove(&oldest); // forget the least recently seen
        }
        is_new
    }

    /// Records a target host name (refreshing its recency). Returns the name if it was new.
    pub fn learn_target(&mut self, raw: &[u8]) -> Option<String> {
        let n = normalize(raw)?;
        self.touch(n.clone()).then_some(n)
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

    /// Known target names, most recently seen first.
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<(&String, &u64)> = self.names.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1));
        v.into_iter().map(|(k, _)| k.clone()).collect()
    }

    /// Candidates, most used first.
    pub fn candidates(&self) -> Vec<(String, u32)> {
        let mut v: Vec<(String, u32)> = self.candidates.iter().map(|(k, v)| (k.clone(), *v)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    }

    /// The most recently seen learned names besides `already` (up to `limit`), for the hosts file.
    pub fn pin_list(&self, already: &[&str], limit: usize) -> Vec<String> {
        self.names().into_iter().filter(|n| !already.contains(&n.as_str())).take(limit).collect()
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
    fn targets_are_learned_once_and_bounded_by_recency() {
        let mut d = Discovery::default();
        assert_eq!(d.learn_target(b"Frankfurt1.discord.media"), Some("frankfurt1.discord.media".into()));
        assert_eq!(d.learn_target(b"frankfurt1.discord.media."), None, "already known");
        for i in 0..MAX_NAMES + 10 {
            d.learn_target(format!("v{i}.discord.media").as_bytes());
            if i == 5 {
                d.learn_target(b"frankfurt1.discord.media"); // still in use: stays fresh
            }
        }
        let names = d.names();
        assert_eq!(names.len(), MAX_NAMES);
        assert_eq!(names[0], format!("v{}.discord.media", MAX_NAMES + 9), "most recent first");
        assert!(!names.contains(&"v0.discord.media".to_string()), "the least recently seen are forgotten");
    }

    #[test]
    fn seed_keeps_only_valid_target_names_in_order() {
        let dom = DomainSet::new(&[]);
        let seed: Vec<String> = ["frankfurt1.discord.media", "evil.example.com", "bad name.discord.com", "CDN.discordapp.com"].map(String::from).into();
        let d = Discovery::with_seed(&seed, &dom);
        assert_eq!(d.names(), vec!["frankfurt1.discord.media".to_string(), "cdn.discordapp.com".to_string()]);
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
        d.learn_target(b"a.discord.media");
        d.learn_target(b"b.discord.media");
        d.learn_target(b"discord.com");
        assert_eq!(d.pin_list(&["discord.com"], 1), vec!["b.discord.media".to_string()], "most recent unpinned name");
    }
}
