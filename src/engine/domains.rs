//! Which host names count as "Discord".
//!
//! Starting list only: confirm with a capture (Wireshark: `tls.handshake.extensions_server_name`)
//! and add anything missing through the GUI's "extra domains" box.

pub const TARGET_SUFFIXES: &[&str] = &[
    "discord.com",
    "discordapp.com",
    "discord.gg",
    "discordapp.net",
    "discord.media",
    "discordcdn.com",
    "discord.dev",
    "discord.new",
    "discord.gift",
    "discordstatus.com",
    "dis.gd",
    "discord.co",
    // attachment uploads
    "discord-attachments-uploads-prd.storage.googleapis.com",
];

#[derive(Clone, Debug)]
pub struct DomainSet {
    suffixes: Vec<String>,
}

impl DomainSet {
    pub fn new(extra: &[String]) -> Self {
        let mut suffixes: Vec<String> = TARGET_SUFFIXES.iter().map(|s| s.to_string()).collect();
        for e in extra {
            let e = normalize(e);
            // A bare TLD ("com") or a URL would match far more than intended (or nothing).
            if valid_extra(&e) && !suffixes.contains(&e) {
                suffixes.push(e);
            }
        }
        Self { suffixes }
    }

    /// `true` if `host` equals a listed name or is a subdomain of one.
    pub fn matches(&self, host: &str) -> bool {
        self.matches_bytes(host.as_bytes())
    }

    /// Allocation-free match on raw SNI / DNS bytes (ASCII case-insensitive, trailing dot ignored).
    pub fn matches_bytes(&self, host: &[u8]) -> bool {
        let mut h = host;
        while let [rest @ .., b'.'] = h {
            h = rest;
        }
        self.suffixes.iter().any(|d| {
            let d = d.as_bytes();
            if h.len() < d.len() {
                return false;
            }
            let tail = &h[h.len() - d.len()..];
            tail.eq_ignore_ascii_case(d) && (h.len() == d.len() || h[h.len() - d.len() - 1] == b'.')
        })
    }
}

pub fn normalize(s: &str) -> String {
    s.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase()
}

/// An extra target domain must be a host name with at least two labels (`example.org`).
pub fn valid_extra(normalized: &str) -> bool {
    super::discovery::valid_hostname(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_suffixes_only_on_label_boundaries() {
        let d = DomainSet::new(&[]);
        assert!(d.matches("discord.com"));
        assert!(d.matches("gateway.discord.gg"));
        assert!(d.matches("CDN.DiscordApp.com."));
        assert!(d.matches("frankfurt1234.discord.media"));
        assert!(!d.matches("notdiscord.com"));
        assert!(!d.matches("discord.com.evil.net"));
        assert!(!d.matches("google.com"));
        assert!(d.matches_bytes(b"Media.DiscordApp.NET"));
        assert!(!d.matches_bytes(b""));
    }

    #[test]
    fn extra_domains_are_added() {
        let d = DomainSet::new(&["*.Example.org".into()]);
        assert!(d.matches("a.example.org"));
    }

    #[test]
    fn bare_tlds_and_urls_are_never_added() {
        let d = DomainSet::new(&["com".into(), "https://x.org/".into(), "a b.net".into()]);
        assert!(!d.matches("google.com"), "a bare TLD would target every .com site");
        assert!(!d.matches("x.org"));
        assert!(valid_extra("cdn.example.net") && !valid_extra("net") && !valid_extra("x.org/path"));
    }
}
