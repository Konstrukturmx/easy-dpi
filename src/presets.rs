//! Named desync presets. A preset sets only the TLS desync technique; DNS fix, resolvers,
//! isolation options and domains stay as the user set them. The first preset is the
//! default and is what worked in the live test (Türk Telekom, 25 Nov 2026).

use crate::config::{Config, SplitAt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preset {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    split: bool,
    split_at: SplitAt,
    reverse_split: bool,
    fake_low_ttl: bool,
    auto_ttl: bool,
    fixed_ttl: u8,
    fake_bad_checksum: bool,
    fake_wrong_seq: bool,
    fake_repeats: u8,
}

pub const PRESETS: &[Preset] = &[
    Preset {
        id: "recommended",
        name: "Recommended (tested)",
        description: "Fake handshake with low TTL, then the real one split after 2 bytes and sent in reverse \
                      (like GoodbyeDPI -5). Worked on Türk Telekom with the DNS fix on.",
        split: true,
        split_at: SplitAt::Bytes(2),
        reverse_split: true,
        fake_low_ttl: true,
        auto_ttl: true,
        fixed_ttl: 5,
        fake_bad_checksum: false,
        fake_wrong_seq: false,
        fake_repeats: 1,
    },
    Preset {
        id: "bad-checksum",
        name: "Fake with bad checksum",
        description: "Fake handshake with a broken TCP checksum instead of a low TTL, then a reversed split \
                      (like GoodbyeDPI -7). Try this if the recommended preset stops working or your route changes.",
        split: true,
        split_at: SplitAt::Bytes(2),
        reverse_split: true,
        fake_low_ttl: false,
        auto_ttl: true,
        fixed_ttl: 5,
        fake_bad_checksum: true,
        fake_wrong_seq: false,
        fake_repeats: 1,
    },
    Preset {
        id: "seq-checksum",
        name: "Fake with old SEQ + bad checksum",
        description: "Two fakes: one with an out-of-window sequence number, one with a broken checksum, then a \
                      reversed split (like GoodbyeDPI -9, its default).",
        split: true,
        split_at: SplitAt::Bytes(2),
        reverse_split: true,
        fake_low_ttl: false,
        auto_ttl: true,
        fixed_ttl: 5,
        fake_bad_checksum: true,
        fake_wrong_seq: true,
        fake_repeats: 1,
    },
    Preset {
        id: "split-host",
        name: "Split inside host name",
        description: "Cut the handshake in the middle of the target host name, with a low-TTL fake first. \
                      For DPI that reassembles the first bytes but not the whole name.",
        split: true,
        split_at: SplitAt::MidSni,
        reverse_split: false,
        fake_low_ttl: true,
        auto_ttl: true,
        fixed_ttl: 5,
        fake_bad_checksum: false,
        fake_wrong_seq: false,
        fake_repeats: 1,
    },
    Preset {
        id: "split-only",
        name: "Split only (lightest)",
        description: "No fake packets; only the reversed 2-byte split. Least intrusive; works only against simple DPI.",
        split: true,
        split_at: SplitAt::Bytes(2),
        reverse_split: true,
        fake_low_ttl: false,
        auto_ttl: true,
        fixed_ttl: 5,
        fake_bad_checksum: false,
        fake_wrong_seq: false,
        fake_repeats: 1,
    },
    Preset {
        id: "aggressive",
        name: "Aggressive (all fakes, sent twice)",
        description: "Low-TTL, bad-checksum and old-SEQ fakes, each sent twice, then a reversed split inside the \
                      host name. For stubborn DPI; sends the most extra packets.",
        split: true,
        split_at: SplitAt::MidSni,
        reverse_split: true,
        fake_low_ttl: true,
        auto_ttl: true,
        fixed_ttl: 5,
        fake_bad_checksum: true,
        fake_wrong_seq: true,
        fake_repeats: 2,
    },
];

pub fn default_preset() -> &'static Preset {
    &PRESETS[0]
}

pub fn by_id(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.id == id)
}

/// The preset the config currently matches, or `None` for custom settings.
pub fn current(cfg: &Config) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.matches(cfg))
}

impl Preset {
    pub fn apply(&self, c: &mut Config) {
        c.split = self.split;
        c.split_at = self.split_at;
        c.reverse_split = self.reverse_split;
        c.fake_low_ttl = self.fake_low_ttl;
        c.auto_ttl = self.auto_ttl;
        c.fixed_ttl = self.fixed_ttl;
        c.fake_bad_checksum = self.fake_bad_checksum;
        c.fake_wrong_seq = self.fake_wrong_seq;
        c.fake_repeats = self.fake_repeats;
    }

    pub fn matches(&self, c: &Config) -> bool {
        // TTL settings only matter when the low-TTL fake is on
        let ttl_same = !self.fake_low_ttl || (c.auto_ttl == self.auto_ttl && c.fixed_ttl == self.fixed_ttl);
        c.split == self.split
            && (!self.split || (c.split_at == self.split_at && c.reverse_split == self.reverse_split))
            && c.fake_low_ttl == self.fake_low_ttl
            && ttl_same
            && c.fake_bad_checksum == self.fake_bad_checksum
            && c.fake_wrong_seq == self.fake_wrong_seq
            && c.fake_repeats.max(1) == self.fake_repeats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_the_tested_preset() {
        let c = Config::default();
        assert_eq!(current(&c).map(|p| p.id), Some("recommended"));
        assert!(c.dns_fix, "the tested setup needs the DNS fix");
        assert!(c.start_on_launch);
    }

    #[test]
    fn every_preset_round_trips_and_is_distinct() {
        for p in PRESETS {
            let mut c = Config::default();
            p.apply(&mut c);
            assert_eq!(current(&c).map(|x| x.id), Some(p.id), "{}", p.id);
            assert_eq!(by_id(p.id), Some(p));
        }
    }

    #[test]
    fn presets_leave_dns_and_isolation_alone() {
        let mut c = Config { dns_fix: false, app_only: true, ..Config::default() };
        by_id("aggressive").unwrap().apply(&mut c);
        assert!(!c.dns_fix && c.app_only);
    }

    #[test]
    fn manual_change_becomes_custom() {
        let c = Config { fake_repeats: 3, ..Config::default() };
        assert_eq!(current(&c), None);
    }
}
