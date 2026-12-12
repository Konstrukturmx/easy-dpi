use serde::{Deserialize, Serialize};
use std::net::{SocketAddr, SocketAddrV4};
use std::path::PathBuf;

/// Where the ClientHello is cut when `split` is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitAt {
    /// Cut after N payload bytes (GoodbyeDPI `-e N`).
    Bytes(u16),
    /// Cut in the middle of the SNI host name (like `--frag-by-sni`, but inside the name).
    MidSni,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    // --- TLS ClientHello desync (only for target host names) ---
    /// Send the ClientHello as two TCP segments.
    pub split: bool,
    pub split_at: SplitAt,
    /// Send the second segment first (GoodbyeDPI `--reverse-frag`).
    pub reverse_split: bool,
    /// Send a fake ClientHello with a TTL that expires before the server.
    pub fake_low_ttl: bool,
    /// Compute that TTL from the server's SYN-ACK (GoodbyeDPI `--auto-ttl`), else use `fixed_ttl`.
    pub auto_ttl: bool,
    pub fixed_ttl: u8,
    /// Send a fake ClientHello with a broken TCP checksum (`--wrong-chksum`).
    pub fake_bad_checksum: bool,
    /// Send a fake ClientHello with SEQ/ACK in the past (`--wrong-seq`).
    pub fake_wrong_seq: bool,
    /// How many times each fake is sent.
    pub fake_repeats: u8,
    /// Host name written into the fake ClientHello.
    pub fake_sni: String,

    // --- Isolation ---
    /// Only change connections opened by the target app's own executables (`engine::process::TARGET_PROCESSES`)
    /// (in addition to the host-name match). Doesn't work for the target in a browser.
    pub app_only: bool,
    /// When the host name can't be read even after waiting for the handshake's second packet,
    /// match by destination IP (IPs that only target names resolved to). Off = strict name-only.
    pub ip_fallback: bool,

    // --- DNS fix (opt-in; only queries for target names are redirected) ---
    pub dns_fix: bool,
    /// IPv4 resolvers as `ip:port`, tried in order. Their ports must not be filtered by the ISP
    /// (port 53 is): Yandex answers on 1253, OpenDNS on 443.
    pub dns_servers: Vec<String>,
    /// Run `ipconfig /flushdns` (whole system) on Start, so cached poisoned target entries go away.
    pub flush_dns_on_start: bool,

    /// Extra host-name suffixes treated as the target.
    pub extra_domains: Vec<String>,

    // --- App behaviour ---
    /// Log every desync/DNS redirect (off: only start/stop/errors).
    pub verbose_log: bool,
    /// Start the engine every time the app launches (at logon or by hand).
    pub start_on_launch: bool,
    /// Engine state at last exit/stop; restored on launch when `start_on_launch` is off.
    pub was_running: bool,
    /// Start the target app once the engine is running.
    pub launch_target: bool,
    /// Empty = the first installed channel found by `launcher::detect` (its Update.exe).
    pub target_path: String,

    /// Check GitHub for a newer signed release and install it automatically.
    pub auto_update: bool,
    /// Target host names learned at runtime (endpoint discovery, most recent first), pinned by the DNS fix.
    pub learned_hosts: Vec<String>,
    /// Release tag of the last update installed (guards against a release whose exe is older than its tag).
    pub last_update_tag: String,
    /// The exe that update was installed into. The settings are shared with the startup copy in
    /// Program Files, which must still get the update. Empty (older versions) = any exe.
    pub last_update_exe: String,
}

impl Default for Config {
    /// The setup that worked in the live test: the "Recommended (tested)" preset
    /// (GoodbyeDPI `-5 --set-ttl 5` style) plus the DNS fix. The IP fallback and the
    /// system-wide DNS flush, which could reach non-target traffic, stay off.
    fn default() -> Self {
        Self {
            split: true,
            split_at: SplitAt::Bytes(2),
            reverse_split: true,
            fake_low_ttl: true,
            auto_ttl: true,
            fixed_ttl: 5,
            fake_bad_checksum: false,
            fake_wrong_seq: false,
            fake_repeats: 1,
            fake_sni: "www.google.com".into(),
            app_only: false,
            ip_fallback: false,
            dns_fix: true,
            dns_servers: vec!["77.88.8.8:1253".into(), "208.67.222.222:443".into()],
            flush_dns_on_start: false,
            extra_domains: Vec::new(),
            verbose_log: false,
            start_on_launch: true,
            was_running: false,
            launch_target: false,
            target_path: String::new(),
            auto_update: true,
            learned_hosts: Vec::new(),
            last_update_tag: String::new(),
            last_update_exe: String::new(),
        }
    }
}

impl Config {
    /// The tag last installed into `exe` (empty = none).
    pub fn last_update_for(&self, exe: &std::path::Path) -> &str {
        let same = self.last_update_exe.is_empty() || self.last_update_exe.eq_ignore_ascii_case(&exe.display().to_string());
        if same { &self.last_update_tag } else { "" }
    }

    /// 1.1.0 recorded the installed tag without the exe, so that tag held back every copy, and
    /// an older copy elsewhere (e.g. the startup copy) refused that update as "already tried".
    /// A copy that already runs that version or a newer one is the copy that got it, so it
    /// claims the tag. If none does (the release's exe really was older than its tag), the tag
    /// keeps holding every copy back, as before. `true` = changed.
    pub fn claim_legacy_update(&mut self, exe: &std::path::Path, running: crate::updater::Version) -> bool {
        if !self.last_update_exe.is_empty() || self.last_update_tag.is_empty() {
            return false;
        }
        if crate::updater::Version::parse(&self.last_update_tag).is_none_or(|tag| running < tag) {
            return false;
        }
        self.last_update_exe = exe.display().to_string();
        true
    }

    /// Copies from `from` only what the automatic fixer may change (the preset's desync settings
    /// and the DNS-fix switch), leaving every other setting alone.
    pub fn take_fixable_settings(&mut self, from: &Config) {
        self.split = from.split;
        self.split_at = from.split_at;
        self.reverse_split = from.reverse_split;
        self.fake_low_ttl = from.fake_low_ttl;
        self.auto_ttl = from.auto_ttl;
        self.fixed_ttl = from.fixed_ttl;
        self.fake_bad_checksum = from.fake_bad_checksum;
        self.fake_wrong_seq = from.fake_wrong_seq;
        self.fake_repeats = from.fake_repeats;
        self.dns_fix = from.dns_fix;
    }

    /// Parsed `dns_servers`; IPv4 only (the app's resolver socket is IPv4).
    pub fn dns_server_addrs(&self) -> Result<Vec<SocketAddr>, String> {
        let list: Vec<SocketAddr> = self
            .dns_servers
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<SocketAddrV4>().map(SocketAddr::V4).map_err(|_| format!("Bad DNS server \"{s}\" (use ip:port, e.g. 77.88.8.8:1253)")))
            .collect::<Result<_, _>>()?;
        if list.is_empty() {
            return Err("DNS fix needs at least one DNS server".into());
        }
        Ok(list)
    }

    pub fn path() -> Option<PathBuf> {
        directories::ProjectDirs::from("", "", "easy-dpi").map(|d| d.config_dir().join("config.toml"))
    }

    pub fn exists() -> bool {
        Self::path().is_some_and(|p| p.exists())
    }

    pub fn load() -> Self {
        Self::load_checked().0
    }

    /// Loads the settings. A file that can't be parsed is kept as `config.toml.bad` (so the
    /// next save doesn't silently destroy it) and the second value says what happened.
    pub fn load_checked() -> (Self, Option<String>) {
        let Some(path) = Self::path() else { return (Self::default(), None) };
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Self::default(), None),
            Err(e) => return (Self::default(), Some(format!("could not read {}: {e}; using defaults", path.display()))),
        };
        match Self::parse(&text) {
            Ok(c) => (c, None),
            Err(e) => {
                let bad = path.with_extension("toml.bad");
                let kept = std::fs::rename(&path, &bad).is_ok();
                let note = if kept { format!(" (kept as {})", bad.display()) } else { String::new() };
                (Self::default(), Some(format!("settings file was invalid ({e}); using defaults{note}")))
            }
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.message().to_string())
    }

    /// Writes to a temp file and renames it over the old one, so a crash mid-write can't
    /// leave an empty or half-written settings file.
    pub fn save(&self) -> Result<(), String> {
        let path = Self::path().ok_or("no config directory")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_never_change_non_target_traffic() {
        // the DNS fix is on (it was needed in the live test) but sends non-target queries on unchanged
        let c = Config::default();
        assert!(!c.ip_fallback && !c.flush_dns_on_start && !c.verbose_log && !c.app_only);
    }

    #[test]
    fn default_roundtrips_through_toml() {
        let c = Config::default();
        let back: Config = toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
        assert_eq!(back.split_at, SplitAt::Bytes(2));
        assert_eq!(back.dns_servers, c.dns_servers);
        assert!(!back.ip_fallback);
    }

    #[test]
    fn roundtrips_through_toml() {
        let c = Config {
            split_at: SplitAt::MidSni,
            dns_servers: vec!["1.2.3.4:5353".into()],
            extra_domains: vec!["example.org".into()],
            ..Config::default()
        };
        let back: Config = toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
        assert_eq!(back.split_at, SplitAt::MidSni);
        assert_eq!(back.dns_servers, vec!["1.2.3.4:5353".to_string()]);
        assert_eq!(back.extra_domains, vec!["example.org".to_string()]);
    }

    #[test]
    fn old_config_files_still_load() {
        // includes keys from older versions (dns_v4/dns_port), which are ignored
        let back: Config = toml::from_str("split = false\ndns_v4 = \"77.88.8.8\"\ndns_port = 1253\n").unwrap();
        assert!(!back.split);
        assert!(!back.app_only);
        assert_eq!(back.dns_servers, Config::default().dns_servers);
    }

    #[test]
    fn each_copy_of_the_exe_gets_the_update() {
        let (here, startup) = (std::path::Path::new(r"D:\dl\easy-dpi.exe"), std::path::Path::new(r"C:\Program Files\easy-dpi\easy-dpi.exe"));
        let mut c = Config { last_update_tag: "v1.2.0".into(), last_update_exe: here.display().to_string(), ..Config::default() };
        assert_eq!(c.last_update_for(here), "v1.2.0");
        assert_eq!(c.last_update_for(std::path::Path::new(r"d:\DL\easy-dpi.exe")), "v1.2.0");
        assert_eq!(c.last_update_for(startup), "", "installed only into the other copy");
        c.last_update_exe.clear(); // written by 1.1.0
        assert_eq!(c.last_update_for(startup), "v1.2.0");
    }

    #[test]
    fn a_tag_without_exe_is_claimed_by_the_copy_that_got_it() {
        use crate::updater::Version;
        let (here, startup) = (std::path::Path::new(r"D:\dl\easy-dpi.exe"), std::path::Path::new(r"C:\Program Files\easy-dpi\easy-dpi.exe"));
        let legacy = || Config { last_update_tag: "v1.2.0".into(), ..Config::default() };
        // an older copy can't be the one that got v1.2.0: nothing changes
        let mut c = legacy();
        assert!(!c.claim_legacy_update(startup, Version(1, 1, 1)));
        assert_eq!(c.last_update_for(startup), "v1.2.0");
        // the updated copy claims it; then the older copy is free to update
        assert!(c.claim_legacy_update(here, Version(1, 2, 0)));
        assert_eq!(c.last_update_for(here), "v1.2.0");
        assert_eq!(c.last_update_for(startup), "");
        assert!(!c.claim_legacy_update(startup, Version(1, 3, 0)), "already claimed");
        // newer than the tag also claims it; no tag or a bad tag claims nothing
        assert!(legacy().claim_legacy_update(here, Version(1, 3, 0)));
        assert!(!Config::default().claim_legacy_update(here, Version(9, 0, 0)));
        let mut bad = Config { last_update_tag: "v1.2.0-beta".into(), ..Config::default() };
        assert!(!bad.claim_legacy_update(here, Version(9, 0, 0)));
    }

    #[test]
    fn the_auto_fixer_leaves_other_settings_alone() {
        for p in crate::presets::PRESETS {
            let mut fixed = Config { dns_fix: false, ..Config::default() };
            p.apply(&mut fixed);
            let mut c = Config { auto_update: false, target_path: "x".into(), start_on_launch: false, ..Config::default() };
            c.extra_domains.push("cdn.example.net".into());
            c.take_fixable_settings(&fixed);
            assert_eq!(crate::presets::current(&c), Some(p), "every preset field is copied");
            assert!(!c.dns_fix && !c.auto_update && !c.start_on_launch && c.target_path == "x" && c.extra_domains.len() == 1);
        }
    }

    #[test]
    fn invalid_files_are_reported_not_silently_reset() {
        assert!(Config::parse("fake_repeats = 256").is_err(), "u8 overflow");
        assert!(Config::parse("split = \"yes\"").is_err());
        assert!(Config::parse("").is_ok(), "empty = defaults");
        let c = Config::parse("auto_update = false\nlearned_hosts = [\"a.discord.media\"]").unwrap();
        assert!(!c.auto_update && c.learned_hosts.len() == 1);
        assert!(Config::default().auto_update, "updates are on by default");
    }

    #[test]
    fn dns_servers_are_validated() {
        let ok = Config::default().dns_server_addrs().unwrap();
        assert_eq!(ok[0].to_string(), "77.88.8.8:1253");
        let bad = Config { dns_servers: vec!["77.88.8.8".into()], ..Config::default() };
        assert!(bad.dns_server_addrs().is_err());
        let none = Config { dns_servers: vec![], ..Config::default() };
        assert!(none.dns_server_addrs().is_err());
    }
}
