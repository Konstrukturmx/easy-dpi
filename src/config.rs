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
    /// Empty = the default install path from `launcher::default_path`.
    pub target_path: String,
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
        }
    }
}

impl Config {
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
        Self::path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let path = Self::path().ok_or("no config directory")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| e.to_string())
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
    fn dns_servers_are_validated() {
        let ok = Config::default().dns_server_addrs().unwrap();
        assert_eq!(ok[0].to_string(), "77.88.8.8:1253");
        let bad = Config { dns_servers: vec!["77.88.8.8".into()], ..Config::default() };
        assert!(bad.dns_server_addrs().is_err());
        let none = Config { dns_servers: vec![], ..Config::default() };
        assert!(none.dns_server_addrs().is_err());
    }
}
