//! "Target app only" mode: which TCP connections were opened by a target-app process.
//! Fed by a WinDivert SOCKET-layer sniffer (CONNECT/CLOSE events, never blocks anything).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Executables whose connections count as the target (case-insensitive file names).
pub const TARGET_PROCESSES: &[&str] =
    &["discord.exe", "discordptb.exe", "discordcanary.exe", "discorddevelopment.exe", "update.exe"];

/// `update.exe` is a generic name, so it only counts inside a target install folder.
pub fn is_target_image(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit(['\\', '/']).next().unwrap_or("");
    if !TARGET_PROCESSES.contains(&name) {
        return false;
    }
    name != "update.exe" || lower.contains("\\discord")
}

/// Local port + remote endpoint identifies an outbound TCP connection.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct ConnKey {
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
}

/// Who opened a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// One of the target app's executables.
    Target,
    /// Any other program (a browser tab on the target's site, ...).
    Other,
    /// easy-dpi itself: the self-test's probe connections.
    SelfTest,
}

#[derive(Default)]
pub struct Owners {
    conns: HashMap<ConnKey, (Owner, Instant)>,
}

const MAX_CONNS: usize = 50_000;
const STALE: Duration = Duration::from_secs(600);

impl Owners {
    pub fn connected(&mut self, key: ConnKey, is_target: bool) {
        self.connected_as(key, if is_target { Owner::Target } else { Owner::Other });
    }

    pub fn connected_as(&mut self, key: ConnKey, owner: Owner) {
        if self.conns.len() >= MAX_CONNS {
            let now = Instant::now();
            self.conns.retain(|_, (_, t)| now.duration_since(*t) < STALE);
            if self.conns.len() >= MAX_CONNS {
                self.conns.clear();
            }
        }
        self.conns.insert(key, (owner, Instant::now()));
    }

    pub fn closed(&mut self, key: &ConnKey) {
        self.conns.remove(key);
    }

    /// `None` = never seen.
    pub fn owner(&self, key: &ConnKey) -> Option<Owner> {
        self.conns.get(key).map(|(o, _)| *o)
    }

    /// `Some(true)` = opened by the target (or the self-test, which must pass app-only mode
    /// to test it), `Some(false)` = another app, `None` = never seen.
    pub fn owner_is_target(&self, key: &ConnKey) -> Option<bool> {
        self.owner(key).map(|o| o != Owner::Other)
    }
}

/// Small PID -> "is the target" cache so each process is looked up once.
#[derive(Default)]
pub struct PidCache {
    map: HashMap<u32, (bool, Instant)>,
}

impl PidCache {
    pub fn is_target(&mut self, pid: u32) -> bool {
        if let Some((v, t)) = self.map.get(&pid)
            && t.elapsed() < Duration::from_secs(30)
        {
            return *v;
        }
        let v = image_path(pid).is_some_and(|p| is_target_image(&p));
        if self.map.len() > 4096 {
            self.map.clear();
        }
        self.map.insert(pid, (v, Instant::now()));
        v
    }
}

#[cfg(windows)]
pub fn image_path(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use windows::core::PWSTR;
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let r = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len);
        let _ = CloseHandle(h);
        r.ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

#[cfg(not(windows))]
pub fn image_path(_pid: u32) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_images() {
        assert!(is_target_image(r"C:\Users\a\AppData\Local\Discord\app-1.0.9200\Discord.exe"));
        assert!(is_target_image(r"C:\Users\a\AppData\Local\DiscordPTB\Update.exe"));
        assert!(!is_target_image(r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        assert!(!is_target_image(r"C:\Program Files\Other\Update.exe"));
    }

    #[test]
    fn owners_track_connect_and_close() {
        let k = ConnKey { local_port: 50000, remote: "162.159.1.1".parse().unwrap(), remote_port: 443 };
        let mut o = Owners::default();
        assert_eq!(o.owner_is_target(&k), None);
        o.connected(k, true);
        assert_eq!(o.owner_is_target(&k), Some(true));
        o.closed(&k);
        assert_eq!(o.owner_is_target(&k), None);
    }

    #[test]
    fn self_test_connections_pass_app_only_but_are_not_the_app() {
        let k = ConnKey { local_port: 50001, remote: "162.159.1.1".parse().unwrap(), remote_port: 443 };
        let mut o = Owners::default();
        o.connected_as(k, Owner::SelfTest);
        assert_eq!(o.owner(&k), Some(Owner::SelfTest));
        assert_eq!(o.owner_is_target(&k), Some(true));
        o.connected(k, false);
        assert_eq!(o.owner_is_target(&k), Some(false));
    }

    #[test]
    fn own_process_is_not_target() {
        assert!(!PidCache::default().is_target(std::process::id()));
    }
}
