//! Starting the target app after the engine is up. easy-dpi runs elevated, so the target app is started
//! with the desktop shell's (unelevated) token; a plain spawn would make the target app admin too.

use crate::updater::Version;
use std::path::{Path, PathBuf};

pub const TARGET_EXES: &[&str] = &["discord.exe", "discordptb.exe", "discordcanary.exe", "discorddevelopment.exe"];

/// The default per-user install path of the target app's updater.
pub fn default_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Discord").join("Update.exe"))
}

/// Command line for `path`: Squirrel's Update.exe needs `--processStart <app exe>`.
pub fn command_line(path: &Path) -> String {
    let quoted = format!("\"{}\"", path.display());
    let is_updater = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.eq_ignore_ascii_case("update.exe"));
    if is_updater {
        // PTB/Canary installs keep Update.exe next to a different exe name
        let dir = path.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()).unwrap_or("");
        let target = CHANNELS.iter().find(|(d, _, _)| d.eq_ignore_ascii_case(dir)).map_or("Discord.exe", |(_, exe, _)| exe);
        format!("{quoted} --processStart {target}")
    } else {
        quoted
    }
}

/// The target app's release channels: install folder under `%LOCALAPPDATA%`, app exe, label.
pub const CHANNELS: &[(&str, &str, &str)] = &[
    ("Discord", "Discord.exe", "Stable"),
    ("DiscordPTB", "DiscordPTB.exe", "PTB"),
    ("DiscordCanary", "DiscordCanary.exe", "Canary"),
    ("DiscordDevelopment", "DiscordDevelopment.exe", "Development"),
];

/// One installed channel of the target app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Install {
    pub channel: &'static str,
    pub root: PathBuf,
    /// `Update.exe` in the install root (Squirrel), if present.
    pub updater: Option<PathBuf>,
    /// Newest `app-x.y.z` folder's version and exe, if any.
    pub version: Option<Version>,
    pub exe: Option<PathBuf>,
}

impl Install {
    /// What to start: the updater (always launches the newest version and applies pending
    /// updates), else the newest exe directly.
    pub fn launch_path(&self) -> Option<PathBuf> {
        self.updater.clone().or_else(|| self.exe.clone())
    }
}

/// Version of an `app-1.0.9213` folder name. Numeric, so `app-1.0.10000` > `app-1.0.9999`.
pub fn app_dir_version(name: &str) -> Option<Version> {
    let rest = name.get(..4).filter(|p| p.eq_ignore_ascii_case("app-")).map(|_| &name[4..])?;
    Version::parse(rest)
}

/// The newest `app-*` folder under `root` that actually contains `exe_name`.
/// Squirrel leaves old versions behind for a while, and a half-installed update has no exe yet.
pub fn newest_app_exe(root: &Path, exe_name: &str) -> Option<(Version, PathBuf)> {
    std::fs::read_dir(root)
        .ok()?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let v = app_dir_version(&e.file_name().to_string_lossy())?;
            let exe = e.path().join(exe_name);
            exe.is_file().then_some((v, exe))
        })
        .max_by_key(|(v, _)| *v)
}

/// Every installed channel under `local_app_data`, in `CHANNELS` order.
pub fn detect_in(local_app_data: &Path) -> Vec<Install> {
    CHANNELS
        .iter()
        .filter_map(|&(dir, exe_name, channel)| {
            let root = local_app_data.join(dir);
            let updater = Some(root.join("Update.exe")).filter(|p| p.is_file());
            let newest = newest_app_exe(&root, exe_name);
            if updater.is_none() && newest.is_none() {
                return None;
            }
            let (version, exe) = newest.map_or((None, None), |(v, p)| (Some(v), Some(p)));
            Some(Install { channel, root, updater, version, exe })
        })
        .collect()
}

/// Installed channels of the target app for the current user.
pub fn detect() -> Vec<Install> {
    std::env::var_os("LOCALAPPDATA").map(|d| detect_in(Path::new(&d))).unwrap_or_default()
}

/// A saved path into a versioned folder (`...\app-1.0.9200\Discord.exe`) breaks on every target
/// update, because the old folder is deleted. Re-point it at the newest version of the same exe.
pub fn heal_versioned_path(path: &Path) -> Option<PathBuf> {
    if path.is_file() {
        return Some(path.to_path_buf());
    }
    let exe_name = path.file_name()?.to_str()?;
    let app_dir = path.parent()?;
    app_dir_version(&app_dir.file_name()?.to_string_lossy())?;
    newest_app_exe(app_dir.parent()?, exe_name).map(|(_, p)| p)
}

/// What to launch: the user's path (healed if it pointed at an old version), else the first
/// installed channel, else the default Squirrel location.
pub fn resolve(override_path: &str) -> Option<PathBuf> {
    resolve_with(override_path, &detect())
}

pub fn resolve_with(override_path: &str, installs: &[Install]) -> Option<PathBuf> {
    let p = override_path.trim().trim_matches('"');
    if !p.is_empty() {
        let p = PathBuf::from(p);
        return Some(heal_versioned_path(&p).unwrap_or(p));
    }
    installs.iter().find_map(Install::launch_path).or_else(default_path)
}

#[cfg(windows)]
pub fn is_target_running() -> bool {
    any_process_running(TARGET_EXES)
}

/// `true` if any running process's exe file name (case-insensitive) is in `names` (lower-case).
#[cfg(windows)]
pub fn any_process_running(names: &[&str]) -> bool {
    process_names().iter().any(|n| names.contains(&n.as_str()))
}

/// Lower-case exe file names of all running processes.
#[cfg(windows)]
pub fn process_names() -> Vec<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    let mut out = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return out };
        let mut e = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut ok = Process32FirstW(snap, &mut e).is_ok();
        while ok {
            let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
            out.push(String::from_utf16_lossy(&e.szExeFile[..len]).to_ascii_lowercase());
            ok = Process32NextW(snap, &mut e).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    out
}

/// Starts `cmdline` as the signed-in user without elevation, using explorer's token.
#[cfg(windows)]
pub fn spawn_unelevated(app: &Path, cmdline: &str) -> Result<(), String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TOKEN_ACCESS_MASK, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_QUERY, TokenPrimary,
    };
    use windows::Win32::System::Threading::{
        CREATE_UNICODE_ENVIRONMENT, CreateProcessWithTokenW, LOGON_WITH_PROFILE, OpenProcess, OpenProcessToken,
        PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};
    use windows::core::{HSTRING, PCWSTR, PWSTR};

    unsafe {
        let shell = GetShellWindow();
        if shell.is_invalid() {
            return Err("the desktop shell (explorer) is not running yet".into());
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(shell, Some(&mut pid));
        let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).map_err(|e| e.to_string())?;
        let mut shell_token = HANDLE::default();
        let r = OpenProcessToken(proc, TOKEN_DUPLICATE, &mut shell_token);
        let _ = CloseHandle(proc);
        r.map_err(|e| format!("OpenProcessToken: {e}"))?;
        let mut token = HANDLE::default();
        let access = TOKEN_ACCESS_MASK(TOKEN_QUERY.0 | TOKEN_DUPLICATE.0 | TOKEN_ASSIGN_PRIMARY.0 | 0x0080 /*ADJUST_DEFAULT*/ | 0x0100 /*ADJUST_SESSIONID*/);
        let r = DuplicateTokenEx(shell_token, access, None, SecurityImpersonation, TokenPrimary, &mut token);
        let _ = CloseHandle(shell_token);
        r.map_err(|e| format!("DuplicateTokenEx: {e}"))?;

        let app_w = HSTRING::from(app.as_os_str());
        let mut cmd_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
        let cwd = app.parent().map(|p| HSTRING::from(p.as_os_str()));
        let si = STARTUPINFOW { cb: std::mem::size_of::<STARTUPINFOW>() as u32, ..Default::default() };
        let mut pi = PROCESS_INFORMATION::default();
        let r = CreateProcessWithTokenW(
            token,
            LOGON_WITH_PROFILE,
            &app_w,
            Some(PWSTR(cmd_w.as_mut_ptr())),
            CREATE_UNICODE_ENVIRONMENT,
            None,
            cwd.as_ref().map_or(PCWSTR::null(), |c| PCWSTR(c.as_ptr())),
            &si,
            &mut pi,
        );
        let _ = CloseHandle(token);
        r.map_err(|e| format!("CreateProcessWithTokenW: {e}"))?;
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
        Ok(())
    }
}

/// Launches the target app (unless it already runs). At logon explorer may not be up yet,
/// so this retries for ~30 s on a background thread and reports through `log`.
#[cfg(windows)]
pub fn launch_in_background(override_path: String, log: impl Fn(String) + Send + 'static) {
    std::thread::spawn(move || {
        if is_target_running() {
            log("The target app is already running".into());
            return;
        }
        let Some(path) = resolve(&override_path) else { return log("Target app path unknown".into()) };
        if !path.exists() {
            return log(format!("Target app not found at {}", path.display()));
        }
        let cmd = command_line(&path);
        let mut last = String::new();
        for _ in 0..15 {
            match spawn_unelevated(&path, &cmd) {
                Ok(()) => return log(format!("started the target app: {cmd}")),
                Err(e) => last = e,
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        log(format!("could not start the target app: {last}"));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updater_gets_process_start_argument() {
        let c = command_line(Path::new(r"C:\Users\a\AppData\Local\Discord\Update.exe"));
        assert_eq!(c, r#""C:\Users\a\AppData\Local\Discord\Update.exe" --processStart Discord.exe"#);
        let c = command_line(Path::new(r"C:\x\DiscordPTB\Update.exe"));
        assert!(c.ends_with("--processStart DiscordPTB.exe"));
        let c = command_line(Path::new(r"D:\Apps\Discord.exe"));
        assert_eq!(c, r#""D:\Apps\Discord.exe""#);
    }

    #[test]
    fn override_is_used_as_given_when_it_is_not_versioned() {
        assert_eq!(resolve_with("\"D:\\d.exe\"", &[]), Some(PathBuf::from("D:\\d.exe")));
        assert_eq!(resolve_with("  ", &[]), default_path());
    }

    /// A fake `%LOCALAPPDATA%` with the given `(channel dir, [app-* dirs with exe], has Update.exe)`.
    struct Fake(PathBuf);
    impl Fake {
        fn new(tag: &str, layout: &[(&str, &[&str], bool)]) -> Self {
            let root = std::env::temp_dir().join(format!("easy-dpi-launch-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            for (dir, apps, updater) in layout {
                let base = root.join(dir);
                std::fs::create_dir_all(&base).unwrap();
                let exe = CHANNELS.iter().find(|c| c.0 == *dir).unwrap().1;
                for app in *apps {
                    std::fs::create_dir_all(base.join(app)).unwrap();
                    if !app.ends_with("-empty") {
                        std::fs::write(base.join(app).join(exe), b"x").unwrap();
                    }
                }
                if *updater {
                    std::fs::write(base.join("Update.exe"), b"x").unwrap();
                }
            }
            Self(root)
        }
    }
    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn app_dir_versions_are_numeric() {
        assert_eq!(app_dir_version("app-1.0.9213"), Some(Version(1, 0, 9213)));
        assert_eq!(app_dir_version("APP-1.0.10000"), Some(Version(1, 0, 10000)));
        assert!(app_dir_version("app-1.0.10000") > app_dir_version("app-1.0.9999"));
        for bad in ["app-", "packages", "app-1.0.9213-beta", "ap", "", "app1.0"] {
            assert_eq!(app_dir_version(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn newest_version_with_an_exe_wins() {
        // 1.0.10000 is newest numerically; 1.0.20000 is a half-installed update without the exe
        let f = Fake::new("newest", &[("Discord", &["app-1.0.9213", "app-1.0.10000", "app-1.0.9999", "packages"], true)]);
        std::fs::create_dir_all(f.0.join("Discord").join("app-1.0.20000")).unwrap();
        let (v, exe) = newest_app_exe(&f.0.join("Discord"), "Discord.exe").unwrap();
        assert_eq!(v, Version(1, 0, 10000));
        assert!(exe.ends_with(r"app-1.0.10000\Discord.exe"));
    }

    #[test]
    fn detects_every_channel_and_prefers_the_updater() {
        let f = Fake::new("detect", &[("Discord", &["app-1.0.9213"], true), ("DiscordCanary", &["app-1.0.700", "app-1.0.701"], false)]);
        let found = detect_in(&f.0);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].channel, "Stable");
        assert_eq!(found[0].version, Some(Version(1, 0, 9213)));
        assert!(found[0].launch_path().unwrap().ends_with(r"Discord\Update.exe"));
        assert_eq!(found[1].channel, "Canary");
        assert!(found[1].launch_path().unwrap().ends_with(r"app-1.0.701\DiscordCanary.exe"), "no updater: newest exe");
        // the default target is the first installed channel's updater
        assert_eq!(resolve_with("", &found), found[0].updater.clone());
        assert!(command_line(&resolve_with("", &found).unwrap()).ends_with("--processStart Discord.exe"));
    }

    #[test]
    fn nothing_installed_is_empty() {
        let f = Fake::new("none", &[]);
        std::fs::create_dir_all(&f.0).unwrap();
        assert!(detect_in(&f.0).is_empty());
    }

    #[test]
    fn a_saved_path_to_an_old_version_is_healed() {
        let f = Fake::new("heal", &[("Discord", &["app-1.0.9300"], true)]);
        let stale = f.0.join("Discord").join("app-1.0.9200").join("Discord.exe"); // deleted by an update
        let healed = heal_versioned_path(&stale).unwrap();
        assert!(healed.ends_with(r"app-1.0.9300\Discord.exe"));
        assert_eq!(resolve_with(&stale.display().to_string(), &[]), Some(healed));
        // a non-versioned missing path is returned as given (the launcher then reports it)
        let other = f.0.join("Elsewhere").join("Discord.exe");
        assert_eq!(heal_versioned_path(&other), None);
        assert_eq!(resolve_with(&other.display().to_string(), &[]), Some(other));
    }
}
