//! Starting the target app after the engine is up. easy-dpi runs elevated, so the target app is started
//! with the desktop shell's (unelevated) token; a plain spawn would make the target app admin too.

use std::path::{Path, PathBuf};

pub const TARGET_EXES: &[&str] = &["discord.exe", "discordptb.exe", "discordcanary.exe"];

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
        let target = match path.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()) {
            Some(d) if d.eq_ignore_ascii_case("DiscordPTB") => "DiscordPTB.exe",
            Some(d) if d.eq_ignore_ascii_case("DiscordCanary") => "DiscordCanary.exe",
            _ => "Discord.exe",
        };
        format!("{quoted} --processStart {target}")
    } else {
        quoted
    }
}

pub fn resolve(override_path: &str) -> Option<PathBuf> {
    let p = override_path.trim().trim_matches('"');
    if p.is_empty() { default_path() } else { Some(PathBuf::from(p)) }
}

#[cfg(windows)]
pub fn is_target_running() -> bool {
    any_process_running(TARGET_EXES)
}

/// `true` if any running process's exe file name (case-insensitive) is in `names`.
#[cfg(windows)]
pub fn any_process_running(names: &[&str]) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return false };
        let mut e = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut found = false;
        let mut ok = Process32FirstW(snap, &mut e).is_ok();
        while ok {
            let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
            let name = String::from_utf16_lossy(&e.szExeFile[..len]).to_ascii_lowercase();
            if names.contains(&name.as_str()) {
                found = true;
                break;
            }
            ok = Process32NextW(snap, &mut e).is_ok();
        }
        let _ = CloseHandle(snap);
        found
    }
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
    fn empty_override_uses_default() {
        assert_eq!(resolve("  "), default_path());
        assert_eq!(resolve("\"D:\\d.exe\""), Some(PathBuf::from("D:\\d.exe")));
    }
}
