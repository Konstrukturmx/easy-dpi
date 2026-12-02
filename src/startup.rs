//! "Run at Windows startup" via a Task Scheduler task with highest privileges,
//! so the admin-only app starts at logon without a UAC prompt.

use crate::updater;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const TASK_NAME: &str = "easy-dpi";
pub const MINIMIZED_ARG: &str = "--minimized";

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// `DOMAIN\user` of the signed-in user (the task runs only at *their* logon).
pub fn current_user() -> Option<String> {
    let user = std::env::var("USERNAME").ok()?;
    Some(match std::env::var("USERDOMAIN") {
        Ok(d) if !d.is_empty() => format!("{d}\\{user}"),
        _ => user,
    })
}

/// Task definition. Differences from `schtasks /Create /SC ONLOGON` defaults that matter here:
/// no 72-hour time limit, runs on battery, normal process priority (the default 7 is below normal).
pub fn task_xml(exe: &Path, user: &str) -> String {
    let exe = xml_escape(&exe.display().to_string());
    let user = xml_escape(user);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts easy-dpi in the tray at logon.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"{exe}"</Command>
      <Arguments>{MINIMIZED_ARG}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// schtasks reads `/XML` files as UTF-16 LE with a BOM.
pub fn utf16_with_bom(s: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn schtasks(args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(crate::winpath::system_tool("schtasks.exe"));
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output().map_err(|e| format!("cannot run schtasks: {e}"))?;
    if out.status.success() {
        // `/XML` output may be UTF-16 or the console code page; the parts compared are ASCII
        let bytes: Vec<u8> = out.stdout.into_iter().filter(|b| *b != 0).collect();
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn is_enabled() -> bool {
    schtasks(&["/Query", "/TN", TASK_NAME]).is_ok()
}

/// Where the task XML is staged for schtasks. Not the user's `%TEMP%`: a non-admin process owns
/// that folder and could swap the file between our write and the elevated `schtasks` read,
/// registering its own command to run elevated at every logon. `%SystemRoot%\Temp` only lets
/// users create files, not touch ours; the name is unpredictable and must not exist yet.
fn staging_file() -> std::path::PathBuf {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    crate::winpath::windows_dir().join("Temp").join(format!("easy-dpi-task-{}-{nonce:x}.xml", std::process::id()))
}

/// `C:\Program Files\easy-dpi`, where the copy that runs elevated at logon lives.
pub fn install_dir() -> Result<PathBuf, String> {
    Ok(crate::winpath::program_files()?.join("easy-dpi"))
}

/// The exe the logon task runs.
pub fn installed_exe() -> Result<PathBuf, String> {
    Ok(install_dir()?.join(updater::ASSET_NAME))
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Copies the running exe to Program Files and returns that path. A signed copy that is already
/// there is kept: it updates itself, so it may be newer than the running exe.
///
/// The task starts its exe elevated with no prompt, so the exe must not sit where an ordinary
/// program could replace it (Downloads, a second drive, ...). The signature of the copy is checked
/// *after* it is inside the protected folder, so swapping the source during the copy gains nothing.
fn install_copy() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dest = installed_exe()?;
    if same_path(&exe, &dest) {
        return Ok(dest);
    }
    place_copy(&exe, &dest, &|p| {
        // unsigned developer builds can only be installed from a debug build
        if cfg!(debug_assertions) { Ok(String::new()) } else { updater::verify_signer(p) }
    })?;
    Ok(dest)
}

/// Copies `src` to `dest` through a staged file that must pass `verify`, unless `dest` already
/// passes it.
fn place_copy(src: &Path, dest: &Path, verify: &dyn Fn(&Path) -> Result<String, String>) -> Result<(), String> {
    if dest.is_file() && verify(dest).is_ok() {
        return Ok(());
    }
    let dir = dest.parent().ok_or("no install folder")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let paths = updater::Paths::for_exe(dest);
    let r = std::fs::copy(src, &paths.new)
        .map_err(|e| format!("cannot copy to {}: {e}", dir.display()))
        .and_then(|_| verify(&paths.new).map_err(|e| format!("only a signed easy-dpi.exe can be set to run at startup: {e}")))
        .and_then(|_| {
            if dest.exists() {
                updater::swap(&paths)
            } else {
                std::fs::rename(&paths.new, dest).map_err(|e| format!("cannot place {}: {e}", dest.display()))
            }
        });
    if r.is_err() {
        let _ = std::fs::remove_file(&paths.new);
        let _ = std::fs::remove_dir(dir); // only if empty
    }
    r
}

/// Removes the files easy-dpi put into `dir`, then the folder if nothing else is in it.
fn remove_install(dir: &Path) {
    for name in ["easy-dpi.exe", "easy-dpi.exe.old", "easy-dpi.exe.new", "WinDivert64.sys", "WinDivert64.sys.tmp"] {
        let _ = std::fs::remove_file(dir.join(name));
    }
    let _ = std::fs::remove_dir(dir);
}

/// `true` if the task definition `xml` runs `exe`.
fn task_runs(xml: &str, exe: &Path) -> bool {
    let want = format!("<command>\"{}\"</command>", xml_escape(&exe.display().to_string())).to_lowercase();
    // Task Scheduler may hand quotes back as entities
    xml.replace("&quot;", "\"").to_lowercase().contains(&want)
}

/// Re-points a task made by an older version (which ran the exe from wherever it was) at the
/// Program Files copy. `Ok(true)` = changed.
pub fn migrate() -> Result<bool, String> {
    let Ok(xml) = schtasks(&["/Query", "/TN", TASK_NAME, "/XML"]) else { return Ok(false) };
    let exe = installed_exe()?;
    if task_runs(&xml, &exe) && exe.is_file() {
        return Ok(false);
    }
    enable().map(|()| true)
}

/// Copies easy-dpi to Program Files and creates (or replaces) the logon task that runs it.
pub fn enable() -> Result<(), String> {
    use std::io::Write;
    let exe = install_copy()?;
    let user = current_user().ok_or("cannot determine the current user")?;
    let file = staging_file();
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&file).map_err(|e| e.to_string())?;
    let written = f.write_all(&utf16_with_bom(&task_xml(&exe, &user))).and_then(|()| f.sync_all());
    drop(f);
    let r = written
        .map_err(|e| e.to_string())
        .and_then(|()| schtasks(&["/Create", "/TN", TASK_NAME, "/XML", &file.display().to_string(), "/F"]));
    let _ = std::fs::remove_file(&file);
    r.map(|_| ()).map_err(|e| format!("could not create the startup task: {e}"))
}

pub fn disable() -> Result<(), String> {
    if is_enabled() {
        schtasks(&["/Delete", "/TN", TASK_NAME, "/F"]).map_err(|e| format!("could not remove the startup task: {e}"))?;
    }
    // The running exe can't delete itself; then the (now unused) copy stays where it is.
    if let (Ok(dir), Ok(exe)) = (install_dir(), std::env::current_exe())
        && !same_path(&exe, &dir.join(updater::ASSET_NAME))
    {
        remove_install(&dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_xml_runs_elevated_minimized_and_without_time_limit() {
        let x = task_xml(Path::new(r"C:\Apps\A&B\easy-dpi.exe"), r"PC\Kemal");
        assert!(x.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(x.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(x.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(x.contains(r#"<Command>"C:\Apps\A&amp;B\easy-dpi.exe"</Command>"#));
        assert!(x.contains("<Arguments>--minimized</Arguments>"));
        assert_eq!(x.matches(r"<UserId>PC\Kemal</UserId>").count(), 2);
    }

    #[test]
    fn old_tasks_are_recognised() {
        let exe = Path::new(r"C:\Program Files\easy-dpi\easy-dpi.exe");
        assert!(task_runs(&task_xml(exe, "u"), exe));
        assert!(task_runs(&task_xml(exe, "u").replace('"', "&quot;"), exe));
        assert!(!task_runs(&task_xml(Path::new(r"D:\dl\easy-dpi.exe"), "u"), exe));
        assert!(installed_exe().unwrap().starts_with(crate::winpath::program_files().unwrap()));
    }

    #[test]
    fn install_copy_is_verified_replaces_and_is_removed_cleanly() {
        let root = std::env::temp_dir().join(format!("easy-dpi-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (src, dir) = (root.join("src.exe"), root.join("pf"));
        let dest = dir.join("easy-dpi.exe");
        std::fs::write(&src, b"one").unwrap();
        // rejected by the signature check: nothing is left behind
        assert!(place_copy(&src, &dest, &|_| Err("unsigned".into())).is_err());
        assert!(!dir.exists());
        let ok = |_: &Path| Ok(String::new());
        place_copy(&src, &dest, &ok).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"one");
        // a valid copy is kept (it may have updated itself), an invalid one is replaced
        std::fs::write(&src, b"two").unwrap();
        place_copy(&src, &dest, &ok).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"one");
        let two_only = |f: &Path| if std::fs::read(f).unwrap() == b"two" { Ok(String::new()) } else { Err("bad".to_string()) };
        place_copy(&src, &dest, &two_only).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"two");
        // a rejected replacement leaves what was there
        assert!(place_copy(&src, &dest, &|_| Err("unsigned".into())).is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"two");
        std::fs::write(dir.join("users.txt"), b"x").unwrap();
        remove_install(&dir);
        assert!(!dest.exists() && dir.join("users.txt").exists(), "only our own files are removed");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn utf16_has_bom() {
        let b = utf16_with_bom("<a/>");
        assert_eq!(&b[..4], &[0xFF, 0xFE, b'<', 0]);
    }
}
