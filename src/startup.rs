//! "Run at Windows startup" via a Task Scheduler task with highest privileges,
//! so the admin-only app starts at logon without a UAC prompt.

use std::path::Path;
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
    let mut cmd = Command::new("schtasks.exe");
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output().map_err(|e| format!("cannot run schtasks: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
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
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    std::path::PathBuf::from(root).join("Temp").join(format!("easy-dpi-task-{}-{nonce:x}.xml", std::process::id()))
}

/// Creates (or replaces) the logon task for the running exe.
pub fn enable() -> Result<(), String> {
    use std::io::Write;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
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
    if !is_enabled() {
        return Ok(());
    }
    schtasks(&["/Delete", "/TN", TASK_NAME, "/F"]).map(|_| ()).map_err(|e| format!("could not remove the startup task: {e}"))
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
    fn utf16_has_bom() {
        let b = utf16_with_bom("<a/>");
        assert_eq!(&b[..4], &[0xFF, 0xFE, b'<', 0]);
    }
}
