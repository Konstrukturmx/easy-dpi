//! Windows folders asked from the system itself.
//!
//! easy-dpi runs elevated, so it must not take these from environment variables (a user can set
//! their own `SystemRoot`/`ProgramFiles`) or start system tools by bare name (Windows may look in
//! the exe's own folder first, which other programs may be able to write to).

use std::path::PathBuf;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW};
use windows::Win32::UI::Shell::{FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

/// `C:\Windows\System32`.
pub fn system32() -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n > buf.len() { r"C:\Windows\System32".into() } else { String::from_utf16_lossy(&buf[..n]).into() }
}

/// `C:\Windows`.
pub fn windows_dir() -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n > buf.len() { r"C:\Windows".into() } else { String::from_utf16_lossy(&buf[..n]).into() }
}

/// `C:\Program Files` (only administrators can write there).
pub fn program_files() -> Result<PathBuf, String> {
    unsafe {
        let p = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None)
            .map_err(|e| format!("cannot find Program Files: {e}"))?;
        let s = p.to_string().map_err(|e| e.to_string());
        CoTaskMemFree(Some(p.0.cast()));
        s.map(PathBuf::from)
    }
}

/// A system command-line tool (`schtasks.exe`, ...) by full path.
pub fn system_tool(name: &str) -> PathBuf {
    system32().join(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_folders_exist_and_are_absolute() {
        for p in [system32(), windows_dir(), program_files().unwrap()] {
            assert!(p.is_absolute() && p.is_dir(), "{}", p.display());
        }
        for t in ["schtasks.exe", "ipconfig.exe", "sc.exe"] {
            assert!(system_tool(t).is_file(), "{t}");
        }
    }
}
