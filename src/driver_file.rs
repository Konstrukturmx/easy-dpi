//! WinDivert64.sys is embedded in the exe and written next to it when missing,
//! so the release is a single file. (The WinDivert library itself is linked statically.)

use std::path::{Path, PathBuf};

pub static WINDIVERT_SYS: &[u8] = include_bytes!("../assets/WinDivert64.sys");
pub const FILE_NAME: &str = "WinDivert64.sys";

/// Makes sure `WinDivert64.sys` next to the running exe is the embedded one.
pub fn ensure_next_to_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate exe: {e}"))?;
    let dir = exe.parent().ok_or("exe has no parent folder")?;
    ensure_in(dir)
}

pub fn ensure_in(dir: &Path) -> Result<PathBuf, String> {
    let path = dir.join(FILE_NAME);
    if std::fs::read(&path).is_ok_and(|b| b == WINDIVERT_SYS) {
        return Ok(path);
    }
    // write to a temp name first, then rename, so a half-written driver is never left behind
    let tmp = dir.join(format!("{FILE_NAME}.tmp"));
    std::fs::write(&tmp, WINDIVERT_SYS).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    match std::fs::rename(&tmp, &path) {
        Ok(()) => Ok(path),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            // A loaded driver keeps the file locked; an existing copy may still be usable.
            if path.exists() {
                Ok(path)
            } else {
                Err(format!("cannot place {}: {e}", path.display()))
            }
        }
    }
}

/// WinDivert registers its driver as the kernel service "WinDivert", pointing at the `.sys` of the
/// first program that loaded it, and reuses that service from then on. It only marks the service
/// for deletion after a *successful* start, so if that start failed (antivirus, a folder that was
/// removed later, ...) the service stays behind pointing at a missing file, and every later start,
/// from any folder, fails with "The system cannot find the file specified".
///
/// This re-points such a service at `sys`. A service that is running, or whose file still exists
/// (it may belong to another WinDivert program), is left alone. `Ok(Some(old))` = repaired.
pub fn repair_stale_service(sys: &Path) -> Result<Option<String>, String> {
    use windows::Win32::System::Services::*;
    use windows::core::{HSTRING, PCWSTR, w};

    struct Handle(SC_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }

    unsafe {
        let manager = Handle(OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).map_err(|e| format!("cannot open the service manager: {e}"))?);
        let Ok(service) = OpenServiceW(manager.0, w!("WinDivert"), SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG) else {
            return Ok(None); // not installed (the normal case), or not ours to change
        };
        let service = Handle(service);
        let mut status = SERVICE_STATUS::default();
        if QueryServiceStatus(service.0, &mut status).is_ok() && status.dwCurrentState != SERVICE_STOPPED {
            return Ok(None);
        }
        let mut needed = 0u32;
        let _ = QueryServiceConfigW(service.0, None, 0, &mut needed);
        let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        let cfg = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        QueryServiceConfigW(service.0, Some(cfg), (buf.len() * 8) as u32, &mut needed).map_err(|e| format!("cannot read the WinDivert service: {e}"))?;
        let image = (*cfg).lpBinaryPathName.to_string().unwrap_or_default();
        if image_path(&image).is_file() {
            return Ok(None);
        }
        let no = SERVICE_NO_CHANGE;
        ChangeServiceConfigW(
            service.0,
            ENUM_SERVICE_TYPE(no),
            SERVICE_START_TYPE(no),
            SERVICE_ERROR(no),
            &HSTRING::from(sys.as_os_str()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
        .map_err(|e| format!("cannot repair the WinDivert service (it points at the missing {image}): {e}"))?;
        Ok(Some(image))
    }
}

/// The file a kernel service's image path names: quotes and the `\??\` prefix removed.
fn image_path(image: &str) -> PathBuf {
    let p = image.trim().trim_matches('"');
    PathBuf::from(p.strip_prefix(r"\??\").unwrap_or(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_path_strips_quotes_and_nt_prefix() {
        let want = PathBuf::from(r"C:\Program Files\easy-dpi\WinDivert64.sys");
        assert_eq!(image_path(r"C:\Program Files\easy-dpi\WinDivert64.sys"), want);
        assert_eq!(image_path(r#""C:\Program Files\easy-dpi\WinDivert64.sys""#), want);
        assert_eq!(image_path(r"\??\C:\Program Files\easy-dpi\WinDivert64.sys"), want);
    }

    #[test]
    fn writes_missing_driver_and_repairs_wrong_one() {
        let dir = std::env::temp_dir().join(format!("easy-dpi-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = ensure_in(&dir).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), WINDIVERT_SYS);
        std::fs::write(&p, b"old").unwrap();
        ensure_in(&dir).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), WINDIVERT_SYS);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
