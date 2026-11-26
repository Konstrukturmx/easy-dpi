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

#[cfg(test)]
mod tests {
    use super::*;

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
