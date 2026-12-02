//! Automatic updates from the project's GitHub releases.
//!
//! easy-dpi runs elevated and ships a kernel driver, so an update is only installed when ALL of
//! these hold:
//! - it comes over HTTPS from this repository's own release-download URL;
//! - its version is strictly newer than the running one (never a downgrade, never a pre-release);
//! - its size matches what the release advertises and stays under a sane limit;
//! - it carries an intact Authenticode signature whose signer certificate thumbprint is one of
//!   [`PINNED_SIGNERS`]. A self-signed signer is accepted only by that pinned thumbprint, never
//!   by trust in whatever certificate happens to be in a store.
//!
//! The swap renames the running exe to `easy-dpi.exe.old` (kept for a manual rollback) and moves
//! the verified download into its place; the caller then restarts the app.

use serde::Deserialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `owner/name` of the GitHub repository whose releases are installed.
pub const REPO: &str = "Konstrukturmx/easy-dpi";
/// The release asset that is downloaded (the bare signed exe, not the zip).
pub const ASSET_NAME: &str = "easy-dpi.exe";
/// SHA-1 thumbprints (upper-case hex) of the certificates allowed to sign an update.
/// `CN=discord-dpi test signing` (self-signed, valid to 2029-11-25).
pub const PINNED_SIGNERS: &[&str] = &["0ED8071EB74B16FA6EEC1EE58917F043219DF7EB"];
/// Largest download accepted (the exe is ~9 MB).
pub const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;
/// How often the background check runs.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// A plain `major.minor.patch` version. Missing parts are 0 (`v1.0` == `1.0.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    /// Parses `1`, `1.2`, `1.2.3`, with an optional leading `v`/`V`. Pre-release or build
    /// suffixes (`1.2.3-beta`, `1.2.3+x`) are rejected so they are never auto-installed.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
        if s.is_empty() {
            return None;
        }
        let mut parts = [0u32; 3];
        for (n, p) in s.split('.').enumerate() {
            if n == 3 || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            parts[n] = p.parse().ok()?;
        }
        Some(Self(parts[0], parts[1], parts[2]))
    }

    /// The running build's version (from Cargo.toml).
    pub fn current() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).unwrap_or(Self(0, 0, 0))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// The subset of GitHub's release JSON that is used.
#[derive(Debug, Clone, Deserialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub assets: Vec<Asset>,
    #[serde(default)]
    pub html_url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Asset {
    pub name: String,
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
}

/// A newer release that passed every pre-download check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Available {
    pub version: Version,
    pub tag: String,
    pub url: String,
    pub size: u64,
}

/// The only URL prefix a download may start with.
pub fn download_prefix() -> String {
    format!("https://github.com/{REPO}/releases/download/")
}

/// Decides whether `rel` is an update for `current`. `Ok(None)` = nothing to do.
pub fn pick_update(rel: &Release, current: Version) -> Result<Option<Available>, String> {
    if rel.draft || rel.prerelease {
        return Ok(None);
    }
    let version = Version::parse(&rel.tag_name).ok_or_else(|| format!("release tag \"{}\" is not a version", rel.tag_name))?;
    if version <= current {
        return Ok(None);
    }
    let asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(ASSET_NAME))
        .ok_or_else(|| format!("release {} has no {ASSET_NAME} asset", rel.tag_name))?;
    if !asset.browser_download_url.starts_with(&download_prefix()) {
        return Err(format!("unexpected download URL {}", asset.browser_download_url));
    }
    if asset.size == 0 || asset.size > MAX_ASSET_BYTES {
        return Err(format!("{ASSET_NAME} has an implausible size ({} bytes)", asset.size));
    }
    Ok(Some(Available { version, tag: rel.tag_name.clone(), url: asset.browser_download_url.clone(), size: asset.size }))
}

/// `true` if `thumbprint` (any case, spaces/colons ignored) is a pinned signer.
pub fn is_pinned_signer(thumbprint: &str) -> bool {
    let t: String = thumbprint.chars().filter(char::is_ascii_hexdigit).collect::<String>().to_ascii_uppercase();
    t.len() == 40 && PINNED_SIGNERS.iter().any(|p| p.eq_ignore_ascii_case(&t))
}

/// HTTPS client that trusts the Windows certificate store (schannel), so it keeps working
/// when an antivirus inspects TLS with its own root certificate.
fn agent() -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    ureq::Agent::config_builder()
        .tls_config(TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build())
        .timeout_global(Some(Duration::from_secs(120)))
        .https_only(true)
        .max_redirects(5)
        .user_agent(format!("easy-dpi/{} (+https://github.com/{REPO})", env!("CARGO_PKG_VERSION")))
        .build()
        .new_agent()
}

/// Reads the latest (non-draft, non-pre-release) release from GitHub.
pub fn fetch_latest() -> Result<Release, String> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let resp = agent()
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .call()
        .map_err(|e| match e {
            ureq::Error::StatusCode(404) => "the repository has no published release yet".to_string(),
            ureq::Error::StatusCode(403) => "GitHub rate limit reached; will retry later".to_string(),
            other => format!("could not reach GitHub: {other}"),
        })?;
    resp.into_body().with_config().limit(1024 * 1024).read_json::<Release>().map_err(|e| format!("bad release data: {e}"))
}

/// Downloads `av` to `dest` (overwriting) and checks the byte count.
pub fn download(av: &Available, dest: &Path) -> Result<(), String> {
    let resp = agent().get(&av.url).call().map_err(|e| format!("download failed: {e}"))?;
    let mut bytes = Vec::with_capacity(av.size as usize);
    resp.into_body()
        .into_reader()
        .take(MAX_ASSET_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("download interrupted: {e}"))?;
    if bytes.len() as u64 != av.size {
        return Err(format!("download is {} bytes, release says {}", bytes.len(), av.size));
    }
    std::fs::write(dest, &bytes).map_err(|e| format!("cannot write {}: {e}", dest.display()))
}

/// Paths used by the swap, all next to the running exe (same volume, so renames are atomic).
pub struct Paths {
    pub exe: PathBuf,
    pub new: PathBuf,
    pub old: PathBuf,
}

impl Paths {
    pub fn for_exe(exe: &Path) -> Self {
        let name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| ASSET_NAME.into());
        let dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
        Self { exe: exe.to_path_buf(), new: dir.join(format!("{name}.new")), old: dir.join(format!("{name}.old")) }
    }

    pub fn current() -> Result<Self, String> {
        std::env::current_exe().map(|e| Self::for_exe(&e)).map_err(|e| format!("cannot locate the exe: {e}"))
    }
}

/// Moves the verified `paths.new` over the running exe; the old one becomes `paths.old`.
/// Windows allows renaming a running image, so no helper process is needed.
pub fn swap(paths: &Paths) -> Result<(), String> {
    let _ = std::fs::remove_file(&paths.old);
    std::fs::rename(&paths.exe, &paths.old).map_err(|e| format!("cannot move the running exe aside: {e}"))?;
    if let Err(e) = std::fs::rename(&paths.new, &paths.exe) {
        let _ = std::fs::rename(&paths.old, &paths.exe); // put the original back
        return Err(format!("cannot move the update into place: {e}"));
    }
    Ok(())
}

/// Undoes [`swap`]: the old exe goes back, the rejected one is deleted.
pub fn rollback(paths: &Paths) -> Result<(), String> {
    let _ = std::fs::remove_file(&paths.new);
    std::fs::rename(&paths.exe, &paths.new).map_err(|e| format!("cannot move the rejected update aside: {e}"))?;
    let r = std::fs::rename(&paths.old, &paths.exe).map_err(|e| format!("cannot restore the previous exe: {e}"));
    let _ = std::fs::remove_file(&paths.new);
    r
}

/// Keeps `path` open so nobody can change, rename or replace it. An antivirus may be scanning the
/// new file for a moment, so opening is retried for ~2 s.
#[cfg(windows)]
fn lock_unchanged(path: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    let mut last = String::new();
    for _ in 0..10 {
        match std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(path) {
            Ok(f) => return Ok(f),
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(format!("cannot lock {}: {last}", path.display()))
}

#[cfg(not(windows))]
fn lock_unchanged(path: &Path) -> Result<std::fs::File, String> {
    std::fs::File::open(path).map_err(|e| e.to_string())
}

/// Swaps the update in and checks its signature again in its final place. The download may have
/// waited a long time in a folder other programs can write to, so the earlier check isn't enough.
/// Keep the returned handle until the new exe has been started: while it is open the verified
/// file can't be replaced. If the check fails, the previous exe is put back.
pub fn swap_verified(paths: &Paths, verify: &dyn Fn(&Path) -> Result<String, String>) -> Result<std::fs::File, String> {
    if let Err(e) = verify(&paths.new) {
        let _ = std::fs::remove_file(&paths.new);
        return Err(format!("the downloaded update was changed: {e}"));
    }
    swap(paths)?;
    let checked = lock_unchanged(&paths.exe).and_then(|lock| verify(&paths.exe).map(|_| lock));
    checked.map_err(|e| match rollback(paths) {
        Ok(()) => format!("the update was rejected: {e}"),
        Err(r) => format!("the update was rejected: {e}; {r}"),
    })
}

/// `true` when `tag` was already installed and yet is still offered as newer: the release's exe
/// is older than its tag (a stale asset or a forgotten version bump). Installing it again would
/// restart the app into the same old version over and over, so it's skipped.
pub fn already_tried(tag: &str, last_installed_tag: &str) -> bool {
    !last_installed_tag.is_empty() && tag == last_installed_tag
}

/// Checks GitHub and, if a newer verified build exists, downloads and verifies it into
/// `paths.new`. Returns the version and tag that are ready to be swapped in, or `None`.
pub fn prepare(paths: &Paths, last_installed_tag: &str, log: &dyn Fn(String)) -> Result<Option<(Version, String)>, String> {
    let rel = fetch_latest()?;
    let Some(av) = pick_update(&rel, Version::current())? else {
        log(format!("update: {} is the latest version", Version::current()));
        return Ok(None);
    };
    if already_tried(&av.tag, last_installed_tag) {
        log(format!(
            "update: {} was installed before but this is still {}; its exe is older than its tag, not retrying",
            av.tag,
            Version::current()
        ));
        return Ok(None);
    }
    log(format!("update: {} available ({} bytes), downloading", av.tag, av.size));
    let _ = std::fs::remove_file(&paths.new);
    download(&av, &paths.new)?;
    match verify_signer(&paths.new) {
        Ok(thumb) => {
            log(format!("update: signature OK (signer {thumb})"));
            Ok(Some((av.version, av.tag)))
        }
        Err(e) => {
            let _ = std::fs::remove_file(&paths.new);
            Err(format!("update rejected: {e}"))
        }
    }
}

/// Verifies the Authenticode signature of `file` and returns the signer's thumbprint if it is
/// pinned. The digest must be intact; the chain may end in an untrusted (self-signed) root
/// only because the signer is then matched by its pinned thumbprint.
#[cfg(windows)]
pub fn verify_signer(file: &Path) -> Result<String, String> {
    let thumb = authenticode::signer_thumbprint(file)?;
    if is_pinned_signer(&thumb) { Ok(thumb) } else { Err(format!("signed by an unknown certificate ({thumb})")) }
}

#[cfg(not(windows))]
pub fn verify_signer(_file: &Path) -> Result<String, String> {
    Err("signature checks need Windows".into())
}

#[cfg(windows)]
mod authenticode {
    use std::path::Path;
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::Cryptography::{CERT_SHA1_HASH_PROP_ID, CertGetCertificateContextProperty};
    use windows::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
        WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    };
    use windows::core::{HSTRING, PCWSTR};

    /// The chain ends in a root that isn't trusted (expected for a self-signed signer).
    const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109_u32 as i32;

    pub fn signer_thumbprint(file: &Path) -> Result<String, String> {
        let path = HSTRING::from(file.as_os_str());
        let mut info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(path.as_ptr()),
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe { WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast()) };
        let result = if status == 0 || status == CERT_E_UNTRUSTEDROOT {
            unsafe { thumbprint_from_state(data.hWVTStateData) }
        } else {
            Err(describe(status))
        };
        // Always release the verification state.
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe { WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast()) };
        result
    }

    unsafe fn thumbprint_from_state(state: HANDLE) -> Result<String, String> {
        unsafe {
            let prov = WTHelperProvDataFromStateData(state);
            if prov.is_null() {
                return Err("no signature data".into());
            }
            let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
            if signer.is_null() || (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() {
                return Err("no signer certificate".into());
            }
            let cert = (*(*signer).pasCertChain).pCert;
            if cert.is_null() {
                return Err("no signer certificate".into());
            }
            let mut hash = [0u8; 20];
            let mut len = hash.len() as u32;
            CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, Some(hash.as_mut_ptr().cast()), &mut len)
                .map_err(|e| format!("cannot read the signer thumbprint: {e}"))?;
            Ok(hash[..len as usize].iter().map(|b| format!("{b:02X}")).collect())
        }
    }

    fn describe(status: i32) -> String {
        match status as u32 {
            0x800B_0100 => "the file is not signed".into(),
            0x8009_6010 => "the signature does not match the file (tampered or corrupt)".into(),
            0x800B_0101 => "the signing certificate has expired".into(),
            0x800B_010C => "the signing certificate was revoked".into(),
            0x800B_0111 => "the signer is explicitly distrusted".into(),
            s => format!("signature check failed (0x{s:08X})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(tag: &str, assets: &[(&str, &str, u64)]) -> Release {
        Release {
            tag_name: tag.into(),
            draft: false,
            prerelease: false,
            html_url: String::new(),
            assets: assets
                .iter()
                .map(|(n, u, s)| Asset { name: (*n).into(), browser_download_url: (*u).into(), size: *s })
                .collect(),
        }
    }

    fn good_url(tag: &str) -> String {
        format!("{}{tag}/easy-dpi.exe", download_prefix())
    }

    #[test]
    fn versions_parse_and_compare_numerically() {
        assert_eq!(Version::parse("v1.0"), Some(Version(1, 0, 0)));
        assert_eq!(Version::parse("1.2.3"), Some(Version(1, 2, 3)));
        assert_eq!(Version::parse("V2"), Some(Version(2, 0, 0)));
        assert!(Version::parse("1.10.0") > Version::parse("1.9.9"), "numeric, not lexical");
        assert!(Version::parse("1.1.0") > Version::parse("v1.0"));
        for bad in ["", "v", "1.2.3-beta", "1.2.3+b", "1..2", "1.2.3.4", "x1.0", " . "] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn current_version_matches_cargo() {
        assert_eq!(Version::current().to_string(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn newer_release_with_exe_asset_is_picked() {
        let url = good_url("v9.0.0");
        let r = rel("v9.0.0", &[("easy-dpi-9.0.0-win-x64.zip", "https://x/zip", 10), ("easy-dpi.exe", &url, 9_000_000)]);
        let av = pick_update(&r, Version(1, 1, 0)).unwrap().unwrap();
        assert_eq!(av.version, Version(9, 0, 0));
        assert_eq!(av.url, url);
        assert_eq!(av.size, 9_000_000);
    }

    #[test]
    fn same_older_draft_and_prerelease_are_ignored() {
        let url = good_url("v1.1.0");
        assert_eq!(pick_update(&rel("v1.1.0", &[("easy-dpi.exe", &url, 5)]), Version(1, 1, 0)), Ok(None));
        assert_eq!(pick_update(&rel("v1.0", &[("easy-dpi.exe", &url, 5)]), Version(1, 1, 0)), Ok(None), "no downgrade");
        let mut d = rel("v9.0.0", &[("easy-dpi.exe", &url, 5)]);
        d.draft = true;
        assert_eq!(pick_update(&d, Version(1, 0, 0)), Ok(None));
        d.draft = false;
        d.prerelease = true;
        assert_eq!(pick_update(&d, Version(1, 0, 0)), Ok(None));
    }

    #[test]
    fn suspicious_releases_are_rejected() {
        let cur = Version(1, 0, 0);
        assert!(pick_update(&rel("v2.0.0", &[]), cur).is_err(), "no exe asset");
        assert!(pick_update(&rel("v2.0.0", &[("easy-dpi.exe", "https://evil.example/easy-dpi.exe", 5)]), cur).is_err(), "foreign host");
        assert!(
            pick_update(&rel("v2.0.0", &[("easy-dpi.exe", "http://github.com/Konstrukturmx/easy-dpi/releases/download/v2/easy-dpi.exe", 5)]), cur)
                .is_err(),
            "plain http"
        );
        assert!(
            pick_update(&rel("v2.0.0", &[("easy-dpi.exe", "https://github.com/someone-else/easy-dpi/releases/download/v2/easy-dpi.exe", 5)]), cur)
                .is_err(),
            "other repository"
        );
        let url = good_url("v2.0.0");
        assert!(pick_update(&rel("v2.0.0", &[("easy-dpi.exe", &url, 0)]), cur).is_err(), "empty");
        assert!(pick_update(&rel("v2.0.0", &[("easy-dpi.exe", &url, MAX_ASSET_BYTES + 1)]), cur).is_err(), "too big");
        assert!(pick_update(&rel("latest", &[("easy-dpi.exe", &url, 5)]), cur).is_err(), "tag not a version");
    }

    #[test]
    fn github_release_json_parses() {
        let json = r#"{"tag_name":"v1.0","draft":false,"prerelease":false,"html_url":"https://github.com/x",
            "assets":[{"name":"easy-dpi.exe","size":8607744,"browser_download_url":"https://github.com/Konstrukturmx/easy-dpi/releases/download/v1.0/easy-dpi.exe","extra":1}],
            "body":"notes"}"#;
        let r: Release = serde_json::from_str(json).unwrap();
        assert_eq!(r.assets[0].size, 8_607_744);
        assert_eq!(pick_update(&r, Version(1, 0, 0)), Ok(None));
        assert!(pick_update(&r, Version(0, 9, 0)).unwrap().is_some());
    }

    #[test]
    fn a_release_that_didnt_take_is_not_retried() {
        assert!(already_tried("v1.2.0", "v1.2.0"), "installed v1.2.0 but still older: its exe is stale");
        assert!(!already_tried("v1.2.0", ""), "never installed anything");
        assert!(!already_tried("v1.3.0", "v1.2.0"), "a newer tag is a fresh attempt");
    }

    #[test]
    fn only_pinned_thumbprints_pass() {
        assert!(is_pinned_signer("0ED8071EB74B16FA6EEC1EE58917F043219DF7EB"));
        assert!(is_pinned_signer("0e d8 07 1e b7 4b 16 fa 6e ec 1e e5 89 17 f0 43 21 9d f7 eb"));
        assert!(!is_pinned_signer("070A70E017B5BB8F7A345688C82D8A578DAC404D"), "the other local cert");
        assert!(!is_pinned_signer(""));
        assert!(!is_pinned_signer("0ED8071EB74B16FA6EEC1EE58917F043219DF7"), "truncated");
    }

    #[test]
    fn swap_moves_the_update_in_and_keeps_the_old_exe() {
        let dir = std::env::temp_dir().join(format!("easy-dpi-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = Paths::for_exe(&dir.join("easy-dpi.exe"));
        std::fs::write(&p.exe, b"old").unwrap();
        std::fs::write(&p.new, b"new").unwrap();
        std::fs::write(&p.old, b"older").unwrap();
        swap(&p).unwrap();
        assert_eq!(std::fs::read(&p.exe).unwrap(), b"new");
        assert_eq!(std::fs::read(&p.old).unwrap(), b"old");
        assert!(!p.new.exists());
        // a missing download leaves the original in place
        assert!(swap(&p).is_err());
        assert_eq!(std::fs::read(&p.exe).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_update_changed_after_download_is_not_installed() {
        let dir = std::env::temp_dir().join(format!("easy-dpi-verify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = Paths::for_exe(&dir.join("easy-dpi.exe"));
        let fresh = || {
            std::fs::write(&p.exe, b"old").unwrap();
            std::fs::write(&p.new, b"good").unwrap();
        };
        let good = |f: &Path| if std::fs::read(f).unwrap() == b"good" { Ok("T".to_string()) } else { Err("bad signature".to_string()) };

        // changed before the install
        fresh();
        std::fs::write(&p.new, b"evil").unwrap();
        assert!(swap_verified(&p, &good).is_err());
        assert_eq!(std::fs::read(&p.exe).unwrap(), b"old");
        assert!(!p.new.exists());

        // changed between the first check and the swap: rolled back
        fresh();
        let first = std::cell::Cell::new(true);
        let racing = |f: &Path| {
            if first.replace(false) {
                std::fs::write(f, b"evil").unwrap();
                return Ok("T".to_string());
            }
            good(f)
        };
        assert!(swap_verified(&p, &racing).is_err());
        assert_eq!(std::fs::read(&p.exe).unwrap(), b"old");

        // intact: installed, and nobody can touch it while the handle is held
        fresh();
        let lock = swap_verified(&p, &good).unwrap();
        assert_eq!(std::fs::read(&p.exe).unwrap(), b"good");
        assert!(std::fs::write(&p.exe, b"evil").is_err());
        assert!(std::fs::rename(&p.exe, dir.join("x")).is_err());
        drop(lock);
        rollback(&p).unwrap();
        assert_eq!(std::fs::read(&p.exe).unwrap(), b"old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_locked_exe_can_still_be_started() {
        let exe = std::env::temp_dir().join(format!("easy-dpi-lock-{}.exe", std::process::id()));
        std::fs::copy(crate::winpath::system_tool("hostname.exe"), &exe).unwrap();
        let lock = lock_unchanged(&exe).unwrap();
        let out = std::process::Command::new(&exe).output();
        drop(lock);
        assert!(out.is_ok_and(|o| o.status.success()), "the updater starts the new exe while holding it");
        let _ = std::fs::remove_file(&exe);
    }

    #[test]
    fn unsigned_files_fail_verification() {
        let f = std::env::temp_dir().join(format!("easy-dpi-unsigned-{}.exe", std::process::id()));
        std::fs::write(&f, b"MZ not really a program").unwrap();
        assert!(verify_signer(&f).is_err());
        let _ = std::fs::remove_file(&f);
    }
}
