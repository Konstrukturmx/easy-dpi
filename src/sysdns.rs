//! One-click "Cloudflare encrypted DNS" for the active network adapter, and its undo.
//!
//! This changes a Windows system setting, so it only ever runs when the user clicks the button
//! (never from the auto-fixer). It writes exactly what Windows Settings writes for
//! "DNS server assignment: Manual, DNS over HTTPS: On (automatic template)":
//! - IPv4 DNS `1.1.1.1`, `1.0.0.1` and IPv6 DNS `2606:4700:4700::1111`, `::1001` on the adapter;
//! - per-server `DohInterfaceSettings\Doh[6]\<ip>` keys with `DohFlags` (QWORD) and `DohTemplate`.
//!
//! Before the first change it saves the adapter's previous DNS settings to
//! `dns-backup.json` next to the config, and "Restore" puts exactly those back.
//!
//! Everything that reaches the generated PowerShell is either a constant or validated here
//! (adapter GUID, interface index, IPs, templates), so a tampered backup file can't inject code.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;

/// `DohFlags` value Windows Settings writes for "On (automatic template)" (seen on the working PC).
pub const DOH_FLAGS_ON: u64 = 17;
/// Windows 11 (build 22000) is the first with per-adapter encrypted DNS.
pub const MIN_BUILD: u32 = 22000;

/// (registry family key, server, DoH template). Templates as Windows' own Cloudflare entries.
pub const CLOUDFLARE: &[(&str, &str, &str)] = &[
    ("Doh", "1.1.1.1", "https://one.one.one.one/dns-query"),
    ("Doh", "1.0.0.1", "https://one.one.one.one/dns-query"),
    ("Doh6", "2606:4700:4700::1111", "https://cloudflare-dns.com/dns-query"),
    ("Doh6", "2606:4700:4700::1001", "https://cloudflare-dns.com/dns-query"),
];

/// One per-server DoH setting under the adapter's `DohInterfaceSettings` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DohEntry {
    pub family: String,
    pub server: String,
    pub flags: u64,
    #[serde(default)]
    pub template: String,
}

/// The adapter's DNS state before a change (also what the read-only snapshot script returns).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub index: u32,
    #[serde(default)]
    pub alias: String,
    pub guid: String,
    /// Static IPv4 DNS servers (`Tcpip` `NameServer`); empty = automatic (DHCP).
    #[serde(default)]
    pub static_v4: String,
    #[serde(default)]
    pub static_v6: String,
    #[serde(default)]
    pub doh: Vec<DohEntry>,
}

impl Snapshot {
    pub fn v4_servers(&self) -> Vec<IpAddr> {
        split_servers(&self.static_v4)
    }
    pub fn v6_servers(&self) -> Vec<IpAddr> {
        split_servers(&self.static_v6)
    }

    /// `true` if the adapter already has exactly the Cloudflare DoH setup.
    pub fn is_cloudflare_doh(&self) -> bool {
        let want: Vec<IpAddr> = CLOUDFLARE.iter().map(|c| c.1.parse().unwrap()).collect();
        let have: Vec<IpAddr> = self.v4_servers().into_iter().chain(self.v6_servers()).collect();
        want.iter().all(|w| have.contains(w))
            && CLOUDFLARE.iter().all(|(fam, ip, _)| {
                self.doh.iter().any(|e| e.family == *fam && e.server == *ip && e.flags == DOH_FLAGS_ON)
            })
    }

    /// How many configured DoH servers carry exactly the "On (automatic template)" flags.
    /// Other values are reported as-is: their meaning isn't documented.
    pub fn doh_auto_count(&self) -> usize {
        self.doh.iter().filter(|e| e.flags == DOH_FLAGS_ON).count()
    }

    /// Rejects anything that isn't a well-formed value before it is put into a script.
    pub fn validate(&self) -> Result<(), String> {
        if !is_guid(&self.guid) {
            return Err(format!("bad adapter id {:?}", self.guid));
        }
        if self.index == 0 {
            return Err("bad interface index".into());
        }
        for s in [&self.static_v4, &self.static_v6] {
            if !s.trim().is_empty() && split_servers(s).len() != s.split([',', ' ']).filter(|x| !x.is_empty()).count() {
                return Err(format!("bad DNS server list {s:?}"));
            }
        }
        for e in &self.doh {
            if e.family != "Doh" && e.family != "Doh6" {
                return Err(format!("bad DoH family {:?}", e.family));
            }
            if e.server.parse::<IpAddr>().is_err() {
                return Err(format!("bad DoH server {:?}", e.server));
            }
            if !e.template.is_empty() && !is_safe_template(&e.template) {
                return Err(format!("bad DoH template {:?}", e.template));
            }
        }
        Ok(())
    }
}

fn split_servers(s: &str) -> Vec<IpAddr> {
    s.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()).filter_map(|x| x.parse().ok()).collect()
}

/// `{8-4-4-4-12}` hex.
pub fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    b[1..37].iter().enumerate().all(|(i, &c)| if [8, 13, 18, 23].contains(&i) { c == b'-' } else { c.is_ascii_hexdigit() })
}

fn is_safe_template(t: &str) -> bool {
    t.starts_with("https://")
        && t.len() < 512
        && t.bytes().all(|c| c.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&()*+,;=%".contains(&c))
        && !t.contains('\'')
}

/// A single-quoted PowerShell string literal.
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

const DOH_BASE: &str = r"HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters";

/// Read-only: prints the active physical adapter's DNS state as JSON.
pub const SNAPSHOT_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$phys = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -ExpandProperty ifIndex)
$best = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Where-Object { $phys -contains $_.ifIndex } |
    Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric } |
    Select-Object -First 1
if (-not $best) { throw 'No connected network adapter with an internet route was found.' }
$a = Get-NetAdapter -InterfaceIndex $best.ifIndex
$g = $a.InterfaceGuid
$v4 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g" -Name NameServer -ErrorAction SilentlyContinue).NameServer
$v6 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$g" -Name NameServer -ErrorAction SilentlyContinue).NameServer
$base = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$g\DohInterfaceSettings"
$doh = @()
foreach ($fam in 'Doh', 'Doh6') {
    Get-ChildItem (Join-Path $base $fam) -ErrorAction SilentlyContinue | ForEach-Object {
        $doh += [pscustomobject]@{ family = $fam; server = $_.PSChildName; flags = [uint64]($_.GetValue('DohFlags')); template = [string]$_.GetValue('DohTemplate') }
    }
}
[pscustomobject]@{ index = [uint32]$a.ifIndex; alias = [string]$a.Name; guid = [string]$g; static_v4 = [string]$v4; static_v6 = [string]$v6; doh = @($doh) } | ConvertTo-Json -Depth 4 -Compress"#;

/// netsh lines that set one family's servers (`dhcp` when `servers` is empty).
fn netsh_family(family: &str, index: u32, servers: &[IpAddr]) -> String {
    let mut s = String::new();
    match servers.split_first() {
        None => s.push_str(&format!("netsh interface {family} set dnsservers name={index} source=dhcp | Out-Null\nCheck 'reset {family} DNS'\n")),
        Some((first, rest)) => {
            s.push_str(&format!(
                "netsh interface {family} set dnsservers name={index} source=static address={first} register=primary validate=no | Out-Null\nCheck 'set {family} DNS'\n"
            ));
            for (i, ip) in rest.iter().enumerate() {
                s.push_str(&format!(
                    "netsh interface {family} add dnsservers name={index} address={ip} index={} validate=no | Out-Null\nCheck 'add {family} DNS'\n",
                    i + 2
                ));
            }
        }
    }
    s
}

fn script_header(guid: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\nfunction Check($what) {{ if ($LASTEXITCODE) {{ throw \"netsh could not $what (exit $LASTEXITCODE)\" }} }}\n$base = {}\n",
        ps_quote(&format!(r"{DOH_BASE}\{guid}\DohInterfaceSettings"))
    )
}

fn set_doh_line(family: &str, server: &str, flags: u64, template: &str) -> String {
    let key = format!("(Join-Path $base {})", ps_quote(&format!(r"{family}\{server}")));
    let mut s = format!("$k = {key}\nif (-not (Test-Path -LiteralPath $k)) {{ New-Item -Path $k -Force | Out-Null }}\n");
    s.push_str(&format!("New-ItemProperty -LiteralPath $k -Name DohFlags -PropertyType QWord -Value {flags} -Force | Out-Null\n"));
    if !template.is_empty() {
        s.push_str(&format!(
            "New-ItemProperty -LiteralPath $k -Name DohTemplate -PropertyType String -Value {} -Force | Out-Null\n",
            ps_quote(template)
        ));
    }
    s
}

/// Script that switches the adapter in `snap` to Cloudflare with DoH on (automatic template).
pub fn apply_script(snap: &Snapshot) -> Result<String, String> {
    snap.validate()?;
    let mut s = script_header(&snap.guid);
    // DoH settings first, so the server change below makes the DNS client pick them up.
    for (fam, ip, tpl) in CLOUDFLARE {
        s.push_str(&set_doh_line(fam, ip, DOH_FLAGS_ON, tpl));
    }
    let ips = |fam: &str| -> Vec<IpAddr> { CLOUDFLARE.iter().filter(|c| c.0 == fam).map(|c| c.1.parse().unwrap()).collect() };
    s.push_str(&netsh_family("ipv4", snap.index, &ips("Doh")));
    s.push_str(&netsh_family("ipv6", snap.index, &ips("Doh6")));
    s.push_str("Clear-DnsClientCache\n");
    Ok(s)
}

/// Script that returns the adapter to the state saved in `backup`.
pub fn restore_script(backup: &Snapshot) -> Result<String, String> {
    backup.validate()?;
    let mut s = script_header(&backup.guid);
    for (fam, ip, _) in CLOUDFLARE {
        s.push_str(&format!(
            "Remove-Item -LiteralPath (Join-Path $base {}) -Recurse -ErrorAction SilentlyContinue\n",
            ps_quote(&format!(r"{fam}\{ip}"))
        ));
    }
    for e in &backup.doh {
        s.push_str(&set_doh_line(&e.family, &e.server, e.flags, &e.template));
    }
    s.push_str(&netsh_family("ipv4", backup.index, &backup.v4_servers()));
    s.push_str(&netsh_family("ipv6", backup.index, &backup.v6_servers()));
    s.push_str("Clear-DnsClientCache\n");
    Ok(s)
}

/// Where the pre-change state is kept.
pub fn backup_path() -> Option<PathBuf> {
    crate::config::Config::path().and_then(|p| p.parent().map(|d| d.join("dns-backup.json")))
}

pub fn load_backup() -> Option<Snapshot> {
    let text = std::fs::read_to_string(backup_path()?).ok()?;
    serde_json::from_str(&text).ok()
}

/// `-EncodedCommand` takes base64 of the UTF-16LE script, which avoids every quoting problem.
pub fn encode_command(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&bytes)
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Runs a script with Windows PowerShell (hidden) and returns its stdout.
#[cfg(windows)]
pub fn run_powershell(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let exe = PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let out = std::process::Command::new(exe)
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encode_command(script)])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map_err(|e| format!("cannot run PowerShell: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let first = err.lines().find(|l| !l.trim().is_empty()).unwrap_or("unknown error").trim();
        Err(first.trim_start_matches("Exception: ").to_string())
    }
}

/// The Windows build number (e.g. 26100).
#[cfg(windows)]
pub fn windows_build() -> Option<u32> {
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    use windows::core::w;
    let mut buf = [0u16; 32];
    let mut len = std::mem::size_of_val(&buf) as u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
            w!("CurrentBuildNumber"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut len),
        )
    };
    if r.is_err() {
        return None;
    }
    let chars = (len as usize / 2).min(buf.len());
    String::from_utf16_lossy(&buf[..chars]).trim_end_matches('\0').trim().parse().ok()
}

/// Reads the active adapter's DNS state (changes nothing).
#[cfg(windows)]
pub fn snapshot() -> Result<Snapshot, String> {
    let json = run_powershell(SNAPSHOT_SCRIPT)?;
    let snap: Snapshot = serde_json::from_str(&json).map_err(|e| format!("unexpected adapter data: {e}"))?;
    snap.validate()?;
    Ok(snap)
}

/// Switches the active adapter to Cloudflare encrypted DNS. Saves a backup first (once: a second
/// Apply never overwrites the original settings with Cloudflare ones). Returns a status line.
#[cfg(windows)]
pub fn apply_cloudflare() -> Result<String, String> {
    if let Some(b) = windows_build()
        && b < MIN_BUILD
    {
        return Err(format!("Encrypted DNS per adapter needs Windows 11 (this is build {b}). Nothing was changed."));
    }
    let snap = snapshot()?;
    if load_backup().is_none_or(|b| b.guid != snap.guid) {
        let path = backup_path().ok_or("no settings folder")?;
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        }
        let text = serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?;
        std::fs::write(&path, text).map_err(|e| format!("cannot save the DNS backup: {e}"))?;
    }
    run_powershell(&apply_script(&snap)?)?;
    let after = snapshot()?;
    if after.is_cloudflare_doh() {
        Ok(format!("\"{}\" now uses Cloudflare DNS with DNS over HTTPS (IPv4 + IPv6).", after.alias))
    } else {
        Err(format!("The settings were written but \"{}\" doesn't show them yet; open Windows Settings → Network to check.", after.alias))
    }
}

/// Puts the saved pre-change DNS settings back and deletes the backup.
#[cfg(windows)]
pub fn restore() -> Result<String, String> {
    let backup = load_backup().ok_or("There is no saved DNS setting to restore (Apply was never used).")?;
    run_powershell(&restore_script(&backup)?)?;
    if let Some(p) = backup_path() {
        let _ = std::fs::remove_file(p);
    }
    Ok(format!("\"{}\" DNS settings restored to what they were before.", backup.alias))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUID: &str = "{8BFC595B-5ACE-4F69-B217-293B07499842}";

    fn snap(v4: &str, v6: &str, doh: Vec<DohEntry>) -> Snapshot {
        Snapshot { index: 11, alias: "Ethernet".into(), guid: GUID.into(), static_v4: v4.into(), static_v6: v6.into(), doh }
    }

    fn cf_doh() -> Vec<DohEntry> {
        CLOUDFLARE.iter().map(|(f, s, t)| DohEntry { family: (*f).into(), server: (*s).into(), flags: 17, template: (*t).into() }).collect()
    }

    #[test]
    fn the_users_working_setup_is_recognised() {
        // exactly what the working PC has (Settings wrote 17 for "On (automatic template)")
        let s = snap("1.1.1.1,1.0.0.1", "2606:4700:4700::1111,2606:4700:4700::1001", cf_doh());
        assert!(s.is_cloudflare_doh());
        assert!(!snap("", "", vec![]).is_cloudflare_doh(), "DHCP");
        let mut off = cf_doh();
        off[0].flags = 2; // DoH off for 1.1.1.1
        assert!(!snap("1.1.1.1,1.0.0.1", "2606:4700:4700::1111,2606:4700:4700::1001", off).is_cloudflare_doh());
    }

    #[test]
    fn apply_script_sets_both_families_and_doh_on() {
        let s = apply_script(&snap("", "", vec![])).unwrap();
        assert!(s.contains("netsh interface ipv4 set dnsservers name=11 source=static address=1.1.1.1 register=primary"));
        assert!(s.contains("netsh interface ipv4 add dnsservers name=11 address=1.0.0.1 index=2"));
        assert!(s.contains("netsh interface ipv6 set dnsservers name=11 source=static address=2606:4700:4700::1111"));
        assert!(s.contains("netsh interface ipv6 add dnsservers name=11 address=2606:4700:4700::1001 index=2"));
        assert_eq!(s.matches("-Name DohFlags -PropertyType QWord -Value 17").count(), 4);
        assert!(s.contains(r"'Doh6\2606:4700:4700::1111'"));
        assert!(s.contains(&format!(r"InterfaceSpecificParameters\{GUID}\DohInterfaceSettings'")));
        assert!(s.contains("Clear-DnsClientCache"));
        // existing keys are never recreated (New-Item -Force on a registry key would wipe it)
        assert!(s.contains("if (-not (Test-Path -LiteralPath $k)) { New-Item"));
    }

    #[test]
    fn restore_returns_dhcp_adapters_to_automatic() {
        let s = restore_script(&snap("", "", vec![])).unwrap();
        assert!(s.contains("netsh interface ipv4 set dnsservers name=11 source=dhcp"));
        assert!(s.contains("netsh interface ipv6 set dnsservers name=11 source=dhcp"));
        assert_eq!(s.matches("Remove-Item").count(), 4, "our four DoH keys go");
        assert!(!s.contains("DohFlags"), "nothing to recreate");
    }

    #[test]
    fn restore_puts_static_servers_and_old_doh_back() {
        let old = vec![DohEntry { family: "Doh".into(), server: "8.8.8.8".into(), flags: 1, template: "https://dns.google/dns-query".into() }];
        let s = restore_script(&snap("8.8.8.8 8.8.4.4", "", old)).unwrap();
        assert!(s.contains("source=static address=8.8.8.8 register=primary"));
        assert!(s.contains("address=8.8.4.4 index=2"));
        assert!(s.contains("netsh interface ipv6 set dnsservers name=11 source=dhcp"));
        assert!(s.contains(r"'Doh\8.8.8.8'") && s.contains("-Value 1 -Force") && s.contains("'https://dns.google/dns-query'"));
    }

    #[test]
    fn tampered_backups_are_rejected_before_any_script_is_built() {
        let mut s = snap("", "", vec![]);
        s.guid = "{x'; Remove-Item C:\\ -Recurse; '}".into();
        assert!(apply_script(&s).is_err() && restore_script(&s).is_err());
        let s = snap("1.1.1.1; calc", "", vec![]);
        assert!(restore_script(&s).is_err());
        let s = snap("", "", vec![DohEntry { family: "Doh".into(), server: "1.1.1.1".into(), flags: 1, template: "https://x/'+(calc)+'".into() }]);
        assert!(restore_script(&s).is_err());
        let s = snap("", "", vec![DohEntry { family: "..\\..\\Run".into(), server: "1.1.1.1".into(), flags: 1, template: String::new() }]);
        assert!(restore_script(&s).is_err());
        let s = snap("", "", vec![DohEntry { family: "Doh".into(), server: "1.1.1.1\\..".into(), flags: 1, template: String::new() }]);
        assert!(restore_script(&s).is_err());
        let mut s = snap("", "", vec![]);
        s.index = 0;
        assert!(apply_script(&s).is_err());
    }

    #[test]
    fn guids_are_checked_strictly() {
        assert!(is_guid(GUID));
        assert!(is_guid("{8bfc595b-5ace-4f69-b217-293b07499842}"));
        assert!(!is_guid("8BFC595B-5ACE-4F69-B217-293B07499842"));
        assert!(!is_guid("{8BFC595B-5ACE-4F69-B217-293B0749984Z}"));
        assert!(!is_guid("{8BFC595B5ACE-4F69-B217-293B07499842-}"));
    }

    #[test]
    fn snapshot_json_from_powershell_parses() {
        let json = r#"{"index":11,"alias":"Ethernet","guid":"{8BFC595B-5ACE-4F69-B217-293B07499842}","static_v4":"1.1.1.1,1.0.0.1","static_v6":"","doh":[{"family":"Doh","server":"1.1.1.1","flags":17,"template":"https://one.one.one.one/dns-query"}]}"#;
        let s: Snapshot = serde_json::from_str(json).unwrap();
        assert_eq!(s.v4_servers().len(), 2);
        assert!(s.v6_servers().is_empty());
        s.validate().unwrap();
        // PowerShell emits an empty doh list as []
        let s: Snapshot = serde_json::from_str(r#"{"index":3,"guid":"{8BFC595B-5ACE-4F69-B217-293B07499842}","doh":[]}"#).unwrap();
        assert!(s.doh.is_empty() && s.static_v4.is_empty());
    }

    #[test]
    fn encoded_command_is_utf16le_base64() {
        // "ab" -> 61 00 62 00 -> YQBiAA==
        assert_eq!(encode_command("ab"), "YQBiAA==");
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
        assert_eq!(base64(b""), "");
    }
}
