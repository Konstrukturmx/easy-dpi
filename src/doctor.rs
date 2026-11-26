//! Diagnosis and the automatic problem-fixer's plan.
//!
//! The auto-fixer only ever changes easy-dpi's OWN settings (DNS fix, preset) and
//! re-tests end to end. It never changes antivirus settings. When something downstream of
//! the engine is still killing the target — almost always Kaspersky's traffic inspection —
//! it is reported with the manual steps the user performs in Kaspersky's own window.

use crate::config::Config;
use crate::presets;
use crate::selftest::Verdict;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Ok,
    Warn,
    Problem,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

impl Finding {
    fn new(severity: Severity, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { severity, title: title.into(), detail: detail.into() }
    }
}

/// Turning on Windows' own encrypted DNS. This defeats the ISP's DNS poisoning without touching
/// the antivirus at all (the lookups go out over HTTPS, which the ISP can't fake), and it's the
/// fix we verified returns the target's real addresses on a poisoned line.
pub const DOH_STEPS: &str = "Option A — turn on Windows Encrypted DNS (doesn't touch Kaspersky):\n\
     1. Settings → Network & internet → Ethernet (or Wi-Fi).\n\
     2. DNS server assignment → Edit → Manual.\n\
     3. IPv4 On: Preferred DNS 1.1.1.1, DNS over HTTPS = On (automatic template).\n\
     4. IPv6 On: Preferred DNS 2606:4700:4700::1111, DNS over HTTPS = On.\n\
     5. Save, then restart the target app.";

/// Exact steps the user performs inside Kaspersky. easy-dpi never does these itself:
/// an antivirus only grants exclusions through its own interface, by design.
pub const KASPERSKY_STEPS: &str = "In Kaspersky's own window (click \"Open Kaspersky\"):\n\
     1. Settings (gear) → Security → but first, Settings → Additional → Threats and Exclusions \
     → Manage exclusions → Add: add the easy-dpi.exe folder, and set it to not scan network traffic.\n\
     2. Settings → Additional → Network: turn OFF \"Scan encrypted connections\" (or set it to not scan), \
     or add discord.com and discordapp.com to its exclusions.\n\
     3. Settings → Additional → Self-Defense can stay ON.\n\
     4. Apply, then come back here and press \"Re-test\".\n\
     If it still fails, pause Kaspersky protection briefly and re-test to confirm it is the cause.";

/// What the auto-fixer can change (easy-dpi settings only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remedy {
    EnableDnsFix,
    Preset(&'static str),
}

impl Remedy {
    pub fn describe(&self) -> String {
        match self {
            Remedy::EnableDnsFix => "turn on the DNS fix".into(),
            Remedy::Preset(id) => {
                let name = presets::by_id(id).map(|p| p.name).unwrap_or(id);
                format!("try preset \"{name}\"")
            }
        }
    }

    /// Applies the change to `cfg`. Returns false if it was already in that state (skip it).
    pub fn apply(&self, cfg: &mut Config) -> bool {
        match self {
            Remedy::EnableDnsFix => {
                if cfg.dns_fix {
                    return false;
                }
                cfg.dns_fix = true;
                true
            }
            Remedy::Preset(id) => match presets::by_id(id) {
                Some(p) if !p.matches(cfg) => {
                    p.apply(cfg);
                    true
                }
                _ => false,
            },
        }
    }
}

/// The ordered remedies the auto-fixer walks: DNS fix first (cheapest and most common on
/// Turkish ISPs), then each preset, starting from the tested one.
pub fn remedy_plan(cfg: &Config) -> Vec<Remedy> {
    let mut plan = Vec::new();
    if !cfg.dns_fix {
        plan.push(Remedy::EnableDnsFix);
    }
    for p in presets::PRESETS {
        plan.push(Remedy::Preset(p.id));
    }
    plan
}

/// Turns a self-test verdict (plus system facts) into findings for the window.
pub fn advise(verdict: &Verdict, kaspersky_active: bool, conflicting_windivert: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    if conflicting_windivert {
        out.push(Finding::new(
            Severity::Problem,
            "Another WinDivert program is installed",
            "Run goodbye-dpi\\service_remove.cmd as administrator and reboot. Two WinDivert programs \
             fight over the same packets.",
        ));
    }
    match verdict {
        Verdict::Working => out.push(Finding::new(
            Severity::Ok,
            "The target is getting through",
            "A real TLS handshake to the target completed. Nothing to fix.",
        )),
        Verdict::NoConnectivity => out.push(Finding::new(
            Severity::Warn,
            "No internet right now",
            "Even a non-target site didn't respond, so this isn't a DPI problem. Check your connection \
             and run the test again.",
        )),
        Verdict::DnsBlocked => {
            if kaspersky_active {
                out.push(Finding::new(
                    Severity::Problem,
                    "Kaspersky is blocking the DNS fix",
                    format!(
                        "Your ISP fakes the target's address (DNS poisoning), and the TLS bypass itself is \
                         working — only the address lookup is wrong. The app normally corrects this, but \
                         Kaspersky owns DNS on this PC: it hides the lookups from the app and protects the \
                         Windows hosts file, so neither built-in fix can take effect. Correct the lookup one \
                         of these two ways:\n\n{DOH_STEPS}\n\nOption B — {KASPERSKY_STEPS}"
                    ),
                ));
            } else {
                out.push(Finding::new(
                    Severity::Problem,
                    "The target's DNS is being faked",
                    format!(
                        "Your ISP returns a fake address for the target. The app pins the real addresses itself, \
                         but couldn't this time — the unfiltered resolver ports may also be blocked, or the \
                         hosts file isn't writable. Turn on Windows Encrypted DNS as a reliable alternative:\n\n{DOH_STEPS}"
                    ),
                ));
            }
        }
        Verdict::TlsBlocked { our_desync_worked } => {
            if *our_desync_worked && kaspersky_active {
                out.push(Finding::new(
                    Severity::Problem,
                    "Kaspersky is still blocking the target",
                    format!(
                        "The engine is desyncing target handshakes, but the connection is still killed \
                         before it reaches the server, and Kaspersky's traffic inspection is running. \
                         easy-dpi can't change Kaspersky's settings — you grant the exemption in Kaspersky.\n\n{KASPERSKY_STEPS}"
                    ),
                ));
            } else if *our_desync_worked {
                out.push(Finding::new(
                    Severity::Problem,
                    "Something downstream is resetting the target",
                    "The engine is desyncing handshakes, but the connection is still killed before the server. \
                     Another local security product (firewall/antivirus) is the usual cause; add easy-dpi \
                     and the target to its exclusions.",
                ));
            } else {
                out.push(Finding::new(
                    Severity::Problem,
                    "This preset isn't getting the target through",
                    "The handshake is still blocked. Let the auto-fixer try the other presets, or pick one \
                     manually and re-test.",
                ));
                if kaspersky_active {
                    out.push(Finding::new(
                        Severity::Warn,
                        "Kaspersky is running",
                        "If no preset works, Kaspersky's traffic inspection is the likely cause. See its \
                         steps after the auto-fixer finishes.",
                    ));
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- system facts (Windows)

/// Services registered by OTHER DPI tools. The bare "WinDivert" / "WinDivert14" services are
/// the shared driver's own and are registered by easy-dpi too, so they are not a conflict;
/// a genuinely incompatible driver version shows up as an open error at Start instead.
const CONFLICTS: &[&str] = &["GoodbyeDPI", "zapret", "winws", "winws1", "GoodbyeDPI_x86_64"];

/// `true` if another DPI tool's service is registered (would fight over the same packets).
pub fn conflicting_windivert() -> bool {
    CONFLICTS.iter().any(|s| service_exists(s))
}

#[cfg(windows)]
fn service_exists(name: &str) -> bool {
    use std::os::windows::process::CommandExt;
    std::process::Command::new("sc.exe")
        .args(["query", name])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn service_exists(_name: &str) -> bool {
    false
}

/// Kaspersky processes whose presence means its traffic inspection may interfere.
const KAV_PROCESSES: &[&str] = &["avp.exe", "avpui.exe", "kavfs.exe", "ksde.exe", "ksdeui.exe"];

#[cfg(windows)]
pub fn kaspersky_active() -> bool {
    crate::launcher::any_process_running(KAV_PROCESSES)
}

#[cfg(not(windows))]
pub fn kaspersky_active() -> bool {
    false
}

/// Finds Kaspersky's UI executable so the app can offer to open it (it never drives it).
pub fn find_kaspersky_ui() -> Option<PathBuf> {
    let roots = [std::env::var_os("ProgramFiles(x86)"), std::env::var_os("ProgramFiles")];
    for root in roots.into_iter().flatten() {
        let base = PathBuf::from(root).join("Kaspersky Lab");
        if let Ok(entries) = std::fs::read_dir(&base) {
            for e in entries.flatten() {
                for exe in ["avpui.exe", "avp.exe"] {
                    let p = e.path().join(exe);
                    if p.exists() {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

/// Opens Kaspersky's own window so the user can change its settings. easy-dpi never
/// drives it or changes anything in it.
#[cfg(windows)]
pub fn open_kaspersky() -> Result<(), String> {
    let exe = find_kaspersky_ui().ok_or("Kaspersky window not found — open it from the system tray clock area.")?;
    crate::launcher::spawn_unelevated(&exe, &format!("\"{}\"", exe.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remedy_plan_puts_dns_fix_first_then_presets() {
        let off = Config { dns_fix: false, ..Config::default() };
        let plan = remedy_plan(&off);
        assert_eq!(plan[0], Remedy::EnableDnsFix);
        assert_eq!(plan.len(), 1 + presets::PRESETS.len());

        let on = Config { dns_fix: true, ..Config::default() };
        assert!(!remedy_plan(&on).contains(&Remedy::EnableDnsFix));
    }

    #[test]
    fn enable_dns_fix_is_skipped_when_already_on() {
        let mut c = Config { dns_fix: true, ..Config::default() };
        assert!(!Remedy::EnableDnsFix.apply(&mut c));
        let mut c2 = Config { dns_fix: false, ..Config::default() };
        assert!(Remedy::EnableDnsFix.apply(&mut c2));
        assert!(c2.dns_fix);
    }

    #[test]
    fn kaspersky_tls_block_names_kaspersky_and_keeps_self_defense() {
        let f = advise(&Verdict::TlsBlocked { our_desync_worked: true }, true, false);
        assert_eq!(f[0].severity, Severity::Problem);
        assert!(f[0].detail.contains("Kaspersky"));
        assert!(f[0].detail.contains("Self-Defense can stay ON"));
    }

    #[test]
    fn dns_block_advises_dns_fix() {
        let f = advise(&Verdict::DnsBlocked, false, false);
        assert!(f.iter().any(|x| x.title.contains("DNS")));
    }

    #[test]
    fn conflict_is_reported_first() {
        let f = advise(&Verdict::Working, false, true);
        assert_eq!(f[0].title, "Another WinDivert program is installed");
    }

    #[test]
    fn working_is_ok() {
        let f = advise(&Verdict::Working, true, false);
        assert_eq!(f[0].severity, Severity::Ok);
    }
}
