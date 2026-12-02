//! Diagnosis and the automatic problem-fixer's plan.
//!
//! The auto-fixer only ever changes easy-dpi's OWN settings (DNS fix, preset) and
//! re-tests end to end. It never changes antivirus settings. When something downstream of
//! the engine is still killing the target — almost always Kaspersky's traffic inspection —
//! it is reported with the manual steps the user performs in Kaspersky's own window.

use crate::config::Config;
use crate::engine::domains::DomainSet;
use crate::presets;
use crate::selftest::{Block, HostReport, Verdict, dominant_block, preset_order};
#[cfg(test)]
use crate::selftest::Reach;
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
    remedy_plan_for(cfg, None)
}

/// Like [`remedy_plan`], with the presets ordered for how the endpoints are actually blocked
/// (from the per-endpoint probe): e.g. checksum fakes first against drop-style DPI.
pub fn remedy_plan_for(cfg: &Config, block: Option<Block>) -> Vec<Remedy> {
    let mut plan = Vec::new();
    if !cfg.dns_fix {
        plan.push(Remedy::EnableDnsFix);
    }
    for id in preset_order(block) {
        if presets::by_id(id).is_some() {
            plan.push(Remedy::Preset(id));
        }
    }
    plan
}

/// The result of testing one set of settings.
#[derive(Debug, Clone)]
pub struct Trial {
    pub verdict: Verdict,
    pub poisoned: bool,
    /// The main target endpoint works (and isn't left with a poisoned lookup).
    pub fixed: bool,
    pub hosts: Vec<HostReport>,
}

impl Trial {
    fn open(&self) -> usize {
        self.hosts.iter().filter(|r| r.block == Block::Open).count()
    }

    /// Higher is better: the main endpoint first, then how many endpoints are reachable.
    fn score(&self) -> (bool, usize) {
        (self.fixed, self.open())
    }

    /// Nothing is left that these settings could fix. A DPI box often blocks the gateway or CDN
    /// separately, so the main endpoint alone isn't enough. An IP block or a name nobody can
    /// resolve isn't something a preset can change.
    pub fn complete(&self) -> bool {
        self.fixed && self.hosts.iter().all(|r| matches!(r.block, Block::Open | Block::IpBlocked | Block::NoDns))
    }
}

/// What [`auto_fix`] ended with.
pub struct FixOutcome {
    /// The best settings found (the original ones if nothing was better).
    pub config: Config,
    pub trial: Trial,
    /// `config` isn't what is running now: apply it.
    pub reapply: bool,
}

/// Walks the remedies until every endpoint is reachable; otherwise keeps the settings that opened
/// the most, never worse than the original ones. `try_cfg` applies and tests a config (`None` =
/// couldn't apply it).
pub fn auto_fix(
    original: &Config,
    first: Trial,
    mut try_cfg: impl FnMut(&Config) -> Option<Trial>,
    say: impl Fn(&str),
) -> FixOutcome {
    if first.complete() {
        say("everything already gets through");
        return FixOutcome { config: original.clone(), trial: first, reapply: false };
    }
    if first.verdict == Verdict::NoConnectivity {
        say("no internet connection at all; nothing for easy-dpi to fix, settings unchanged");
        return FixOutcome { config: original.clone(), trial: first, reapply: false };
    }
    let block = dominant_block(&first.hosts);
    if let Some(b) = block {
        say(&format!("endpoints are mostly: {}; trying the presets that suit that first", b.describe()));
    }
    let mut best = FixOutcome { config: original.clone(), trial: first, reapply: false };
    let mut improved = false;
    let mut cfg = original.clone();
    for remedy in remedy_plan_for(original, block) {
        if !remedy.apply(&mut cfg) {
            continue; // already in that state
        }
        say(&format!("trying: {}", remedy.describe()));
        best.reapply = true; // until this one proves better
        let Some(trial) = try_cfg(&cfg) else { break };
        if trial.score() > best.trial.score() {
            best = FixOutcome { config: cfg.clone(), trial, reapply: false };
            improved = true;
        }
        if best.trial.complete() {
            say("the target is getting through now");
            return best;
        }
    }
    say(&if improved {
        format!("kept the settings that reach the most endpoints ({} of {})", best.trial.open(), best.trial.hosts.len())
    } else {
        "nothing worked better; your previous settings are kept; see the findings".into()
    });
    best
}

/// Findings from the per-endpoint probe: endpoints no preset can fix, and a summary.
pub fn host_findings(reports: &[HostReport]) -> Vec<Finding> {
    let mut out = Vec::new();
    let ip_blocked: Vec<&str> = reports.iter().filter(|r| r.block == Block::IpBlocked).map(|r| r.host).collect();
    if !ip_blocked.is_empty() {
        out.push(Finding::new(
            Severity::Problem,
            "Blocked by IP address",
            format!(
                "{} can't be reached even at the real address (TCP never connects). That's an IP block, which no \
                 DPI trick can get around; only a VPN or proxy helps for these.",
                ip_blocked.join(", ")
            ),
        ));
    }
    let failing: Vec<String> =
        reports.iter().filter(|r| r.block != Block::Open).map(|r| format!("{}: {}", r.host, r.block.describe())).collect();
    if !failing.is_empty() && failing.len() < reports.len() {
        out.push(Finding::new(
            Severity::Warn,
            format!("{} of {} endpoints are blocked", failing.len(), reports.len()),
            failing.join("\n"),
        ));
    }
    out
}

/// Checks that only the target's traffic is touched, from the engine counters and settings.
pub fn isolation_findings(cfg: &Config, matched_by_ip: u64, matched_other_app: u64) -> Vec<Finding> {
    let mut out = Vec::new();
    let builtin = DomainSet::new(&[]);
    let foreign: Vec<&str> =
        cfg.extra_domains.iter().map(|d| d.trim().trim_start_matches("*.")).filter(|d| !d.is_empty() && !builtin.matches(d)).collect();
    if !foreign.is_empty() {
        out.push(Finding::new(
            Severity::Warn,
            "Non-Discord domains are targeted",
            format!(
                "Your extra target domains include sites outside Discord: {}. Their handshakes are changed too. \
                 Remove them under \"Extra target domains\" if that isn't intended.",
                foreign.join(", ")
            ),
        ));
    }
    if cfg.ip_fallback && matched_by_ip > 0 {
        out.push(Finding::new(
            Severity::Warn,
            "Matched by IP without a host name",
            format!(
                "{matched_by_ip} connection(s) were changed because their IP belonged to the target, without a readable \
                 host name. A shared IP (Cloudflare) can rarely carry another site. Turn off \"Match by IP\" for strict \
                 name-only isolation."
            ),
        ));
    }
    if !cfg.app_only && matched_other_app > 0 {
        out.push(Finding::new(
            Severity::Ok,
            "Other apps reached Discord too",
            format!(
                "{matched_other_app} Discord connection(s) came from other programs (usually a browser tab on discord.com) \
                 and were handled as well. To limit easy-dpi to the Discord app, turn on \"Only connections opened by \
                 the target app\"."
            ),
        ));
    }
    if cfg.flush_dns_on_start {
        out.push(Finding::new(
            Severity::Ok,
            "DNS flush affects the whole system",
            "\"Flush the Windows DNS cache on Start\" clears every cached name, not just Discord's (harmless, but not target-only).",
        ));
    }
    out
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
    std::process::Command::new(crate::winpath::system_tool("sc.exe"))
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
    fn plan_order_follows_the_block_type() {
        let on = Config { dns_fix: true, ..Config::default() };
        assert_eq!(remedy_plan_for(&on, Some(Block::Blackhole))[0], Remedy::Preset("bad-checksum"));
        assert_eq!(remedy_plan_for(&on, Some(Block::TlsReset))[0], Remedy::Preset("recommended"));
        let off = Config { dns_fix: false, ..Config::default() };
        assert_eq!(remedy_plan_for(&off, Some(Block::Blackhole))[0], Remedy::EnableDnsFix);
        assert_eq!(remedy_plan_for(&off, None).len(), 1 + presets::PRESETS.len());
    }

    fn hr(host: &'static str, block: Block) -> HostReport {
        HostReport { host, system_ip: None, trusted_ip: None, system: Reach::Reset, trusted: Reach::Reset, block }
    }

    #[test]
    fn ip_blocks_and_partial_blocks_are_reported() {
        let f = host_findings(&[hr("discord.com", Block::Open), hr("gateway.discord.gg", Block::IpBlocked)]);
        assert!(f.iter().any(|x| x.severity == Severity::Problem && x.detail.contains("gateway.discord.gg")));
        assert!(f.iter().any(|x| x.title == "1 of 2 endpoints are blocked"));
        assert!(host_findings(&[hr("a", Block::Open)]).is_empty());
        // all blocked: the verdict already says so; only the IP-block note (none here) is added
        assert!(host_findings(&[hr("a", Block::TlsReset), hr("b", Block::TlsReset)]).is_empty());
    }

    #[test]
    fn isolation_audit_flags_foreign_domains_and_ip_matches() {
        let c = Config { extra_domains: vec!["*.discord.media".into(), "example.org".into()], ..Config::default() };
        let f = isolation_findings(&c, 0, 0);
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("example.org") && !f[0].detail.contains("discord.media"));

        let c = Config { ip_fallback: true, ..Config::default() };
        assert!(isolation_findings(&c, 3, 0).iter().any(|x| x.title.contains("Matched by IP")));
        assert!(isolation_findings(&c, 0, 0).is_empty(), "no IP matches, nothing to say");

        assert!(isolation_findings(&Config::default(), 0, 2).iter().any(|x| x.title.contains("Other apps")));
        let strict = Config { app_only: true, ..Config::default() };
        assert!(isolation_findings(&strict, 0, 2).is_empty());
        assert!(isolation_findings(&Config::default(), 0, 0).is_empty(), "defaults are clean");
    }

    #[test]
    fn working_is_ok() {
        let f = advise(&Verdict::Working, true, false);
        assert_eq!(f[0].severity, Severity::Ok);
    }

    fn trial(fixed: bool, blocks: &[Block]) -> Trial {
        let hosts = blocks
            .iter()
            .map(|&block| HostReport { host: "x", system_ip: None, trusted_ip: None, system: Reach::Reset, trusted: Reach::Reset, block })
            .collect();
        let verdict = if fixed { Verdict::Working } else { Verdict::TlsBlocked { our_desync_worked: true } };
        Trial { verdict, poisoned: false, fixed, hosts }
    }

    #[test]
    fn auto_fix_goes_on_until_every_endpoint_is_open() {
        use Block::{IpBlocked, Open, TlsReset};
        assert!(!trial(true, &[Open, TlsReset]).complete(), "the main endpoint alone isn't enough");
        assert!(trial(true, &[Open, IpBlocked]).complete(), "no preset fixes an IP block");
        assert!(!trial(false, &[Open]).complete());

        let mut tried = 0;
        let out = auto_fix(
            &Config::default(),
            trial(true, &[Open, TlsReset]),
            |_| {
                tried += 1;
                Some(if tried == 2 { trial(true, &[Open, Open]) } else { trial(false, &[Open, TlsReset]) })
            },
            |_| {},
        );
        assert!(tried == 2 && out.trial.complete() && !out.reapply);
    }

    #[test]
    fn auto_fix_keeps_the_best_and_never_ends_worse() {
        use Block::{Open, TlsReset};
        let original = Config::default();
        // every preset is worse: the original comes back
        let out = auto_fix(&original, trial(true, &[Open, TlsReset]), |_| Some(trial(false, &[TlsReset, TlsReset])), |_| {});
        assert!(out.reapply && out.trial.fixed);
        assert_eq!(presets::current(&out.config), presets::current(&original));
        // one preset is better but not perfect: it's kept, and re-applied after the rest failed
        let mut best_id = None;
        let mut n = 0;
        let out = auto_fix(
            &original,
            trial(false, &[TlsReset, TlsReset, TlsReset]),
            |c| {
                n += 1;
                if n == 2 {
                    best_id = presets::current(c).map(|p| p.id);
                    return Some(trial(true, &[Open, Open, TlsReset]));
                }
                Some(trial(false, &[Open, TlsReset, TlsReset]))
            },
            |_| {},
        );
        assert!(out.reapply && best_id.is_some());
        assert_eq!(presets::current(&out.config).map(|p| p.id), best_id);
        // no connection, or already fine: nothing is tried
        let off = Trial { verdict: Verdict::NoConnectivity, ..trial(false, &[TlsReset]) };
        assert!(!auto_fix(&original, off, |_| panic!("must not change anything"), |_| {}).reapply);
        assert!(!auto_fix(&original, trial(true, &[Open]), |_| panic!("must not change anything"), |_| {}).reapply);
    }
}
