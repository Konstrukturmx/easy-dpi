//! What else on this PC shapes the target's traffic: VPNs.
//!
//! A full-tunnel VPN carries the target's traffic past the ISP's DPI, so easy-dpi isn't needed
//! while it's connected, and its desync packets travel inside the tunnel where they can confuse
//! the VPN server instead of the DPI. A split-tunnel VPN, or a VPN app that is installed but not
//! connected, is only worth a note. Detection is read-only: adapter list, best route, process list.

use crate::doctor::{Finding, Severity};

/// Adapter description/name fragments (lower-case) that identify VPN/tunnel adapters.
const VPN_ADAPTER_HINTS: &[(&str, &str)] = &[
    ("wireguard", "WireGuard"),
    ("wintun", "WireGuard/Wintun"),
    ("nordlynx", "NordVPN"),
    ("nordvpn", "NordVPN"),
    ("tap-windows", "OpenVPN (TAP)"),
    ("tap adapter", "OpenVPN (TAP)"),
    ("openvpn", "OpenVPN"),
    ("expressvpn", "ExpressVPN"),
    ("protonvpn", "Proton VPN"),
    ("proton vpn", "Proton VPN"),
    ("mullvad", "Mullvad"),
    ("surfshark", "Surfshark"),
    ("windscribe", "Windscribe"),
    ("cloudflare warp", "Cloudflare WARP"),
    ("cloudflarewarp", "Cloudflare WARP"),
    ("hotspot shield", "Hotspot Shield"),
    ("psiphon", "Psiphon"),
    ("kaspersky security data escort", "Kaspersky VPN"),
    ("kaspersky vpn", "Kaspersky VPN"),
    ("anyconnect", "Cisco AnyConnect"),
    ("cisco", "Cisco VPN"),
    ("pangp", "GlobalProtect"),
    ("globalprotect", "GlobalProtect"),
    ("fortinet", "FortiClient"),
    ("fortissl", "FortiClient"),
    ("juniper", "Juniper/Pulse"),
    ("pulse secure", "Pulse Secure"),
    ("sonicwall", "SonicWall"),
    ("softether", "SoftEther"),
    ("zscaler", "Zscaler"),
    ("tailscale", "Tailscale"),
    ("zerotier", "ZeroTier"),
    ("hamachi", "Hamachi"),
    ("radmin vpn", "Radmin VPN"),
    ("outline", "Outline"),
    ("vpn", "VPN"),
];

/// Built-in Windows tunnels and virtual switches that are not VPNs.
const NOT_VPN: &[&str] =
    &["teredo", "6to4", "isatap", "ip-https", "hyper-v", "vethernet", "virtualbox", "vmware", "loopback", "bluetooth", "wi-fi direct", "wan miniport"];

/// IANA ifType values for PPP (dial-up/PPTP/L2TP/SSTP) and generic tunnels.
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_TUNNEL: u32 = 131;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;

/// Overlay networks that normally carry only their own peers, not internet traffic.
const MESH_ONLY: &[&str] = &["Tailscale", "ZeroTier", "Hamachi", "Radmin VPN"];

/// VPN client processes (lower-case exe names) -> product.
const VPN_PROCESSES: &[(&str, &str)] = &[
    ("openvpn.exe", "OpenVPN"),
    ("openvpn-gui.exe", "OpenVPN"),
    ("wireguard.exe", "WireGuard"),
    ("nordvpn.exe", "NordVPN"),
    ("expressvpn.exe", "ExpressVPN"),
    ("expressvpnd.exe", "ExpressVPN"),
    ("protonvpn.exe", "Proton VPN"),
    ("protonvpn.client.exe", "Proton VPN"),
    ("mullvad-daemon.exe", "Mullvad"),
    ("surfshark.exe", "Surfshark"),
    ("windscribe.exe", "Windscribe"),
    ("warp-svc.exe", "Cloudflare WARP"),
    ("hsscp.exe", "Hotspot Shield"),
    ("psiphon3.exe", "Psiphon"),
    ("ksde.exe", "Kaspersky VPN"),
    ("vpnui.exe", "Cisco AnyConnect"),
    ("pangpa.exe", "GlobalProtect"),
    ("forticlient.exe", "FortiClient"),
    ("outline.exe", "Outline"),
];

/// Returns the VPN product an adapter belongs to, or `None` for ordinary adapters.
pub fn classify_adapter(description: &str, name: &str, if_type: u32) -> Option<&'static str> {
    let text = format!("{} {}", description.to_ascii_lowercase(), name.to_ascii_lowercase());
    if NOT_VPN.iter().any(|n| text.contains(n)) {
        return None;
    }
    if let Some((_, product)) = VPN_ADAPTER_HINTS.iter().find(|(hint, _)| text.contains(hint)) {
        return Some(product);
    }
    match if_type {
        IF_TYPE_PPP => Some("PPP/L2TP/SSTP VPN"),
        IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL => Some("tunnel adapter"),
        _ => None,
    }
}

/// A connected VPN adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnAdapter {
    pub product: &'static str,
    pub name: String,
    /// `true` if internet traffic is routed through it (best route to a public address).
    pub default_route: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnState {
    pub adapters: Vec<VpnAdapter>,
    /// VPN apps running (may or may not be connected).
    pub apps: Vec<&'static str>,
}

impl VpnState {
    pub fn full_tunnel(&self) -> Option<&VpnAdapter> {
        self.adapters.iter().find(|a| a.default_route)
    }

    pub fn findings(&self) -> Vec<Finding> {
        if let Some(a) = self.full_tunnel() {
            return vec![Finding {
                severity: Severity::Warn,
                title: format!("A VPN is carrying your traffic ({})", a.product),
                detail: format!(
                    "Internet traffic goes through \"{}\". The ISP can't see the target's traffic inside the tunnel, so \
                     easy-dpi isn't needed while it's connected, and its desync packets may disturb the VPN instead. \
                     Disconnect the VPN or stop easy-dpi; results of the self-test reflect the VPN's network, not your ISP's.",
                    a.name
                ),
            }];
        }
        let mut out = Vec::new();
        let partial: Vec<&VpnAdapter> = self.adapters.iter().filter(|a| !MESH_ONLY.contains(&a.product)).collect();
        if let Some(a) = partial.first() {
            out.push(Finding {
                severity: Severity::Warn,
                title: format!("A VPN is connected ({}), split tunnel", a.product),
                detail: format!(
                    "\"{}\" is up but internet traffic doesn't use it by default. If the VPN routes the target's servers, \
                     easy-dpi may not work for those connections. Disconnect it if the target fails.",
                    a.name
                ),
            });
        } else if !self.apps.is_empty() {
            out.push(Finding {
                severity: Severity::Ok,
                title: format!("VPN app running ({}), not connected", self.apps.join(", ")),
                detail: "If you connect it, easy-dpi isn't needed and may disturb the VPN; disconnect it to use easy-dpi.".into(),
            });
        }
        out
    }
}

/// Lower-case exe names of running processes -> the VPN products among them (deduplicated).
pub fn vpn_apps_in(process_names: &[String]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for p in process_names {
        if let Some((_, product)) = VPN_PROCESSES.iter().find(|(exe, _)| p.eq_ignore_ascii_case(exe))
            && !out.contains(product)
        {
            out.push(product);
        }
    }
    out
}

/// Reads the current VPN state (adapters + processes).
#[cfg(windows)]
pub fn detect() -> VpnState {
    let names = crate::launcher::process_names();
    VpnState { adapters: vpn_adapters(), apps: vpn_apps_in(&names) }
}

#[cfg(not(windows))]
pub fn detect() -> VpnState {
    VpnState::default()
}

#[cfg(windows)]
fn vpn_adapters() -> Vec<VpnAdapter> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetBestInterface,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    // Interface that carries traffic to a public address (1.1.1.1), in network byte order.
    let mut best = 0u32;
    let best_ok = unsafe { GetBestInterface(u32::from_ne_bytes([1, 1, 1, 1]), &mut best) } == 0;

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024u32;
    let mut buf: Vec<u64> = Vec::new(); // u64 for the struct's 8-byte alignment
    for _ in 0..3 {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        let r = unsafe { GetAdaptersAddresses(0, flags, None, Some(buf.as_mut_ptr().cast()), &mut size) };
        if r == 0 {
            break;
        }
        if r != 111 {
            // anything but ERROR_BUFFER_OVERFLOW
            return Vec::new();
        }
    }
    let mut out = Vec::new();
    let mut p = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !p.is_null() {
        let a = unsafe { &*p };
        if a.OperStatus == IfOperStatusUp {
            let desc = unsafe { a.Description.to_string() }.unwrap_or_default();
            let name = unsafe { a.FriendlyName.to_string() }.unwrap_or_default();
            if let Some(product) = classify_adapter(&desc, &name, a.IfType) {
                let idx = unsafe { a.Anonymous1.Anonymous.IfIndex };
                out.push(VpnAdapter { product, name, default_route: best_ok && idx == best });
            }
        }
        p = a.Next;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpn_adapters_are_recognised() {
        assert_eq!(classify_adapter("WireGuard Tunnel", "wg0", 53), Some("WireGuard"));
        assert_eq!(classify_adapter("NordLynx Tunnel", "NordLynx", 53), Some("NordVPN"));
        assert_eq!(classify_adapter("TAP-Windows Adapter V9", "Ethernet 3", 6), Some("OpenVPN (TAP)"));
        assert_eq!(classify_adapter("Cloudflare WARP Interface Tunnel", "CloudflareWARP", 53), Some("Cloudflare WARP"));
        assert_eq!(classify_adapter("Kaspersky Security Data Escort Adapter", "Ethernet 2", 6), Some("Kaspersky VPN"));
        assert_eq!(classify_adapter("WAN Miniport (SSTP)", "x", 23), None, "the miniport itself is not a connection");
        assert_eq!(classify_adapter("My Office", "Office VPN", 23), Some("VPN"));
        assert_eq!(classify_adapter("Unnamed", "Dial", 23), Some("PPP/L2TP/SSTP VPN"));
    }

    #[test]
    fn ordinary_and_builtin_virtual_adapters_are_not_vpns() {
        assert_eq!(classify_adapter("Realtek PCIe GbE Family Controller", "Ethernet", 6), None);
        assert_eq!(classify_adapter("Intel(R) Wi-Fi 6 AX201 160MHz", "Wi-Fi", 71), None);
        assert_eq!(classify_adapter("Hyper-V Virtual Ethernet Adapter", "vEthernet (Default Switch)", 6), None);
        assert_eq!(classify_adapter("Microsoft Teredo Tunneling Adapter", "Teredo", 131), None);
        assert_eq!(classify_adapter("VirtualBox Host-Only Ethernet Adapter", "Ethernet 4", 6), None);
        assert_eq!(classify_adapter("Software Loopback Interface 1", "Loopback", 24), None);
    }

    #[test]
    fn full_tunnel_vpn_is_a_warning() {
        let s = VpnState { adapters: vec![VpnAdapter { product: "NordVPN", name: "NordLynx".into(), default_route: true }], apps: vec![] };
        let f = s.findings();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].title.contains("carrying your traffic"));
    }

    #[test]
    fn split_tunnel_mesh_and_idle_apps() {
        let split = VpnState { adapters: vec![VpnAdapter { product: "OpenVPN", name: "Office".into(), default_route: false }], apps: vec![] };
        assert!(split.findings()[0].title.contains("split tunnel"));
        let mesh = VpnState { adapters: vec![VpnAdapter { product: "Tailscale", name: "Tailscale".into(), default_route: false }], apps: vec![] };
        assert!(mesh.findings().is_empty(), "a mesh overlay alone doesn't carry internet traffic");
        let idle = VpnState { adapters: vec![], apps: vec!["Proton VPN"] };
        assert_eq!(idle.findings()[0].severity, Severity::Ok);
        assert!(VpnState::default().findings().is_empty());
    }

    #[test]
    fn vpn_processes_are_matched_by_exact_name() {
        let names: Vec<String> = ["explorer.exe", "NordVPN.exe", "nordvpn.exe", "warp-svc.exe", "notnordvpn.exe"].map(String::from).into();
        assert_eq!(vpn_apps_in(&names), vec!["NordVPN", "Cloudflare WARP"]);
    }
}
