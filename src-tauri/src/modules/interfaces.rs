//! Laptop network interface enumeration (Slice 2).
//!
//! The IP side of BAS NetMap covers ANY laptop interface — Ethernet, Wi-Fi,
//! USB tethering/cellular, VPN, virtual/loopback — not Ethernet only
//! (approved correction 2026-12-25). Classification is a name/description
//! heuristic and is labelled as such; Wi-Fi details are best-effort per OS
//! with an honest "unavailable" state.

use serde::Serialize;
use std::net::Ipv4Addr;
use std::process::Command;

use super::netutil::{broadcast_of, cidr_of};

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum InterfaceKind {
    Ethernet,
    Wifi,
    TetherCellular,
    Vpn,
    Virtual,
    Loopback,
    Unknown,
}

impl InterfaceKind {
    pub fn label(&self) -> &'static str {
        match self {
            InterfaceKind::Ethernet => "Ethernet",
            InterfaceKind::Wifi => "Wi-Fi",
            InterfaceKind::TetherCellular => "USB tethering / cellular",
            InterfaceKind::Vpn => "VPN tunnel",
            InterfaceKind::Virtual => "Virtual",
            InterfaceKind::Loopback => "Loopback",
            InterfaceKind::Unknown => "IP interface",
        }
    }
    pub fn icon(&self) -> &'static str {
        match self {
            InterfaceKind::Ethernet => "🔌",
            InterfaceKind::Wifi => "📶",
            InterfaceKind::TetherCellular => "📱",
            InterfaceKind::Vpn => "🛡",
            InterfaceKind::Virtual => "🖥",
            InterfaceKind::Loopback => "🖥",
            InterfaceKind::Unknown => "🌐",
        }
    }
}

/// Heuristic classification from interface name + description (OS dependent).
pub fn classify_interface(name: &str, description: &str, is_loopback: bool) -> InterfaceKind {
    if is_loopback {
        return InterfaceKind::Loopback;
    }
    let hay = format!("{} {}", name.to_ascii_lowercase(), description.to_ascii_lowercase());
    let has = |keys: &[&str]| keys.iter().any(|k| hay.contains(k));
    if has(&["wi-fi", "wifi", "wireless", "wlan", "802.11", "airport", "ath", "wl"]) && !has(&["ethernet"]) {
        // Linux wlan*/wlp*, macOS en0 is ambiguous — only trust explicit names.
        if has(&["wi-fi", "wifi", "wireless", "wlan", "802.11", "airport"]) || name.starts_with("wl") {
            return InterfaceKind::Wifi;
        }
    }
    if has(&[
        "vpn", "tun", "tap", "wg", "wireguard", "openvpn", "tailscale", "zerotier", "utun", "ppp",
        "ipsec", "l2tp", "pptp", "sstp", "anyconnect", "globalprotect", "forticlient", "pulse",
    ]) {
        return InterfaceKind::Vpn;
    }
    if has(&[
        "cellular", "wwan", "mobile broadband", "lte", "5g", "4g", "rndis", "usb tether", "tether",
        "iphone usb", "android", "rmnet", "cdc_mbim", "mbim", "qmi",
    ]) {
        return InterfaceKind::TetherCellular;
    }
    if has(&[
        "virtual", "vmware", "virtualbox", "hyper-v", "vethernet", "docker", "veth", "bridge",
        "virbr", "parallels", "qemu", "tap", "vboxnet", "host-only", "nat network",
    ]) {
        return InterfaceKind::Virtual;
    }
    if has(&["ethernet", "eth", "en", "gbe", "gigabit", "lan", "usb ethernet", "ax88179", "asix", "realtek usb"]) {
        return InterfaceKind::Ethernet;
    }
    InterfaceKind::Unknown
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct WifiInfo {
    pub ssid: Option<String>,
    pub band: Option<String>,
    pub channel: Option<u32>,
    pub signal_dbm: Option<i32>,
    pub signal_percent: Option<u32>,
    /// Why Wi-Fi detail is missing, when it is (honest unavailable state).
    pub unavailable_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetInterface {
    pub name: String,
    pub kind: InterfaceKind,
    pub kind_label: String,
    pub icon: String,
    pub ipv4: Option<String>,
    pub netmask: Option<String>,
    pub cidr: Option<String>,
    pub broadcast: Option<String>,
    pub mac: Option<String>,
    pub gateway: Option<String>,
    pub is_loopback: bool,
    pub wifi: Option<WifiInfo>,
    /// Advisor warning for interfaces that limit discovery.
    pub warning: Option<String>,
}

fn warning_for(kind: &InterfaceKind) -> Option<String> {
    match kind {
        InterfaceKind::Wifi => Some(
            "Wi-Fi: client isolation can hide devices and BACnet broadcast may not cross the AP. Wired Ethernet gives the most complete scan.".into(),
        ),
        InterfaceKind::Vpn => Some(
            "VPN: routed only — broadcast discovery (BACnet Who-Is, ARP) does not cross the tunnel. Unicast probes only.".into(),
        ),
        InterfaceKind::TetherCellular => Some(
            "Tethering/cellular: usually NAT — only the tethered subnet is visible, broadcast discovery is limited.".into(),
        ),
        InterfaceKind::Loopback => Some("Loopback: simulator/local services only.".into()),
        _ => None,
    }
}

/// Parse `netsh wlan show interfaces` (Windows).
pub fn parse_netsh_wlan(text: &str) -> Option<WifiInfo> {
    let mut info = WifiInfo::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        match key.as_str() {
            "ssid" if info.ssid.is_none() && !value.is_empty() => info.ssid = Some(value),
            "channel" => info.channel = value.parse().ok(),
            "signal" => {
                info.signal_percent = value.trim_end_matches('%').trim().parse().ok();
            }
            "radio type" => {
                info.band = Some(match value.as_str() {
                    v if v.contains("802.11a") || v.contains("802.11n") && info.channel.map(|c| c > 14).unwrap_or(false) => "5 GHz".into(),
                    v if v.contains("802.11ac") || v.contains("802.11ax") => {
                        if info.channel.map(|c| c > 14).unwrap_or(false) { "5 GHz".into() } else { "2.4 GHz".into() }
                    }
                    _ => "2.4 GHz".into(),
                });
            }
            _ => {}
        }
    }
    if info.ssid.is_none() && info.channel.is_none() {
        return None;
    }
    if info.band.is_none() {
        info.band = info.channel.map(|c| if c > 14 { "5 GHz".into() } else { "2.4 GHz".into() });
    }
    // Windows reports percent; approximate dBm for health scoring, labelled
    // in the UI as derived from percent.
    if let Some(pct) = info.signal_percent {
        info.signal_dbm = Some((pct as i32) / 2 - 100);
    }
    Some(info)
}

/// Parse `iw dev <iface> link` (Linux).
pub fn parse_iw_link(text: &str) -> Option<WifiInfo> {
    let mut info = WifiInfo::default();
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("SSID:") {
            info.ssid = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("freq:") {
            if let Ok(mhz) = v.trim().parse::<u32>() {
                info.band = Some(if mhz >= 4900 { "5 GHz".into() } else { "2.4 GHz".into() });
                info.channel = Some(if mhz >= 4900 { (mhz - 5000) / 5 } else { (mhz - 2407) / 5 });
            }
        } else if let Some(v) = line.strip_prefix("signal:") {
            let num: String = v.trim().chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
            info.signal_dbm = num.parse().ok();
        }
    }
    if info.ssid.is_none() && info.signal_dbm.is_none() {
        return None;
    }
    Some(info)
}

/// Parse macOS `system_profiler SPAirPortDataType` (best effort; newer macOS
/// restricts SSID without location permission — reported honestly).
pub fn parse_airport_profiler(text: &str) -> Option<WifiInfo> {
    let mut info = WifiInfo::default();
    let mut in_current = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("Current Network Information:") {
            in_current = true;
            continue;
        }
        if in_current {
            if let Some(v) = t.strip_prefix("Channel:") {
                let chan: String = v.trim().chars().take_while(|c| c.is_ascii_digit()).collect();
                info.channel = chan.parse().ok();
                if v.contains("5GHz") {
                    info.band = Some("5 GHz".into());
                } else if v.contains("2GHz") || v.contains("2.4") {
                    info.band = Some("2.4 GHz".into());
                }
            } else if t.contains("Signal / Noise:") {
                if let Some(v) = t.split(':').nth(1) {
                    let num: String = v.trim().chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
                    info.signal_dbm = num.parse().ok();
                }
            } else if t.ends_with(':') && info.ssid.is_none() && !t.starts_with("PHY") {
                let name = t.trim_end_matches(':').trim();
                if !name.is_empty() && !name.contains("Information") {
                    info.ssid = Some(name.to_string());
                }
            }
        }
    }
    if info.ssid.is_none() && info.channel.is_none() && info.signal_dbm.is_none() {
        return None;
    }
    Some(info)
}

fn wifi_info_for(name: &str) -> WifiInfo {
    let unavailable = |reason: &str| WifiInfo {
        unavailable_reason: Some(reason.to_string()),
        ..Default::default()
    };
    if cfg!(target_os = "windows") {
        if let Ok(out) = Command::new("netsh").args(["wlan", "show", "interfaces"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(info) = parse_netsh_wlan(&text) {
                return info;
            }
        }
        return unavailable("netsh wlan returned no Wi-Fi detail (adapter off or no WLAN service)");
    }
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("system_profiler").args(["SPAirPortDataType"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(info) = parse_airport_profiler(&text) {
                return info;
            }
        }
        return unavailable("macOS did not expose Wi-Fi detail (SSID may need Location permission)");
    }
    // Linux
    if let Ok(out) = Command::new("iw").args(["dev", name, "link"]).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(info) = parse_iw_link(&text) {
            return info;
        }
    }
    unavailable("iw not available or interface not associated")
}

/// Parse default gateway from route output (Linux `ip route`, macOS
/// `route -n get default`, Windows `route print` best effort).
pub fn parse_default_gateway(text: &str) -> Option<Ipv4Addr> {
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("default via ") {
            if let Some(ip) = rest.split_whitespace().next() {
                if let Ok(v) = ip.parse() {
                    return Some(v);
                }
            }
        }
        if let Some(rest) = t.strip_prefix("gateway:") {
            if let Ok(v) = rest.trim().parse() {
                return Some(v);
            }
        }
        // Windows route print: "0.0.0.0  0.0.0.0  192.168.1.1  192.168.1.10  25"
        let cols: Vec<&str> = t.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
            if let Ok(v) = cols[2].parse() {
                return Some(v);
            }
        }
    }
    None
}

fn default_gateway() -> Option<Ipv4Addr> {
    let candidates: &[&[&str]] = if cfg!(target_os = "windows") {
        &[&["route", "print", "-4"]]
    } else if cfg!(target_os = "macos") {
        &[&["route", "-n", "get", "default"]]
    } else {
        &[&["ip", "route", "show", "default"]]
    };
    for cmd in candidates {
        if let Ok(out) = Command::new(cmd[0]).args(&cmd[1..]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(gw) = parse_default_gateway(&text) {
                return Some(gw);
            }
        }
    }
    None
}

pub fn list_interfaces() -> Vec<NetInterface> {
    use network_interface::{NetworkInterface, NetworkInterfaceConfig};
    let gateway = default_gateway().map(|g| g.to_string());
    let mut out: Vec<NetInterface> = Vec::new();
    let ifaces = NetworkInterface::show().unwrap_or_default();
    for iface in ifaces {
        // One entry per IPv4 address (BAS networks are IPv4); interfaces
        // without IPv4 are still listed once so the engineer sees them.
        let v4: Vec<_> = iface
            .addr
            .iter()
            .filter_map(|a| match a {
                network_interface::Addr::V4(v4) => Some(*v4),
                _ => None,
            })
            .collect();
        let is_loopback = iface.name == "lo" || iface.name.starts_with("lo0")
            || v4.iter().any(|a| a.ip.is_loopback());
        let kind = classify_interface(&iface.name, "", is_loopback);
        let mac = iface.mac_addr.clone().filter(|m| m != "00:00:00:00:00:00");
        if v4.is_empty() {
            out.push(NetInterface {
                name: iface.name.clone(),
                kind_label: kind.label().into(),
                icon: kind.icon().into(),
                kind: kind.clone(),
                ipv4: None,
                netmask: None,
                cidr: None,
                broadcast: None,
                mac,
                gateway: None,
                is_loopback,
                wifi: if kind == InterfaceKind::Wifi { Some(wifi_info_for(&iface.name)) } else { None },
                warning: warning_for(&kind),
            });
            continue;
        }
        for addr in v4 {
            let netmask = addr.netmask;
            out.push(NetInterface {
                name: iface.name.clone(),
                kind_label: kind.label().into(),
                icon: kind.icon().into(),
                kind: kind.clone(),
                ipv4: Some(addr.ip.to_string()),
                netmask: netmask.map(|m| m.to_string()),
                cidr: netmask.map(|m| cidr_of(addr.ip, m)),
                broadcast: netmask.map(|m| broadcast_of(addr.ip, m).to_string()),
                mac: mac.clone(),
                gateway: gateway.clone(),
                is_loopback,
                wifi: if kind == InterfaceKind::Wifi { Some(wifi_info_for(&iface.name)) } else { None },
                warning: warning_for(&kind),
            });
        }
    }
    // Loopback last, usable IP interfaces first.
    out.sort_by_key(|i| (i.is_loopback, i.ipv4.is_none()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify() {
        assert_eq!(classify_interface("Wi-Fi", "", false), InterfaceKind::Wifi);
        assert_eq!(classify_interface("wlan0", "", false), InterfaceKind::Wifi);
        assert_eq!(classify_interface("wlp3s0", "", false), InterfaceKind::Wifi);
        assert_eq!(classify_interface("Ethernet 2", "USB GbE", false), InterfaceKind::Ethernet);
        assert_eq!(classify_interface("eth0", "", false), InterfaceKind::Ethernet);
        assert_eq!(classify_interface("en0", "", false), InterfaceKind::Ethernet);
        assert_eq!(classify_interface("tun0", "", false), InterfaceKind::Vpn);
        assert_eq!(classify_interface("utun4", "", false), InterfaceKind::Vpn);
        assert_eq!(classify_interface("tailscale0", "", false), InterfaceKind::Vpn);
        assert_eq!(classify_interface("wwan0", "", false), InterfaceKind::TetherCellular);
        assert_eq!(classify_interface("docker0", "", false), InterfaceKind::Virtual);
        assert_eq!(classify_interface("lo", "", true), InterfaceKind::Loopback);
    }

    #[test]
    fn netsh_wlan_parse() {
        let text = "    Name                   : Wi-Fi\n    SSID                   : BAS-Site\n    BSSID                  : aa:bb:cc:dd:ee:ff\n    Radio type             : 802.11ac\n    Channel                : 44\n    Signal                 : 84%\n";
        let info = parse_netsh_wlan(text).unwrap();
        assert_eq!(info.ssid.as_deref(), Some("BAS-Site"));
        assert_eq!(info.channel, Some(44));
        assert_eq!(info.band.as_deref(), Some("5 GHz"));
        assert_eq!(info.signal_percent, Some(84));
        assert_eq!(info.signal_dbm, Some(-58));
    }

    #[test]
    fn iw_link_parse() {
        let text = "Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n\tSSID: BAS-Site\n\tfreq: 5220\n\tsignal: -52 dBm\n\ttx bitrate: 866.7 MBit/s\n";
        let info = parse_iw_link(text).unwrap();
        assert_eq!(info.ssid.as_deref(), Some("BAS-Site"));
        assert_eq!(info.band.as_deref(), Some("5 GHz"));
        assert_eq!(info.signal_dbm, Some(-52));
    }

    #[test]
    fn gateway_parse() {
        assert_eq!(
            parse_default_gateway("default via 192.168.1.1 dev eth0 proto dhcp metric 100"),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(
            parse_default_gateway("   gateway: 192.168.1.254\n  interface: en0"),
            Some(Ipv4Addr::new(192, 168, 1, 254))
        );
        assert_eq!(
            parse_default_gateway("          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.10     25"),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }
}
