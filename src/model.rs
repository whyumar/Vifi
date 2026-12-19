//! Plain data types shared between the engine, the platform backends and the UI.

use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterKind {
    Ethernet,
    WiFi,
    Cellular,
    /// VPN / tunnel style adapters (WireGuard, TAP, PPP ...).
    Tunnel,
    /// Virtual adapters that can never be an internet source (hotspot, Hyper-V ...).
    Virtual,
    Other,
}

#[derive(Clone, Debug)]
pub struct AdapterInfo {
    /// Adapter GUID in `{XXXXXXXX-XXXX-...}` form (stable identifier).
    pub guid: String,
    /// Friendly name, e.g. "Wi-Fi" or "Ethernet 2".
    pub name: String,
    pub description: String,
    pub luid: u64,
    pub if_index: u32,
    pub kind: AdapterKind,
    pub up: bool,
    pub ipv4: Vec<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub link_mbps: u64,
}

impl AdapterInfo {
    /// Connected adapters that can carry internet traffic (the "source" dropdown).
    pub fn is_internet_source(&self) -> bool {
        self.up
            && self.gateway.is_some()
            && !self.ipv4.is_empty()
            && matches!(
                self.kind,
                AdapterKind::Ethernet | AdapterKind::WiFi | AdapterKind::Cellular | AdapterKind::Other
            )
    }

    /// Wi-Fi radios that may host the hotspot.
    pub fn is_wifi_radio(&self) -> bool {
        self.kind == AdapterKind::WiFi
    }

    pub fn kind_label(&self) -> &'static str {
        match self.kind {
            AdapterKind::Ethernet => "Ethernet",
            AdapterKind::WiFi => "Wi-Fi",
            AdapterKind::Cellular => "Cellular",
            AdapterKind::Tunnel => "Tunnel",
            AdapterKind::Virtual => "Virtual",
            AdapterKind::Other => "Network",
        }
    }

    pub fn label(&self) -> String {
        match self.ipv4.first() {
            Some(ip) => format!("{} · {} · {}", self.kind_label(), self.name, ip),
            None => format!("{} · {}", self.kind_label(), self.name),
        }
    }
}

/// What the tunnel backend reports once the tunnel is established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelInfo {
    pub adapter_guid: String,
    pub adapter_name: String,
    pub luid: u64,
    pub if_index: u32,
    pub local_ip: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum LinkState {
    #[default]
    Disconnected,
    Connecting(String),
    Connected,
    Reconnecting(String),
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum HotspotState {
    #[default]
    Stopped,
    Starting,
    Running,
    /// Hotspot is up but all client traffic is blocked (tunnel lost).
    Blocked(String),
    Failed(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum GuardMode {
    /// No filters installed.
    #[default]
    Off,
    /// Hotspot traffic is blocked completely.
    Blocked,
    /// Hotspot traffic may only leave through the tunnel.
    Open,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardTarget {
    pub mode: GuardMode,
    pub tunnel_luid: Option<u64>,
    pub hotspot_luid: Option<u64>,
}

impl GuardTarget {
    pub fn off() -> Self {
        Self { mode: GuardMode::Off, tunnel_luid: None, hotspot_luid: None }
    }
    pub fn blocked(hotspot_luid: Option<u64>) -> Self {
        Self { mode: GuardMode::Blocked, tunnel_luid: None, hotspot_luid }
    }
    pub fn open(tunnel_luid: u64, hotspot_luid: Option<u64>) -> Self {
        Self { mode: GuardMode::Open, tunnel_luid: Some(tunnel_luid), hotspot_luid }
    }
}

/// A device as reported by the OS before the engine merges in traffic numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawClient {
    pub mac: String,
    pub ip: Option<Ipv4Addr>,
    pub name: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ClientRow {
    pub mac: String,
    pub ip: Option<Ipv4Addr>,
    pub name: String,
    pub connected_secs: u64,
    /// Bytes sent to the device (its downloads).
    pub rx_total: u64,
    /// Bytes sent by the device (its uploads).
    pub tx_total: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

/// Everything the UI needs to draw a frame. Cheap to clone.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub adapters: Vec<AdapterInfo>,
    pub link: LinkState,
    pub hotspot: HotspotState,
    pub guard: GuardMode,
    pub tunnel: Option<TunnelInfo>,
    pub public_ip: Option<String>,
    pub clients: Vec<ClientRow>,
    /// True when per-device byte counters are available.
    pub per_client_counters: bool,
    pub total_rx: u64,
    pub total_tx: u64,
    pub total_rx_bps: u64,
    pub total_tx_bps: u64,
    /// Protection filters were found at startup from a previous session.
    pub leftover_guard: bool,
    pub log: Vec<String>,
}

pub fn fmt_bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} B", b)
    } else {
        format!("{:.1} {}", v, UNITS[i])
    }
}

pub fn fmt_speed(bps: u64) -> String {
    format!("{}/s", fmt_bytes(bps))
}

pub fn fmt_duration(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{}h {:02}m", h, m)
    } else if m > 0 {
        format!("{}m {:02}s", m, s)
    } else {
        format!("{}s", s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(1023), "1023 B");
        assert_eq!(fmt_bytes(1024), "1.0 KB");
        assert_eq!(fmt_bytes(5 * 1024 * 1024), "5.0 MB");
    }

    #[test]
    fn formats_duration() {
        assert_eq!(fmt_duration(5), "5s");
        assert_eq!(fmt_duration(65), "1m 05s");
        assert_eq!(fmt_duration(3700), "1h 01m");
    }
}
