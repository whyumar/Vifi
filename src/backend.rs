//! The seam between the engine (pure logic) and the operating system.
//!
//! The engine only talks to these traits. `win` implements them with real Windows APIs,
//! `fake` implements them in memory so the engine's safety logic can be unit tested.

use crate::config::{Band, Profile};
use crate::model::*;
use crate::paths::Paths;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub trait NetInfo: Send {
    fn adapters(&mut self) -> Vec<AdapterInfo>;
    /// (bytes received, bytes sent) by the adapter with this LUID.
    fn counters(&mut self, luid: u64) -> Option<(u64, u64)>;
    /// IPv4 neighbours (ip, mac) seen on an interface.
    fn neighbors(&mut self, if_index: u32) -> Vec<(Ipv4Addr, String)>;
}

pub trait Tunnel: Send {
    /// Blocking. Must poll `cancel` and give up promptly when it is set.
    fn connect(&mut self, cancel: &AtomicBool, log: &mut dyn FnMut(String)) -> Result<TunnelInfo, String>;
    /// Is the tunnel still established and its adapter present?
    fn healthy(&mut self) -> bool;
    fn disconnect(&mut self);
}

pub trait TunnelFactory: Send {
    fn create(&mut self, profile: &Profile, source: Option<&AdapterInfo>) -> Result<Box<dyn Tunnel>, String>;
}

#[derive(Clone, Debug)]
pub struct HotspotRequest {
    pub ssid: String,
    pub passphrase: String,
    pub band: Band,
    pub tunnel: TunnelInfo,
    /// Wi-Fi radio to host the hotspot on (adapter GUID); `None` lets Windows choose.
    pub radio: Option<String>,
}

pub trait Hotspot: Send {
    fn start(&mut self, req: &HotspotRequest) -> Result<(), String>;
    fn stop(&mut self) -> Result<(), String>;
    fn is_running(&mut self) -> bool;
    fn clients(&mut self) -> Vec<RawClient>;
}

/// The kill switch. Implementations must be fail-closed: whatever they install has to keep
/// blocking if the app dies.
pub trait Guard: Send {
    fn apply(&mut self, target: &GuardTarget) -> Result<(), String>;
    /// Read what is really installed in the OS.
    fn observe(&mut self) -> Result<GuardMode, String>;
}

/// Optional per-device traffic counters.
pub trait Accounting: Send {
    fn start(&mut self) -> bool;
    fn stop(&mut self);
    /// ip -> (bytes sent to the device, bytes sent by the device)
    fn snapshot(&mut self) -> HashMap<Ipv4Addr, (u64, u64)>;
}

pub type IpProbe = Arc<dyn Fn() -> Option<String> + Send + Sync>;

pub struct Backends {
    pub net: Box<dyn NetInfo>,
    pub tunnels: Box<dyn TunnelFactory>,
    pub guard: Box<dyn Guard>,
    pub hotspot: Box<dyn Hotspot>,
    pub accounting: Box<dyn Accounting>,
    pub ip_probe: IpProbe,
}

/// Pick the adapter that Windows created for the running hotspot.
pub fn pick_hotspot_adapter(adapters: &[AdapterInfo]) -> Option<AdapterInfo> {
    adapters
        .iter()
        .filter(|a| a.up && !a.ipv4.is_empty())
        .filter(|a| {
            let d = a.description.to_ascii_lowercase();
            d.contains("wi-fi direct virtual") || d.contains("hosted network virtual")
        })
        .max_by_key(|a| a.ipv4.iter().any(|ip| ip.octets()[..3] == [192, 168, 137]) as u8)
        .cloned()
}

/// Remove every ViFi filter from the system (used by the uninstaller).
pub fn remove_protection() -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::win::guard::WfpGuard::new().apply(&GuardTarget::off())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

pub fn system_backends(paths: &Paths) -> Backends {
    #[cfg(windows)]
    {
        crate::win::backends(paths)
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
        crate::fake::demo_backends()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ad(desc: &str, ip: [u8; 4], up: bool) -> AdapterInfo {
        AdapterInfo {
            guid: format!("{{{desc}}}"),
            name: desc.into(),
            description: desc.into(),
            luid: 1,
            if_index: 1,
            kind: AdapterKind::Virtual,
            up,
            ipv4: vec![Ipv4Addr::from(ip)],
            gateway: None,
            link_mbps: 0,
        }
    }

    #[test]
    fn finds_hotspot_adapter() {
        let list = vec![
            ad("Intel Ethernet", [192, 168, 1, 5], true),
            ad("Microsoft Wi-Fi Direct Virtual Adapter #2", [192, 168, 137, 1], true),
        ];
        assert_eq!(pick_hotspot_adapter(&list).unwrap().ipv4[0], Ipv4Addr::new(192, 168, 137, 1));
        assert!(pick_hotspot_adapter(&list[..1]).is_none());
        let down = vec![ad("Microsoft Wi-Fi Direct Virtual Adapter", [192, 168, 137, 1], false)];
        assert!(pick_hotspot_adapter(&down).is_none());
    }
}
