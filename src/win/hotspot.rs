//! Hotspot control through the Windows Mobile Hotspot API (`NetworkOperatorTetheringManager`).
//!
//! Windows shares the internet connection it is *given*. ViFi gives it the tunnel's connection
//! profile, so the hotspot's NAT is bound to the tunnel and not to the physical adapter.

use super::{ensure_com, format_mac_str, parse_guid};
use crate::backend::{Hotspot, HotspotRequest};
use crate::config::Band;
use crate::model::RawClient;
use std::net::Ipv4Addr;
use windows::core::HSTRING;
use windows::Networking::Connectivity::{ConnectionProfile, NetworkAdapter, NetworkInformation};
use windows::Networking::NetworkOperators::*;

pub struct WinHotspot {
    mgr: Option<NetworkOperatorTetheringManager>,
}

// The WinRT manager is only ever created and used on the engine thread. The struct itself is
// moved there while `mgr` is still `None`.
unsafe impl Send for WinHotspot {}

impl WinHotspot {
    pub fn new() -> Self {
        WinHotspot { mgr: None }
    }
}

fn werr(what: &str, e: windows::core::Error) -> String {
    format!("{what}: {}", e.message().trim())
}

fn profiles() -> Result<Vec<ConnectionProfile>, String> {
    let v = NetworkInformation::GetConnectionProfiles().map_err(|e| werr("Reading network connections", e))?;
    Ok(v.into_iter().collect())
}

/// The Windows connection profile that belongs to an adapter GUID.
fn profile_for_adapter(guid: &str) -> Result<ConnectionProfile, String> {
    let want = parse_guid(guid).ok_or("Invalid adapter id.")?;
    for p in profiles()? {
        if let Ok(a) = p.NetworkAdapter() {
            if a.NetworkAdapterId().map(|g| g == want).unwrap_or(false) {
                return Ok(p);
            }
        }
    }
    Err("Windows has not registered the new connection as a network yet. Wait a few seconds and try again.".into())
}

fn adapter_for_radio(guid: &str) -> Result<NetworkAdapter, String> {
    let want = parse_guid(guid).ok_or("Invalid Wi-Fi adapter id.")?;
    for p in profiles()? {
        if let Ok(a) = p.NetworkAdapter() {
            if a.NetworkAdapterId().map(|g| g == want).unwrap_or(false) {
                return Ok(a);
            }
        }
    }
    Err("Windows can only target a Wi-Fi adapter that is connected to a network. Pick \"All antennas (automatic)\" or connect that adapter first.".into())
}

fn capability_text(c: TetheringCapability) -> &'static str {
    match c {
        TetheringCapability::DisabledByGroupPolicy => "Mobile Hotspot is disabled by group policy on this PC.",
        TetheringCapability::DisabledByHardwareLimitation => "This PC's Wi-Fi hardware does not support hosting a hotspot.",
        TetheringCapability::DisabledByOperator => "Hotspot sharing is disabled by the mobile operator.",
        TetheringCapability::DisabledBySku => "This edition of Windows does not support Mobile Hotspot.",
        TetheringCapability::DisabledByRequiredAppNotInstalled => "A required app for Mobile Hotspot is not installed.",
        TetheringCapability::DisabledBySystemCapability => "Windows does not allow sharing this kind of connection.",
        _ => "Windows cannot share this connection as a hotspot.",
    }
}

fn status_text(s: TetheringOperationStatus) -> &'static str {
    match s {
        TetheringOperationStatus::MobileBroadbandDeviceOff => "The mobile broadband device is off.",
        TetheringOperationStatus::WiFiDeviceOff => "The Wi-Fi radio is off. Turn Wi-Fi on and try again.",
        TetheringOperationStatus::EntitlementCheckTimeout => "The mobile operator did not answer in time.",
        TetheringOperationStatus::EntitlementCheckFailure => "The mobile operator does not allow hotspot sharing.",
        TetheringOperationStatus::OperationInProgress => "Windows is still busy with a previous hotspot operation. Try again in a moment.",
        TetheringOperationStatus::BluetoothDeviceOff => "Bluetooth is off.",
        TetheringOperationStatus::NetworkLimitedConnectivity => "The shared connection has limited connectivity, so Windows will not share it.",
        _ => "Windows could not start the hotspot.",
    }
}

fn is_on(m: &NetworkOperatorTetheringManager) -> bool {
    matches!(
        m.TetheringOperationalState(),
        Ok(TetheringOperationalState::On) | Ok(TetheringOperationalState::InTransition)
    )
}

impl WinHotspot {
    /// A manager for a hotspot that is currently on, even one started by an earlier session.
    fn running_manager(&mut self) -> Option<NetworkOperatorTetheringManager> {
        ensure_com();
        if let Some(m) = &self.mgr {
            if is_on(m) {
                return Some(m.clone());
            }
        }
        for p in profiles().ok()? {
            if let Ok(m) = NetworkOperatorTetheringManager::CreateFromConnectionProfile(&p) {
                if is_on(&m) {
                    self.mgr = Some(m.clone());
                    return Some(m);
                }
            }
        }
        None
    }
}

impl Hotspot for WinHotspot {
    fn start(&mut self, req: &HotspotRequest) -> Result<(), String> {
        ensure_com();
        let profile = profile_for_adapter(&req.tunnel.adapter_guid)?;

        let cap = NetworkOperatorTetheringManager::GetTetheringCapabilityFromConnectionProfile(&profile)
            .map_err(|e| werr("Checking hotspot support", e))?;
        if cap != TetheringCapability::Enabled {
            return Err(capability_text(cap).into());
        }

        let mgr = match &req.radio {
            Some(radio) => {
                let adapter = adapter_for_radio(radio)?;
                NetworkOperatorTetheringManager::CreateFromConnectionProfileWithTargetAdapter(&profile, &adapter)
            }
            None => NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile),
        }
        .map_err(|e| werr("Preparing the hotspot", e))?;

        if is_on(&mgr) {
            // Re-bind to the new profile from a clean state.
            mgr.StopTetheringAsync().and_then(|op| op.get()).map_err(|e| werr("Stopping the previous hotspot", e))?;
        }

        let cfg = mgr.GetCurrentAccessPointConfiguration().map_err(|e| werr("Reading hotspot settings", e))?;
        cfg.SetSsid(&HSTRING::from(req.ssid.as_str())).map_err(|e| werr("Setting the hotspot name", e))?;
        cfg.SetPassphrase(&HSTRING::from(req.passphrase.as_str())).map_err(|e| werr("Setting the hotspot password", e))?;
        let band = match req.band {
            Band::Auto => TetheringWiFiBand::Auto,
            Band::Ghz24 => TetheringWiFiBand::TwoPointFourGigahertz,
            Band::Ghz5 => TetheringWiFiBand::FiveGigahertz,
        };
        if req.band != Band::Auto && !cfg.IsBandSupported(band).unwrap_or(false) {
            return Err(format!("This Wi-Fi adapter does not support the {} band.", req.band.label()));
        }
        let _ = cfg.SetBand(band); // older Windows builds do not know bands
        mgr.ConfigureAccessPointAsync(&cfg)
            .and_then(|a| a.get())
            .map_err(|e| werr("Applying hotspot settings", e))?;

        let res = mgr.StartTetheringAsync().and_then(|op| op.get()).map_err(|e| werr("Starting the hotspot", e))?;
        let status = res.Status().map_err(|e| werr("Starting the hotspot", e))?;
        if status != TetheringOperationStatus::Success {
            let extra = res.AdditionalErrorMessage().map(|h| h.to_string()).unwrap_or_default();
            let mut msg = status_text(status).to_string();
            if !extra.trim().is_empty() {
                msg.push_str(&format!(" ({})", extra.trim()));
            }
            return Err(msg);
        }
        self.mgr = Some(mgr);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), String> {
        ensure_com();
        match self.running_manager() {
            Some(m) => {
                let res = m.StopTetheringAsync().and_then(|op| op.get()).map_err(|e| werr("Stopping the hotspot", e))?;
                let status = res.Status().map_err(|e| werr("Stopping the hotspot", e))?;
                if status != TetheringOperationStatus::Success {
                    return Err(status_text(status).into());
                }
                self.mgr = None;
                Ok(())
            }
            None => {
                self.mgr = None;
                Ok(())
            }
        }
    }

    fn is_running(&mut self) -> bool {
        self.running_manager().is_some()
    }

    fn clients(&mut self) -> Vec<RawClient> {
        let Some(m) = self.mgr.clone().filter(is_on) else { return Vec::new() };
        let Ok(list) = m.GetTetheringClients() else { return Vec::new() };
        let mut out = Vec::new();
        for c in list {
            let mac = c.MacAddress().map(|h| format_mac_str(&h.to_string())).unwrap_or_default();
            let (mut ip, mut name) = (None, None);
            if let Ok(names) = c.HostNames() {
                for h in names {
                    let n = h.DisplayName().map(|d| d.to_string()).unwrap_or_default();
                    if let Ok(v4) = n.parse::<Ipv4Addr>() {
                        ip = Some(v4);
                    } else if name.is_none() && !n.is_empty() && n.parse::<std::net::IpAddr>().is_err() {
                        name = Some(n);
                    }
                }
            }
            if !mac.is_empty() {
                out.push(RawClient { mac, ip, name });
            }
        }
        out
    }
}
