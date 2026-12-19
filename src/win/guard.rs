//! The kill switch, built on the Windows Filtering Platform (WFP).
//!
//! Filters live at the IP *forward* layer, which is where traffic that Windows routes on behalf
//! of hotspot devices is inspected. They are **persistent**: they are stored by the OS, survive
//! this app crashing or being killed and even a reboot, and keep blocking until ViFi (or the
//! user) removes them. That is what makes the guard fail-closed.
//!
//! Rules (higher weight is evaluated first inside our sublayer):
//!
//! * weight 4, BLOCK  any forwarded packet from/to the hotspot subnet 192.168.137.0/24
//! * weight 4, BLOCK  any forwarded packet arriving from / leaving to the hotspot adapter (LUID)
//! * weight 12, PERMIT hotspot → tunnel and tunnel → hotspot, matched by the tunnel's LUID
//!
//! The tunnel is matched by interface LUID, so if the tunnel adapter disappears (VPN dropped)
//! the PERMIT rules simply stop matching and everything is blocked, with no action needed from
//! this process.

use crate::backend::Guard;
use crate::model::{GuardMode, GuardTarget};
use windows::core::{w, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

const PROVIDER: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e01);
const SUBLAYER: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e02);

// Filter keys (fixed so filters can be found and removed after a restart).
const K_BLOCK_SRC: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e10);
const K_BLOCK_DST: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e11);
const K_BLOCK_ARR: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e12);
const K_BLOCK_NXT: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e13);
const K_BLOCK6_ARR: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e14);
const K_BLOCK6_NXT: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e15);
const K_PERMIT_OUT_NET: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e20);
const K_PERMIT_IN_NET: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e21);
const K_PERMIT_OUT_IF: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e22);
const K_PERMIT_IN_IF: GUID = GUID::from_u128(0x6f1c5a3e_8d2b_4e7a_9c41_5b7d3a2f1e23);

const ALL_FILTERS: [GUID; 10] = [
    K_BLOCK_SRC,
    K_BLOCK_DST,
    K_BLOCK_ARR,
    K_BLOCK_NXT,
    K_BLOCK6_ARR,
    K_BLOCK6_NXT,
    K_PERMIT_OUT_NET,
    K_PERMIT_IN_NET,
    K_PERMIT_OUT_IF,
    K_PERMIT_IN_IF,
];

/// Windows' fixed Mobile Hotspot / ICS range.
const SUBNET_ADDR: u32 = 0xC0A8_8900; // 192.168.137.0 (host byte order)
const SUBNET_MASK: u32 = 0xFFFF_FF00;

const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const FWP_E_NOT_FOUND_FILTER: u32 = 0x8032_0003;
const FWP_E_NOT_FOUND_SUBLAYER: u32 = 0x8032_0007;
const FWP_E_NOT_FOUND_PROVIDER: u32 = 0x8032_0005;

const WEIGHT_BLOCK: u8 = 4;
const WEIGHT_PERMIT: u8 = 12;

#[derive(Clone, Copy)]
enum Cond {
    SrcNet,
    DstNet,
    Arrival(u64),
    NextHop(u64),
}

#[derive(Clone, Copy, PartialEq)]
enum Act {
    Block,
    Permit,
}

struct Spec {
    key: GUID,
    name: PCWSTR,
    v6: bool,
    act: Act,
    conds: [Option<Cond>; 2],
}

struct Session(HANDLE);

impl Session {
    fn open() -> Result<Session, String> {
        unsafe {
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.displayData.name = PWSTR(w!("ViFi").as_ptr() as *mut u16);
            // flags = 0: a *non-dynamic* session, so objects persist after we exit.
            let mut h = HANDLE::default();
            let rc = FwpmEngineOpen0(PCWSTR::null(), 0xFFFF_FFFFu32, None, Some(&session), &mut h);
            if rc != 0 {
                return Err(format!("Could not open the Windows Filtering Platform (error 0x{rc:08X}). Run ViFi as administrator."));
            }
            Ok(Session(h))
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

fn err(what: &str, rc: u32) -> String {
    format!("{what} failed (error 0x{rc:08X})")
}

pub struct WfpGuard;

impl WfpGuard {
    pub fn new() -> Self {
        WfpGuard
    }

    fn ensure_container(s: &Session) -> Result<(), String> {
        unsafe {
            let mut prov: FWPM_PROVIDER0 = std::mem::zeroed();
            prov.providerKey = PROVIDER;
            prov.displayData.name = PWSTR(w!("ViFi").as_ptr() as *mut u16);
            prov.displayData.description = PWSTR(w!("ViFi hotspot protection").as_ptr() as *mut u16);
            prov.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            let rc = FwpmProviderAdd0(s.0, &prov, PSECURITY_DESCRIPTOR::default());
            if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
                return Err(err("Registering provider", rc));
            }

            let mut sub: FWPM_SUBLAYER0 = std::mem::zeroed();
            sub.subLayerKey = SUBLAYER;
            sub.displayData.name = PWSTR(w!("ViFi hotspot kill switch").as_ptr() as *mut u16);
            sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            let mut pk = PROVIDER;
            sub.providerKey = &mut pk;
            sub.weight = 0xFFFF; // evaluated before other sublayers
            let rc = FwpmSubLayerAdd0(s.0, &sub, PSECURITY_DESCRIPTOR::default());
            if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
                return Err(err("Registering sublayer", rc));
            }
        }
        Ok(())
    }

    fn delete_filters(s: &Session) -> Result<(), String> {
        unsafe {
            for k in ALL_FILTERS.iter() {
                let rc = FwpmFilterDeleteByKey0(s.0, k);
                if rc != 0 && rc != FWP_E_NOT_FOUND_FILTER {
                    return Err(err("Removing a filter", rc));
                }
            }
        }
        Ok(())
    }

    fn delete_container(s: &Session) {
        unsafe {
            let rc = FwpmSubLayerDeleteByKey0(s.0, &SUBLAYER);
            let _ = (rc, FWP_E_NOT_FOUND_SUBLAYER);
            let rc = FwpmProviderDeleteByKey0(s.0, &PROVIDER);
            let _ = (rc, FWP_E_NOT_FOUND_PROVIDER);
        }
    }

    fn add(s: &Session, spec: &Spec) -> Result<(), String> {
        unsafe {
            // Storage for condition values must outlive the call.
            let mut luids: [u64; 2] = [0; 2];
            let mut nets: [FWP_V4_ADDR_AND_MASK; 2] = [FWP_V4_ADDR_AND_MASK { addr: SUBNET_ADDR, mask: SUBNET_MASK }; 2];
            let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(2);

            for (i, c) in spec.conds.iter().enumerate() {
                let Some(c) = c else { continue };
                let mut fc: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
                fc.matchType = FWP_MATCH_EQUAL;
                match *c {
                    Cond::SrcNet | Cond::DstNet => {
                        fc.fieldKey =
                            if matches!(c, Cond::SrcNet) { FWPM_CONDITION_IP_SOURCE_ADDRESS } else { FWPM_CONDITION_IP_DESTINATION_ADDRESS };
                        fc.conditionValue.r#type = FWP_V4_ADDR_MASK;
                        fc.conditionValue.Anonymous.v4AddrMask = &mut nets[i];
                    }
                    Cond::Arrival(l) | Cond::NextHop(l) => {
                        luids[i] = l;
                        fc.fieldKey = if matches!(c, Cond::Arrival(_)) {
                            FWPM_CONDITION_IP_ARRIVAL_INTERFACE
                        } else {
                            FWPM_CONDITION_IP_NEXTHOP_INTERFACE
                        };
                        fc.conditionValue.r#type = FWP_UINT64;
                        fc.conditionValue.Anonymous.uint64 = &mut luids[i];
                    }
                }
                conds.push(fc);
            }

            let mut f: FWPM_FILTER0 = std::mem::zeroed();
            f.filterKey = spec.key;
            f.displayData.name = PWSTR(spec.name.0 as *mut u16);
            f.flags = FWPM_FILTER_FLAG_PERSISTENT;
            let mut pk = PROVIDER;
            f.providerKey = &mut pk;
            f.layerKey = if spec.v6 { FWPM_LAYER_IPFORWARD_V6 } else { FWPM_LAYER_IPFORWARD_V4 };
            f.subLayerKey = SUBLAYER;
            f.weight.r#type = FWP_UINT8;
            f.weight.Anonymous.uint8 = if spec.act == Act::Permit { WEIGHT_PERMIT } else { WEIGHT_BLOCK };
            f.numFilterConditions = conds.len() as u32;
            f.filterCondition = if conds.is_empty() { std::ptr::null_mut() } else { conds.as_mut_ptr() };
            f.action.r#type = if spec.act == Act::Permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };

            let rc = FwpmFilterAdd0(s.0, &f, PSECURITY_DESCRIPTOR::default(), None);
            if rc != 0 {
                return Err(err("Adding a filter", rc));
            }
        }
        Ok(())
    }

    fn specs(target: &GuardTarget) -> Vec<Spec> {
        let mut v = vec![
            Spec { key: K_BLOCK_SRC, name: w!("ViFi: block hotspot subnet (from)"), v6: false, act: Act::Block, conds: [Some(Cond::SrcNet), None] },
            Spec { key: K_BLOCK_DST, name: w!("ViFi: block hotspot subnet (to)"), v6: false, act: Act::Block, conds: [Some(Cond::DstNet), None] },
        ];
        if let Some(h) = target.hotspot_luid {
            v.push(Spec { key: K_BLOCK_ARR, name: w!("ViFi: block from hotspot adapter"), v6: false, act: Act::Block, conds: [Some(Cond::Arrival(h)), None] });
            v.push(Spec { key: K_BLOCK_NXT, name: w!("ViFi: block to hotspot adapter"), v6: false, act: Act::Block, conds: [Some(Cond::NextHop(h)), None] });
            v.push(Spec { key: K_BLOCK6_ARR, name: w!("ViFi: block IPv6 from hotspot"), v6: true, act: Act::Block, conds: [Some(Cond::Arrival(h)), None] });
            v.push(Spec { key: K_BLOCK6_NXT, name: w!("ViFi: block IPv6 to hotspot"), v6: true, act: Act::Block, conds: [Some(Cond::NextHop(h)), None] });
        }
        if target.mode == GuardMode::Open {
            if let Some(t) = target.tunnel_luid {
                v.push(Spec { key: K_PERMIT_OUT_NET, name: w!("ViFi: allow hotspot to tunnel"), v6: false, act: Act::Permit, conds: [Some(Cond::SrcNet), Some(Cond::NextHop(t))] });
                v.push(Spec { key: K_PERMIT_IN_NET, name: w!("ViFi: allow tunnel to hotspot"), v6: false, act: Act::Permit, conds: [Some(Cond::DstNet), Some(Cond::Arrival(t))] });
                if let Some(h) = target.hotspot_luid {
                    v.push(Spec { key: K_PERMIT_OUT_IF, name: w!("ViFi: allow hotspot adapter to tunnel"), v6: false, act: Act::Permit, conds: [Some(Cond::Arrival(h)), Some(Cond::NextHop(t))] });
                    v.push(Spec { key: K_PERMIT_IN_IF, name: w!("ViFi: allow tunnel to hotspot adapter"), v6: false, act: Act::Permit, conds: [Some(Cond::Arrival(t)), Some(Cond::NextHop(h))] });
                }
            }
        }
        v
    }

    fn exists(s: &Session, key: &GUID) -> bool {
        unsafe {
            let mut p: *mut FWPM_FILTER0 = std::ptr::null_mut();
            let rc = FwpmFilterGetByKey0(s.0, key, &mut p);
            if rc == 0 && !p.is_null() {
                let mut vp = p as *mut std::ffi::c_void;
                FwpmFreeMemory0(&mut vp);
                true
            } else {
                false
            }
        }
    }
}

impl Guard for WfpGuard {
    fn apply(&mut self, target: &GuardTarget) -> Result<(), String> {
        let s = Session::open()?;
        unsafe {
            let rc = FwpmTransactionBegin0(s.0, 0);
            if rc != 0 {
                return Err(err("Starting a filter transaction", rc));
            }
        }
        // Everything below happens atomically: there is no moment where the old rules are gone
        // and the new ones are not yet active.
        let result = (|| -> Result<(), String> {
            if target.mode != GuardMode::Off {
                Self::ensure_container(&s)?;
            }
            Self::delete_filters(&s)?;
            match target.mode {
                GuardMode::Off => Self::delete_container(&s),
                GuardMode::Blocked | GuardMode::Open => {
                    for spec in Self::specs(target) {
                        Self::add(&s, &spec)?;
                    }
                }
            }
            Ok(())
        })();
        unsafe {
            match result {
                Ok(()) => {
                    let rc = FwpmTransactionCommit0(s.0);
                    if rc != 0 {
                        return Err(err("Committing filters", rc));
                    }
                    Ok(())
                }
                Err(e) => {
                    FwpmTransactionAbort0(s.0);
                    Err(e)
                }
            }
        }
    }

    fn observe(&mut self) -> Result<GuardMode, String> {
        let s = Session::open()?;
        if !Self::exists(&s, &K_BLOCK_SRC) {
            return Ok(GuardMode::Off);
        }
        if Self::exists(&s, &K_PERMIT_OUT_NET) {
            Ok(GuardMode::Open)
        } else {
            Ok(GuardMode::Blocked)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_keys_are_unique() {
        let mut keys: Vec<u128> = ALL_FILTERS.iter().map(|g| g.to_u128()).collect();
        keys.push(PROVIDER.to_u128());
        keys.push(SUBLAYER.to_u128());
        let n = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), n);
    }

    #[test]
    fn open_adds_permits_only_with_a_tunnel() {
        let blocked = WfpGuard::specs(&GuardTarget::blocked(Some(7)));
        assert!(blocked.iter().all(|s| s.act == Act::Block));
        assert_eq!(blocked.len(), 6);
        let open = WfpGuard::specs(&GuardTarget::open(9, Some(7)));
        assert_eq!(open.iter().filter(|s| s.act == Act::Permit).count(), 4);
        let no_hotspot_luid = WfpGuard::specs(&GuardTarget::open(9, None));
        assert_eq!(no_hotspot_luid.iter().filter(|s| s.act == Act::Permit).count(), 2);
        let off = WfpGuard::specs(&GuardTarget { mode: GuardMode::Open, tunnel_luid: None, hotspot_luid: None });
        assert!(off.iter().all(|s| s.act == Act::Block), "no tunnel LUID means no permit rules");
    }
}
