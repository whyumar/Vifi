//! In-memory backends. Used by the unit tests and as the demo backend on non-Windows hosts so
//! the UI can be developed anywhere. They record every call so tests can assert on *ordering*.

use crate::backend::*;
use crate::config::Profile;
use crate::model::*;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
pub struct World {
    pub calls: Vec<String>,
    pub adapters: Vec<AdapterInfo>,
    pub tunnel_alive: bool,
    pub tunnel_luid: u64,
    pub tunnel_connect_error: Option<String>,
    pub create_error: Option<String>,
    pub hotspot_running: bool,
    pub hotspot_start_error: Option<String>,
    pub hotspot_stop_error: Option<String>,
    pub guard_mode: GuardMode,
    pub guard_error_for: Option<GuardMode>,
    pub connect_delay_ms: u64,
    pub clients: Vec<RawClient>,
    pub counters: (u64, u64),
    pub acct: HashMap<Ipv4Addr, (u64, u64)>,
}

#[derive(Clone, Default)]
pub struct FakeWorld(pub Arc<Mutex<World>>);

impl FakeWorld {
    pub fn new() -> Self {
        let w = FakeWorld::default();
        {
            let mut g = w.0.lock().unwrap();
            g.tunnel_luid = 100;
            g.adapters = vec![
                adapter("{E0000000-0000-0000-0000-000000000001}", "Ethernet", "Intel Ethernet", 10, 11, AdapterKind::Ethernet, Some([192, 168, 1, 20]), true),
                adapter("{E0000000-0000-0000-0000-000000000002}", "Wi-Fi", "Intel AX201 Wi-Fi 6", 20, 12, AdapterKind::WiFi, Some([192, 168, 1, 21]), true),
                adapter("{E0000000-0000-0000-0000-000000000003}", "Wi-Fi 2", "TP-Link USB Wi-Fi", 21, 13, AdapterKind::WiFi, None, false),
            ];
        }
        w
    }

    pub fn calls(&self) -> Vec<String> {
        self.0.lock().unwrap().calls.clone()
    }

    pub fn clear_calls(&self) {
        self.0.lock().unwrap().calls.clear();
    }

    pub fn kill_tunnel(&self) {
        self.0.lock().unwrap().tunnel_alive = false;
    }

    pub fn guard_mode(&self) -> GuardMode {
        self.0.lock().unwrap().guard_mode
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut World) -> R) -> R {
        f(&mut self.0.lock().unwrap())
    }

    pub fn backends(&self) -> Backends {
        Backends {
            net: Box::new(FakeNet(self.clone())),
            tunnels: Box::new(FakeTunnels(self.clone())),
            guard: Box::new(FakeGuard(self.clone())),
            hotspot: Box::new(FakeHotspot(self.clone())),
            accounting: Box::new(FakeAcct(self.clone())),
            ip_probe: Arc::new(|| Some("203.0.113.7".to_string())),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn adapter(guid: &str, name: &str, desc: &str, luid: u64, idx: u32, kind: AdapterKind, ip: Option<[u8; 4]>, up: bool) -> AdapterInfo {
    AdapterInfo {
        guid: guid.into(),
        name: name.into(),
        description: desc.into(),
        luid,
        if_index: idx,
        kind,
        up,
        ipv4: ip.map(|o| vec![Ipv4Addr::from(o)]).unwrap_or_default(),
        gateway: ip.map(|o| Ipv4Addr::new(o[0], o[1], o[2], 1)),
        link_mbps: 1000,
    }
}

pub fn demo_backends() -> Backends {
    let w = FakeWorld::new();
    w.with(|g| g.connect_delay_ms = 900);
    w.backends()
}

struct FakeNet(FakeWorld);
impl NetInfo for FakeNet {
    fn adapters(&mut self) -> Vec<AdapterInfo> {
        let g = self.0 .0.lock().unwrap();
        let mut v = g.adapters.clone();
        if g.tunnel_alive {
            v.push(adapter("{T0000000-0000-0000-0000-000000000001}", "vifi-tunnel", "Fake tunnel", g.tunnel_luid, 50, AdapterKind::Tunnel, Some([10, 8, 0, 2]), true));
        }
        if g.hotspot_running {
            v.push(adapter("{H0000000-0000-0000-0000-000000000001}", "Local Area Connection* 10", "Microsoft Wi-Fi Direct Virtual Adapter #2", 77, 60, AdapterKind::Virtual, Some([192, 168, 137, 1]), true));
        }
        v
    }
    fn counters(&mut self, _luid: u64) -> Option<(u64, u64)> {
        let mut g = self.0 .0.lock().unwrap();
        g.counters.0 += 4000;
        g.counters.1 += 12000;
        Some(g.counters)
    }
    fn neighbors(&mut self, _if_index: u32) -> Vec<(Ipv4Addr, String)> {
        let g = self.0 .0.lock().unwrap();
        g.clients.iter().filter_map(|c| c.ip.map(|ip| (ip, c.mac.clone()))).collect()
    }
}

struct FakeTunnels(FakeWorld);
impl TunnelFactory for FakeTunnels {
    fn create(&mut self, _p: &Profile, _s: Option<&AdapterInfo>) -> Result<Box<dyn Tunnel>, String> {
        let mut g = self.0 .0.lock().unwrap();
        g.calls.push("tunnel:create".into());
        if let Some(e) = g.create_error.clone() {
            return Err(e);
        }
        Ok(Box::new(FakeTunnel(self.0.clone())))
    }
}

struct FakeTunnel(FakeWorld);
impl Tunnel for FakeTunnel {
    fn connect(&mut self, cancel: &AtomicBool, log: &mut dyn FnMut(String)) -> Result<TunnelInfo, String> {
        let delay = self.0.with(|g| g.calls.push("tunnel:connect".into()));
        let _ = delay;
        log("Negotiating…".into());
        let ms = self.0.with(|g| g.connect_delay_ms);
        let mut waited = 0;
        while waited < ms {
            if cancel.load(Ordering::Relaxed) {
                return Err("Cancelled".into());
            }
            std::thread::sleep(Duration::from_millis(50));
            waited += 50;
        }
        self.0.with(|g| {
            if let Some(e) = g.tunnel_connect_error.clone() {
                return Err(e);
            }
            g.tunnel_alive = true;
            // A re-established tunnel gets a fresh adapter, like on Windows.
            g.tunnel_luid += 1;
            Ok(TunnelInfo {
                adapter_guid: "{T0000000-0000-0000-0000-000000000001}".into(),
                adapter_name: "vifi-tunnel".into(),
                luid: g.tunnel_luid,
                if_index: 50,
                local_ip: Some(Ipv4Addr::new(10, 8, 0, 2)),
            })
        })
    }
    fn healthy(&mut self) -> bool {
        self.0.with(|g| g.tunnel_alive)
    }
    fn disconnect(&mut self) {
        self.0.with(|g| {
            g.calls.push("tunnel:disconnect".into());
            g.tunnel_alive = false;
        });
    }
}

struct FakeGuard(FakeWorld);
impl Guard for FakeGuard {
    fn apply(&mut self, t: &GuardTarget) -> Result<(), String> {
        self.0.with(|g| {
            g.calls.push(format!("guard:{:?}", t.mode));
            if g.guard_error_for == Some(t.mode) {
                return Err("simulated guard failure".into());
            }
            g.guard_mode = t.mode;
            Ok(())
        })
    }
    fn observe(&mut self) -> Result<GuardMode, String> {
        Ok(self.0.with(|g| g.guard_mode))
    }
}

struct FakeHotspot(FakeWorld);
impl Hotspot for FakeHotspot {
    fn start(&mut self, _r: &HotspotRequest) -> Result<(), String> {
        self.0.with(|g| {
            g.calls.push("hotspot:start".into());
            if let Some(e) = g.hotspot_start_error.clone() {
                return Err(e);
            }
            g.hotspot_running = true;
            Ok(())
        })
    }
    fn stop(&mut self) -> Result<(), String> {
        self.0.with(|g| {
            g.calls.push("hotspot:stop".into());
            if let Some(e) = g.hotspot_stop_error.clone() {
                return Err(e);
            }
            g.hotspot_running = false;
            Ok(())
        })
    }
    fn is_running(&mut self) -> bool {
        self.0.with(|g| g.hotspot_running)
    }
    fn clients(&mut self) -> Vec<RawClient> {
        self.0.with(|g| g.clients.clone())
    }
}

struct FakeAcct(FakeWorld);
impl Accounting for FakeAcct {
    fn start(&mut self) -> bool {
        self.0.with(|g| g.calls.push("acct:start".into()));
        true
    }
    fn stop(&mut self) {
        self.0.with(|g| g.calls.push("acct:stop".into()));
    }
    fn snapshot(&mut self) -> HashMap<Ipv4Addr, (u64, u64)> {
        self.0.with(|g| g.acct.clone())
    }
}
