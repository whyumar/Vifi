//! The engine owns every long-lived resource (tunnel, hotspot, kill switch) on one worker
//! thread. The UI talks to it with [`Command`]s and reads [`Snapshot`]s.
//!
//! # Safety rules (all covered by tests below)
//!
//! 1. **Close the door first.** The kill switch is armed *before* the hotspot starts, and it is
//!    switched to "blocked" *before* anything else happens when the tunnel is lost.
//! 2. **Open only with a live tunnel.** Traffic is only permitted towards the tunnel adapter
//!    that was verified a moment earlier. Losing the tunnel never opens a different path.
//! 3. **Remove the guard last.** Filters are removed only after the hotspot is confirmed
//!    stopped. If stopping fails, traffic stays blocked and the engine keeps retrying.
//! 4. **If the guard cannot be applied, there is no hotspot.**

use crate::backend::*;
use crate::config::*;
use crate::model::*;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct HotspotPlan {
    pub ssid: String,
    pub password: String,
    pub band: Band,
    pub radio: Option<String>,
}

#[derive(Debug)]
pub enum Command {
    Refresh,
    Connect { profile: Profile, source: Option<String> },
    Disconnect,
    StartHotspot(HotspotPlan),
    StopHotspot,
    /// Stop a hotspot left over from an earlier session and remove its protection.
    ReleaseGuard,
    SetOptions(Options),
    Shutdown,
}

pub struct EngineHandle {
    tx: Sender<Command>,
    shared: Arc<Mutex<Snapshot>>,
    cancel: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl EngineHandle {
    pub fn send(&self, c: Command) {
        let _ = self.tx.send(c);
    }

    pub fn snapshot(&self) -> Snapshot {
        self.shared.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Interrupt a connection attempt that is in progress.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// Stop everything cleanly and wait for the worker.
    pub fn shutdown(&mut self) {
        self.cancel();
        let _ = self.tx.send(Command::Shutdown);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

pub fn spawn(be: Backends, opts: Options, repaint: Arc<dyn Fn() + Send + Sync>) -> EngineHandle {
    let (tx, rx) = mpsc::channel();
    let shared = Arc::new(Mutex::new(Snapshot::default()));
    let cancel = Arc::new(AtomicBool::new(false));
    let (shared2, cancel2) = (shared.clone(), cancel.clone());
    let join = thread::Builder::new()
        .name("vifi-engine".into())
        .spawn(move || {
            let mut e = Engine::new(be, opts, repaint, shared2, cancel2);
            e.run(rx);
        })
        .expect("spawn engine thread");
    EngineHandle { tx, shared, cancel, join: Some(join) }
}

struct Track {
    first_seen: Instant,
    last_rx: u64,
    last_tx: u64,
    rx_bps: u64,
    tx_bps: u64,
}

pub struct Engine {
    be: Backends,
    shared: Arc<Mutex<Snapshot>>,
    repaint: Arc<dyn Fn() + Send + Sync>,
    cancel: Arc<AtomicBool>,
    opts: Options,
    snap: Snapshot,
    started: Instant,

    tunnel: Option<Box<dyn Tunnel>>,
    tunnel_info: Option<TunnelInfo>,
    wanted_link: Option<(Profile, Option<String>)>,
    wanted_hotspot: Option<HotspotPlan>,
    hotspot_adapter: Option<AdapterInfo>,
    applied_guard: Option<GuardTarget>,
    pending_stop: bool,

    next_reconnect: Option<Instant>,
    reconnect_attempts: u32,
    next_hotspot_retry: Option<Instant>,

    public_ip: Arc<Mutex<Option<String>>>,
    ip_gen: Arc<AtomicU64>,

    accounting_on: bool,
    last_stats: Option<Instant>,
    last_total: Option<(u64, u64)>,
    last_acct: HashMap<Ipv4Addr, (u64, u64)>,
    tracks: HashMap<String, Track>,
}

fn backoff(attempts: u32) -> Duration {
    Duration::from_secs([2, 4, 8, 15, 30][attempts.min(4) as usize])
}

impl Engine {
    pub fn new(
        be: Backends,
        opts: Options,
        repaint: Arc<dyn Fn() + Send + Sync>,
        shared: Arc<Mutex<Snapshot>>,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        Engine {
            be,
            shared,
            repaint,
            cancel,
            opts,
            snap: Snapshot::default(),
            started: Instant::now(),
            tunnel: None,
            tunnel_info: None,
            wanted_link: None,
            wanted_hotspot: None,
            hotspot_adapter: None,
            applied_guard: None,
            pending_stop: false,
            next_reconnect: None,
            reconnect_attempts: 0,
            next_hotspot_retry: None,
            public_ip: Arc::new(Mutex::new(None)),
            ip_gen: Arc::new(AtomicU64::new(0)),
            accounting_on: false,
            last_stats: None,
            last_total: None,
            last_acct: HashMap::new(),
            tracks: HashMap::new(),
        }
    }

    fn run(&mut self, rx: Receiver<Command>) {
        self.startup();
        let mut last_tick = Instant::now();
        loop {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(Command::Shutdown) | Err(RecvTimeoutError::Disconnected) => {
                    self.shutdown();
                    break;
                }
                Ok(cmd) => self.handle(cmd),
                Err(RecvTimeoutError::Timeout) => {}
            }
            if last_tick.elapsed() >= Duration::from_secs(1) {
                last_tick = Instant::now();
                self.tick();
            }
        }
    }

    // ------------------------------------------------------------ helpers

    fn log(&mut self, msg: impl Into<String>) {
        let s = self.started.elapsed().as_secs();
        self.snap.log.push(format!("[{:02}:{:02}] {}", s / 60 % 100, s % 60, msg.into()));
        let n = self.snap.log.len();
        if n > 200 {
            self.snap.log.drain(0..n - 200);
        }
    }

    pub(crate) fn publish(&mut self) {
        self.snap.public_ip = self.public_ip.lock().ok().and_then(|g| g.clone());
        self.snap.tunnel = self.tunnel_info.clone();
        if let Ok(mut g) = self.shared.lock() {
            *g = self.snap.clone();
        }
        (self.repaint)();
    }

    fn hotspot_luid(&self) -> Option<u64> {
        self.hotspot_adapter.as_ref().map(|a| a.luid)
    }

    /// Apply a guard target. On failure the installed state is unknown, so it is forgotten and
    /// the next call re-applies it.
    fn set_guard(&mut self, target: GuardTarget) -> Result<(), String> {
        if self.applied_guard.as_ref() == Some(&target) {
            return Ok(());
        }
        match self.be.guard.apply(&target) {
            Ok(()) => {
                self.snap.guard = target.mode;
                self.applied_guard = Some(target);
                Ok(())
            }
            Err(e) => {
                self.applied_guard = None;
                self.log(format!("Protection error: {e}"));
                Err(e)
            }
        }
    }

    fn tunnel_alive(&mut self) -> bool {
        let Some(info) = self.tunnel_info.clone() else { return false };
        let Some(t) = self.tunnel.as_mut() else { return false };
        if !t.healthy() {
            return false;
        }
        let ads = self.be.net.adapters();
        let present = ads.iter().any(|a| a.luid == info.luid && a.up);
        self.snap.adapters = ads;
        present
    }

    // ------------------------------------------------------------ lifecycle

    pub(crate) fn startup(&mut self) {
        self.snap.adapters = self.be.net.adapters();
        self.snap.per_client_counters = false;
        match self.be.guard.observe() {
            Ok(GuardMode::Off) => {}
            Ok(mode) => {
                self.snap.guard = mode;
                self.snap.leftover_guard = true;
                self.log("Protection from a previous session is still active (traffic stays blocked).");
                if self.be.hotspot.is_running() {
                    self.snap.hotspot =
                        HotspotState::Blocked("A hotspot from an earlier session is still running; its traffic is blocked.".into());
                }
            }
            Err(e) => self.log(format!("Could not read protection state: {e}")),
        }
        self.publish();
    }

    pub(crate) fn shutdown(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.wanted_link = None;
        if self.wanted_hotspot.is_some() || self.snap.hotspot != HotspotState::Stopped {
            self.stop_hotspot();
        }
        self.drop_tunnel();
        self.be.accounting.stop();
        self.publish();
    }

    pub(crate) fn handle(&mut self, cmd: Command) {
        match cmd {
            Command::Refresh => self.snap.adapters = self.be.net.adapters(),
            Command::Connect { profile, source } => self.connect(profile, source),
            Command::Disconnect => self.disconnect(),
            Command::StartHotspot(plan) => self.start_hotspot(plan),
            Command::StopHotspot => self.stop_hotspot(),
            Command::ReleaseGuard => self.release_leftover(),
            Command::SetOptions(o) => {
                self.opts = o;
                if !self.opts.client_counters {
                    self.stop_accounting();
                }
            }
            Command::Shutdown => self.shutdown(),
        }
        self.publish();
    }

    // ------------------------------------------------------------ tunnel

    fn connect(&mut self, profile: Profile, source: Option<String>) {
        // A hotspot is bound to one tunnel. Switching connections takes it down first.
        if self.wanted_hotspot.is_some() || self.snap.hotspot != HotspotState::Stopped {
            self.stop_hotspot();
        }
        if self.tunnel.is_some() || self.tunnel_info.is_some() {
            self.lose_tunnel_safely("Switching connection");
        }
        if let Err(e) = validate_profile(&profile) {
            self.snap.link = LinkState::Failed(e);
            return;
        }
        self.cancel.store(false, Ordering::SeqCst);
        self.wanted_link = Some((profile, source));
        self.reconnect_attempts = 0;
        self.next_reconnect = None;
        self.attempt_connect(false);
    }

    fn attempt_connect(&mut self, is_reconnect: bool) -> bool {
        let Some((profile, source)) = self.wanted_link.clone() else { return false };
        self.cancel.store(false, Ordering::SeqCst);
        self.snap.link = if is_reconnect {
            LinkState::Reconnecting("Reconnecting…".into())
        } else {
            LinkState::Connecting("Starting…".into())
        };
        self.publish();

        let adapters = self.be.net.adapters();
        self.snap.adapters = adapters.clone();
        let source_ad = match &source {
            Some(g) => match adapters.iter().find(|a| &a.guid == g && a.is_internet_source()) {
                Some(a) => Some(a.clone()),
                None => return self.connect_failed(is_reconnect, "The selected source connection is not available.".into()),
            },
            None => None,
        };

        let mut tunnel = match self.be.tunnels.create(&profile, source_ad.as_ref()) {
            Ok(t) => t,
            Err(e) => return self.connect_failed(is_reconnect, e),
        };

        let shared = self.shared.clone();
        let repaint = self.repaint.clone();
        let mut msgs: Vec<String> = Vec::new();
        let cancel = self.cancel.clone();
        let result = tunnel.connect(&cancel, &mut |m: String| {
            if let Ok(mut g) = shared.lock() {
                g.link = if is_reconnect { LinkState::Reconnecting(m.clone()) } else { LinkState::Connecting(m.clone()) };
            }
            repaint();
            msgs.push(m);
        });
        for m in msgs {
            self.log(m);
        }

        match result {
            Ok(info) => {
                self.log(format!("Connected via {}", info.adapter_name));
                self.tunnel = Some(tunnel);
                self.tunnel_info = Some(info);
                self.snap.link = LinkState::Connected;
                self.reconnect_attempts = 0;
                self.next_reconnect = None;
                self.start_ip_probe();
                true
            }
            Err(e) => {
                tunnel.disconnect();
                self.connect_failed(is_reconnect, e)
            }
        }
    }

    fn connect_failed(&mut self, is_reconnect: bool, err: String) -> bool {
        self.log(format!("Connection failed: {err}"));
        if is_reconnect && self.opts.auto_reconnect && self.wanted_link.is_some() && !self.cancel.load(Ordering::SeqCst) {
            self.snap.link = LinkState::Reconnecting(format!("Retrying… ({err})"));
            self.reconnect_attempts += 1;
            self.next_reconnect = Some(Instant::now() + backoff(self.reconnect_attempts));
        } else {
            self.snap.link = LinkState::Failed(err);
            self.wanted_link = None;
        }
        false
    }

    fn start_ip_probe(&mut self) {
        let gen = self.ip_gen.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut g) = self.public_ip.lock() {
            *g = None;
        }
        let (probe, cell, genref, repaint) =
            (self.be.ip_probe.clone(), self.public_ip.clone(), self.ip_gen.clone(), self.repaint.clone());
        let _ = thread::Builder::new().name("vifi-ip".into()).spawn(move || {
            let ip = probe();
            if genref.load(Ordering::SeqCst) == gen {
                if let Ok(mut g) = cell.lock() {
                    *g = ip;
                }
                repaint();
            }
        });
    }

    /// Tear down the tunnel object. Never touches the guard.
    fn drop_tunnel(&mut self) {
        if let Some(mut t) = self.tunnel.take() {
            t.disconnect();
        }
        self.tunnel_info = None;
        self.ip_gen.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut g) = self.public_ip.lock() {
            *g = None;
        }
    }

    /// Block hotspot traffic first, then dispose of the tunnel.
    fn lose_tunnel_safely(&mut self, why: &str) {
        self.block_hotspot_traffic(why);
        self.drop_tunnel();
    }

    /// The kill-switch primitive. Always the first thing done when the path to the tunnel is
    /// no longer guaranteed.
    fn block_hotspot_traffic(&mut self, why: &str) {
        let hotspot_up = self.wanted_hotspot.is_some()
            || !matches!(self.snap.hotspot, HotspotState::Stopped | HotspotState::Failed(_))
            || self.snap.guard != GuardMode::Off;
        if !hotspot_up {
            return;
        }
        let hl = self.hotspot_luid();
        if self.set_guard(GuardTarget::blocked(hl)).is_err() {
            // We could not close the door, so remove the thing that is behind it.
            self.log("Could not block traffic; stopping the hotspot instead.");
            if self.be.hotspot.stop().is_err() {
                self.pending_stop = true;
            }
        }
        self.snap.hotspot = HotspotState::Blocked(why.to_string());
    }

    fn disconnect(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.wanted_link = None;
        self.next_reconnect = None;
        // A hotspot cannot outlive its tunnel.
        if self.wanted_hotspot.is_some() || self.snap.hotspot != HotspotState::Stopped {
            self.log("Stopping the hotspot because the connection was closed.");
            self.stop_hotspot();
        }
        self.drop_tunnel();
        self.snap.link = LinkState::Disconnected;
        self.log("Disconnected");
    }

    // ------------------------------------------------------------ hotspot

    fn start_hotspot(&mut self, plan: HotspotPlan) {
        if self.snap.link != LinkState::Connected || self.tunnel_info.is_none() {
            self.snap.hotspot = HotspotState::Failed("Connect to your VPN or proxy first.".into());
            return;
        }
        if let Err(e) = validate_hotspot(&HotspotSettings {
            ssid: plan.ssid.clone(),
            password: crate::secret::Secret::new(plan.password.clone()),
            band: plan.band,
        }) {
            self.snap.hotspot = HotspotState::Failed(e);
            return;
        }
        self.snap.hotspot = HotspotState::Starting;
        self.publish();
        self.wanted_hotspot = Some(plan.clone());
        match self.bring_up_hotspot(&plan) {
            Ok(()) => {
                self.snap.hotspot = HotspotState::Running;
                self.log(format!("Hotspot '{}' is on and routed through the tunnel", plan.ssid));
            }
            Err(e) => {
                self.wanted_hotspot = None;
                self.log(format!("Hotspot failed: {e}"));
                self.snap.hotspot = HotspotState::Failed(e);
            }
        }
    }

    /// Guard first, hotspot second, permit last. On failure everything is rolled back to a
    /// state that is still safe.
    fn bring_up_hotspot(&mut self, plan: &HotspotPlan) -> Result<(), String> {
        let tunnel = self.tunnel_info.clone().ok_or("No active connection.")?;
        self.hotspot_adapter = None;

        // 1. Close the door before anything can connect.
        self.set_guard(GuardTarget::blocked(None)).map_err(|e| format!("Could not enable protection: {e}"))?;

        // 2. Start the access point.
        let req = HotspotRequest {
            ssid: plan.ssid.clone(),
            passphrase: plan.password.clone(),
            band: plan.band,
            tunnel: tunnel.clone(),
            radio: plan.radio.clone(),
        };
        if let Err(e) = self.be.hotspot.start(&req) {
            let _ = self.be.hotspot.stop();
            self.remove_guard_if_hotspot_gone();
            return Err(e);
        }

        // 3. Find its adapter so the rules can be scoped to it.
        self.hotspot_adapter = self.wait_for_hotspot_adapter();
        let hl = self.hotspot_luid();
        if hl.is_none() {
            self.log("Could not identify the hotspot adapter; using subnet rules only.");
        }

        // 4. Tighten, re-check the tunnel, then allow traffic towards it and nowhere else.
        let opened = self
            .set_guard(GuardTarget::blocked(hl))
            .and_then(|_| if self.tunnel_alive() { Ok(()) } else { Err("The connection dropped while starting.".into()) })
            .and_then(|_| self.set_guard(GuardTarget::open(tunnel.luid, hl)));
        if let Err(e) = opened {
            // Could not reach the "open" state: take the hotspot down again, keep blocking.
            let _ = self.set_guard(GuardTarget::blocked(hl));
            if self.be.hotspot.stop().is_err() {
                self.pending_stop = true;
            }
            self.remove_guard_if_hotspot_gone();
            return Err(format!("Could not enable protection: {e}"));
        }

        self.start_accounting();
        Ok(())
    }

    fn wait_for_hotspot_adapter(&mut self) -> Option<AdapterInfo> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let ads = self.be.net.adapters();
            if let Some(a) = pick_hotspot_adapter(&ads) {
                self.snap.adapters = ads;
                return Some(a);
            }
            if Instant::now() >= deadline || self.cancel.load(Ordering::SeqCst) {
                return None;
            }
            thread::sleep(Duration::from_millis(250));
        }
    }

    /// Drop the filters only when nothing is being shared any more.
    fn remove_guard_if_hotspot_gone(&mut self) {
        if self.be.hotspot.is_running() {
            self.log("Hotspot is still running; keeping traffic blocked.");
            return;
        }
        if self.set_guard(GuardTarget::off()).is_ok() {
            self.hotspot_adapter = None;
        }
    }

    fn stop_hotspot(&mut self) {
        self.wanted_hotspot = None;
        self.next_hotspot_retry = None;
        self.stop_accounting();
        // Close the door, stop, then (and only then) remove the filters.
        let hl = self.hotspot_luid();
        let blocked = self.set_guard(GuardTarget::blocked(hl)).is_ok();
        match self.be.hotspot.stop() {
            Ok(()) if !self.be.hotspot.is_running() => {
                self.pending_stop = false;
                match self.set_guard(GuardTarget::off()) {
                    Ok(()) => {
                        self.snap.hotspot = HotspotState::Stopped;
                        self.hotspot_adapter = None;
                        self.snap.clients.clear();
                        self.tracks.clear();
                        self.snap.total_rx_bps = 0;
                        self.snap.total_tx_bps = 0;
                        self.last_total = None;
                        self.snap.leftover_guard = false;
                        self.log("Hotspot stopped");
                    }
                    Err(e) => {
                        self.snap.hotspot = HotspotState::Failed(format!("Hotspot stopped but protection could not be removed: {e}"));
                    }
                }
            }
            other => {
                let why = match other {
                    Err(e) => e,
                    _ => "Windows reports the hotspot is still on.".into(),
                };
                self.pending_stop = true;
                let note = if blocked { "Traffic stays blocked." } else { "Could not confirm protection!" };
                self.snap.hotspot = HotspotState::Failed(format!("Could not stop the hotspot: {why} {note}"));
                self.log("Hotspot stop failed; will keep retrying.");
            }
        }
    }

    fn release_leftover(&mut self) {
        self.log("Releasing protection from the previous session…");
        self.stop_hotspot();
        if self.snap.hotspot == HotspotState::Stopped {
            self.snap.leftover_guard = false;
        }
    }

    // ------------------------------------------------------------ periodic work

    pub(crate) fn tick(&mut self) {
        let now = Instant::now();

        // Highest priority: is the path to the tunnel still guaranteed?
        if self.tunnel.is_some() && !self.tunnel_alive() {
            self.on_tunnel_lost();
        } else if self.tunnel.is_none() {
            self.snap.adapters = self.be.net.adapters();
        }

        // Finish a stop that failed earlier.
        if self.pending_stop && self.wanted_hotspot.is_none() {
            self.stop_hotspot();
        }

        // Reconnect with backoff. Traffic stays blocked the whole time.
        if matches!(self.snap.link, LinkState::Reconnecting(_)) && self.next_reconnect.map_or(true, |t| now >= t) {
            if self.attempt_connect(true) {
                self.log("Connection restored");
                if let Some(plan) = self.wanted_hotspot.clone() {
                    self.restart_hotspot(&plan);
                }
            }
        }

        // Retry a hotspot that failed to come back.
        if let Some(plan) = self.wanted_hotspot.clone() {
            let retry_due = self.next_hotspot_retry.map_or(false, |t| now >= t);
            if self.snap.link == LinkState::Connected && matches!(self.snap.hotspot, HotspotState::Blocked(_)) && retry_due {
                self.restart_hotspot(&plan);
            } else if self.snap.hotspot == HotspotState::Running && !self.be.hotspot.is_running() {
                // Windows (or the user) turned the hotspot off.
                self.block_hotspot_traffic("The hotspot was turned off by Windows.");
                self.next_hotspot_retry = Some(now + Duration::from_secs(3));
            }
        }

        self.update_stats();
        self.publish();
    }

    fn on_tunnel_lost(&mut self) {
        // 1. FIRST: block. Nothing else may happen before this.
        self.block_hotspot_traffic("Connection lost. Internet is blocked until it is back.");
        // 2. Dispose of the dead tunnel.
        self.drop_tunnel();
        self.log("Connection lost");
        // 3. Try to bring it back.
        if self.opts.auto_reconnect && self.wanted_link.is_some() {
            self.snap.link = LinkState::Reconnecting("Connection lost".into());
            self.reconnect_attempts = 0;
            self.next_reconnect = Some(Instant::now() + backoff(0));
        } else {
            self.snap.link = LinkState::Failed("Connection lost".into());
            self.wanted_link = None;
        }
    }

    /// New tunnel, same hotspot settings: restart the access point against the new tunnel.
    fn restart_hotspot(&mut self, plan: &HotspotPlan) {
        self.snap.hotspot = HotspotState::Starting;
        self.publish();
        let _ = self.be.hotspot.stop();
        match self.bring_up_hotspot(plan) {
            Ok(()) => {
                self.snap.hotspot = HotspotState::Running;
                self.next_hotspot_retry = None;
                self.log("Hotspot resumed through the new tunnel");
            }
            Err(e) => {
                self.log(format!("Could not resume hotspot: {e}"));
                self.snap.hotspot = HotspotState::Blocked(format!("Waiting to restart the hotspot ({e})"));
                self.next_hotspot_retry = Some(Instant::now() + Duration::from_secs(10));
            }
        }
    }

    // ------------------------------------------------------------ statistics

    fn start_accounting(&mut self) {
        if self.opts.client_counters && !self.accounting_on {
            self.accounting_on = self.be.accounting.start();
            if !self.accounting_on {
                self.log("Per-device counters unavailable (WinDivert component not found).");
            }
        }
        self.snap.per_client_counters = self.accounting_on;
    }

    fn stop_accounting(&mut self) {
        if self.accounting_on {
            self.be.accounting.stop();
            self.accounting_on = false;
        }
        self.snap.per_client_counters = false;
        self.last_acct.clear();
    }

    fn update_stats(&mut self) {
        let hotspot_up = matches!(self.snap.hotspot, HotspotState::Running | HotspotState::Blocked(_));
        let Some(ad) = self.hotspot_adapter.clone().filter(|_| hotspot_up) else { return };
        let now = Instant::now();
        let dt = self.last_stats.map(|t| now.duration_since(t).as_secs_f64()).unwrap_or(1.0).max(0.2);
        self.last_stats = Some(now);

        // Totals. On the hotspot adapter "received" is what the devices uploaded.
        if let Some((from_devices, to_devices)) = self.be.net.counters(ad.luid) {
            self.snap.total_rx = to_devices;
            self.snap.total_tx = from_devices;
            if let Some((prx, ptx)) = self.last_total {
                self.snap.total_rx_bps = (to_devices.saturating_sub(prx) as f64 / dt) as u64;
                self.snap.total_tx_bps = (from_devices.saturating_sub(ptx) as f64 / dt) as u64;
            }
            self.last_total = Some((to_devices, from_devices));
        }

        // Devices.
        let neighbors = self.be.net.neighbors(ad.if_index);
        let ip_of_mac: HashMap<String, Ipv4Addr> = neighbors.iter().map(|(ip, mac)| (mac.clone(), *ip)).collect();
        let mut raw = self.be.hotspot.clients();
        if raw.is_empty() {
            raw = neighbors.iter().map(|(ip, mac)| RawClient { mac: mac.clone(), ip: Some(*ip), name: None }).collect();
        }
        let acct = if self.accounting_on { self.be.accounting.snapshot() } else { HashMap::new() };

        let mut rows = Vec::with_capacity(raw.len());
        let mut seen = Vec::new();
        for c in raw {
            let ip = c.ip.or_else(|| ip_of_mac.get(&c.mac).copied());
            let (rx, tx) = ip.and_then(|ip| acct.get(&ip).copied()).unwrap_or((0, 0));
            let tr = self.tracks.entry(c.mac.clone()).or_insert(Track { first_seen: now, last_rx: rx, last_tx: tx, rx_bps: 0, tx_bps: 0 });
            tr.rx_bps = (rx.saturating_sub(tr.last_rx) as f64 / dt) as u64;
            tr.tx_bps = (tx.saturating_sub(tr.last_tx) as f64 / dt) as u64;
            tr.last_rx = rx;
            tr.last_tx = tx;
            seen.push(c.mac.clone());
            rows.push(ClientRow {
                name: c.name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| "Unknown device".into()),
                mac: c.mac,
                ip,
                connected_secs: now.duration_since(tr.first_seen).as_secs(),
                rx_total: rx,
                tx_total: tx,
                rx_bps: tr.rx_bps,
                tx_bps: tr.tx_bps,
            });
        }
        self.tracks.retain(|mac, _| seen.contains(mac));
        rows.sort_by(|a, b| a.ip.cmp(&b.ip).then(a.mac.cmp(&b.mac)));
        self.snap.clients = rows;
        self.last_acct = acct;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeWorld;

    fn proxy_profile() -> Profile {
        let mut p = Profile::default();
        p.kind = LinkKind::Proxy;
        p.proxy.host = "proxy.example.com".into();
        p
    }

    fn plan() -> HotspotPlan {
        HotspotPlan { ssid: "ViFi-TEST".into(), password: "supersecret1".into(), band: Band::Auto, radio: None }
    }

    fn engine(w: &FakeWorld) -> Engine {
        let mut e = Engine::new(
            w.backends(),
            Options::default(),
            Arc::new(|| {}),
            Arc::new(Mutex::new(Snapshot::default())),
            Arc::new(AtomicBool::new(false)),
        );
        e.startup();
        e
    }

    fn connect(e: &mut Engine) {
        e.handle(Command::Connect { profile: proxy_profile(), source: None });
        assert_eq!(e.snap.link, LinkState::Connected);
    }

    fn pos(calls: &[String], what: &str) -> usize {
        calls.iter().position(|c| c == what).unwrap_or_else(|| panic!("{what} not in {calls:?}"))
    }

    #[test]
    fn guard_is_armed_before_hotspot_and_opened_after() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        w.clear_calls();
        e.handle(Command::StartHotspot(plan()));
        assert_eq!(e.snap.hotspot, HotspotState::Running);
        let calls = w.calls();
        assert!(pos(&calls, "guard:Blocked") < pos(&calls, "hotspot:start"), "{calls:?}");
        assert!(pos(&calls, "hotspot:start") < pos(&calls, "guard:Open"), "{calls:?}");
        assert_eq!(w.guard_mode(), GuardMode::Open);
    }

    #[test]
    fn hotspot_requires_a_connection() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        e.handle(Command::StartHotspot(plan()));
        assert!(matches!(e.snap.hotspot, HotspotState::Failed(_)));
        assert!(!w.calls().iter().any(|c| c == "hotspot:start"));
    }

    #[test]
    fn invalid_hotspot_settings_are_rejected_before_touching_anything() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        w.clear_calls();
        let mut p = plan();
        p.password = "short".into();
        e.handle(Command::StartHotspot(p));
        assert!(matches!(e.snap.hotspot, HotspotState::Failed(_)));
        assert!(w.calls().is_empty(), "{:?}", w.calls());
    }

    #[test]
    fn tunnel_loss_blocks_first_and_never_opens_without_a_tunnel() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        e.handle(Command::StartHotspot(plan()));
        w.clear_calls();

        w.kill_tunnel();
        e.tick();

        let calls = w.calls();
        assert_eq!(calls.first().map(String::as_str), Some("guard:Blocked"), "block must be the very first action: {calls:?}");
        assert!(matches!(e.snap.hotspot, HotspotState::Blocked(_)));
        assert_ne!(w.guard_mode(), GuardMode::Open);
        assert!(matches!(e.snap.link, LinkState::Reconnecting(_)));
        assert!(w.with(|g| g.hotspot_running), "hotspot stays up (blocked) while we wait");
    }

    #[test]
    fn reconnect_restores_the_hotspot_with_the_new_tunnel_only() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        e.handle(Command::StartHotspot(plan()));
        let old_luid = e.tunnel_info.as_ref().unwrap().luid;
        w.kill_tunnel();
        e.tick();
        // Force the backoff timer to expire.
        e.next_reconnect = Some(Instant::now() - Duration::from_secs(1));
        w.clear_calls();
        e.tick();

        assert_eq!(e.snap.link, LinkState::Connected);
        assert_eq!(e.snap.hotspot, HotspotState::Running);
        assert_eq!(w.guard_mode(), GuardMode::Open);
        let new_luid = e.tunnel_info.as_ref().unwrap().luid;
        assert_ne!(old_luid, new_luid);
        let calls = w.calls();
        assert!(pos(&calls, "guard:Blocked") < pos(&calls, "guard:Open"), "{calls:?}");
    }

    #[test]
    fn failed_reconnect_keeps_blocking_and_backs_off() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        e.handle(Command::StartHotspot(plan()));
        w.kill_tunnel();
        e.tick();
        w.with(|g| g.tunnel_connect_error = Some("server unreachable".into()));
        for _ in 0..3 {
            e.next_reconnect = Some(Instant::now() - Duration::from_secs(1));
            e.tick();
            assert!(matches!(e.snap.link, LinkState::Reconnecting(_)));
            assert_ne!(w.guard_mode(), GuardMode::Open);
            assert_ne!(w.guard_mode(), GuardMode::Off);
        }
        assert!(e.reconnect_attempts >= 3);
        assert!(e.next_reconnect.unwrap() > Instant::now());
    }

    #[test]
    fn no_auto_reconnect_means_failed_and_still_blocked() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        e.opts.auto_reconnect = false;
        connect(&mut e);
        e.handle(Command::StartHotspot(plan()));
        w.kill_tunnel();
        e.tick();
        assert!(matches!(e.snap.link, LinkState::Failed(_)));
        assert_eq!(w.guard_mode(), GuardMode::Blocked);
    }

    #[test]
    fn guard_failure_means_no_hotspot() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        w.with(|g| g.guard_error_for = Some(GuardMode::Blocked));
        w.clear_calls();
        e.handle(Command::StartHotspot(plan()));
        assert!(matches!(e.snap.hotspot, HotspotState::Failed(_)));
        assert!(!w.calls().iter().any(|c| c == "hotspot:start"), "hotspot must never start unprotected");
    }

    #[test]
    fn failing_to_open_the_guard_takes_the_hotspot_down() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        w.with(|g| g.guard_error_for = Some(GuardMode::Open));
        e.handle(Command::StartHotspot(plan()));
        assert!(matches!(e.snap.hotspot, HotspotState::Failed(_)));
        assert!(!w.with(|g| g.hotspot_running));
        assert_ne!(w.guard_mode(), GuardMode::Open);
    }

    #[test]
    fn hotspot_start_failure_cleans_up_the_guard() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        w.with(|g| g.hotspot_start_error = Some("Wi-Fi radio is off".into()));
        e.handle(Command::StartHotspot(plan()));
        assert!(matches!(e.snap.hotspot, HotspotState::Failed(ref m) if m.contains("radio")));
        assert_eq!(w.guard_mode(), GuardMode::Off, "no hotspot, so no leftover filters");
    }

    #[test]
    fn stop_orders_block_then_stop_then_remove() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        e.handle(Command::StartHotspot(plan()));
        w.clear_calls();
        e.handle(Command::StopHotspot);
        let calls = w.calls();
        assert!(pos(&calls, "guard:Blocked") < pos(&calls, "hotspot:stop"), "{calls:?}");
        assert!(pos(&calls, "hotspot:stop") < pos(&calls, "guard:Off"), "{calls:?}");
        assert_eq!(e.snap.hotspot, HotspotState::Stopped);
        assert_eq!(w.guard_mode(), GuardMode::Off);
    }

    #[test]
    fn stop_failure_keeps_traffic_blocked_and_retries() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        e.handle(Command::StartHotspot(plan()));
        w.with(|g| g.hotspot_stop_error = Some("busy".into()));
        e.handle(Command::StopHotspot);
        assert!(matches!(e.snap.hotspot, HotspotState::Failed(_)));
        assert_eq!(w.guard_mode(), GuardMode::Blocked, "must not remove the guard while the hotspot is up");
        assert!(e.pending_stop);

        w.with(|g| g.hotspot_stop_error = None);
        e.tick();
        assert_eq!(e.snap.hotspot, HotspotState::Stopped);
        assert_eq!(w.guard_mode(), GuardMode::Off);
    }

    #[test]
    fn disconnect_takes_the_hotspot_down_too() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        e.handle(Command::StartHotspot(plan()));
        e.handle(Command::Disconnect);
        assert_eq!(e.snap.link, LinkState::Disconnected);
        assert_eq!(e.snap.hotspot, HotspotState::Stopped);
        assert!(!w.with(|g| g.hotspot_running));
        assert_eq!(w.guard_mode(), GuardMode::Off);
    }

    #[test]
    fn windows_turning_the_hotspot_off_blocks_and_recovers() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        e.handle(Command::StartHotspot(plan()));
        w.with(|g| g.hotspot_running = false);
        e.tick();
        assert!(matches!(e.snap.hotspot, HotspotState::Blocked(_)));
        e.next_hotspot_retry = Some(Instant::now() - Duration::from_secs(1));
        e.tick();
        assert_eq!(e.snap.hotspot, HotspotState::Running);
        assert_eq!(w.guard_mode(), GuardMode::Open);
    }

    #[test]
    fn leftover_guard_is_detected_at_startup_and_can_be_released() {
        let w = FakeWorld::new();
        w.with(|g| {
            g.guard_mode = GuardMode::Open;
            g.hotspot_running = true;
        });
        let mut e = engine(&w);
        assert!(e.snap.leftover_guard);
        assert!(matches!(e.snap.hotspot, HotspotState::Blocked(_)));
        e.handle(Command::ReleaseGuard);
        assert!(!e.snap.leftover_guard);
        assert_eq!(w.guard_mode(), GuardMode::Off);
        assert!(!w.with(|g| g.hotspot_running));
    }

    #[test]
    fn connection_errors_are_reported() {
        let w = FakeWorld::new();
        w.with(|g| g.tunnel_connect_error = Some("authentication failed".into()));
        let mut e = engine(&w);
        e.handle(Command::Connect { profile: proxy_profile(), source: None });
        assert!(matches!(e.snap.link, LinkState::Failed(ref m) if m.contains("authentication")));
    }

    #[test]
    fn invalid_profile_never_reaches_the_backend() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        e.handle(Command::Connect { profile: Profile::default(), source: None });
        assert!(matches!(e.snap.link, LinkState::Failed(_)));
        assert!(w.calls().is_empty());
    }

    #[test]
    fn unavailable_source_is_reported() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        e.handle(Command::Connect { profile: proxy_profile(), source: Some("{missing}".into()) });
        assert!(matches!(e.snap.link, LinkState::Failed(ref m) if m.contains("source")));
    }

    #[test]
    fn shutdown_removes_everything_when_it_can() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        e.handle(Command::StartHotspot(plan()));
        e.shutdown();
        assert!(!w.with(|g| g.hotspot_running));
        assert_eq!(w.guard_mode(), GuardMode::Off);
        assert!(!w.with(|g| g.tunnel_alive));
    }

    #[test]
    fn shutdown_keeps_blocking_if_the_hotspot_cannot_be_stopped() {
        let w = FakeWorld::new();
        let mut e = engine(&w);
        connect(&mut e);
        e.handle(Command::StartHotspot(plan()));
        w.with(|g| g.hotspot_stop_error = Some("busy".into()));
        e.shutdown();
        assert_eq!(w.guard_mode(), GuardMode::Blocked);
    }

    /// Randomised sequence of user actions and failures. After every `tick` the core
    /// invariants must hold.
    #[test]
    fn invariants_hold_under_random_events() {
        let mut seed: u64 = 0x1234_5678_9abc_def0;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..40 {
            let w = FakeWorld::new();
            let mut e = engine(&w);
            for step in 0..120 {
                match next() % 11 {
                    0 => e.handle(Command::Connect { profile: proxy_profile(), source: None }),
                    1 => e.handle(Command::StartHotspot(plan())),
                    2 => e.handle(Command::StopHotspot),
                    3 => e.handle(Command::Disconnect),
                    4 => w.kill_tunnel(),
                    5 => w.with(|g| g.tunnel_connect_error = if next() % 2 == 0 { Some("down".into()) } else { None }),
                    // Single faults only: if the guard *and* the hotspot refuse to stop at the
                    // same time no software can guarantee anything.
                    6 => w.with(|g| {
                        g.hotspot_stop_error = if next() % 3 == 0 { Some("busy".into()) } else { None };
                        if g.hotspot_stop_error.is_some() {
                            g.guard_error_for = None;
                        }
                    }),
                    7 => w.with(|g| {
                        g.guard_error_for = match next() % 4 {
                            0 => Some(GuardMode::Blocked),
                            1 => Some(GuardMode::Open),
                            _ => None,
                        };
                        if g.guard_error_for == Some(GuardMode::Blocked) {
                            g.hotspot_stop_error = None;
                        }
                    }),
                    8 => w.with(|g| g.hotspot_start_error = if next() % 3 == 0 { Some("radio off".into()) } else { None }),
                    9 => w.with(|g| g.hotspot_running = g.hotspot_running && next() % 4 != 0),
                    _ => e.next_reconnect = Some(Instant::now() - Duration::from_secs(1)),
                }
                e.next_hotspot_retry = e.next_hotspot_retry.map(|_| Instant::now() - Duration::from_secs(1));
                e.tick();

                let (open, off, hs, alive) = w.with(|g| (g.guard_mode == GuardMode::Open, g.guard_mode == GuardMode::Off, g.hotspot_running, g.tunnel_alive));
                // "Open" only ever matches the tunnel's own LUID, so a stale Open filter is inert.
                // What must never happen is a *running* hotspot sitting behind an Open guard
                // whose tunnel is gone.
                assert!(!(open && !alive && hs), "round {round} step {step}: hotspot running, guard Open, tunnel dead");
                assert!(!(hs && off), "round {round} step {step}: hotspot running with no guard installed");
            }
        }
    }
}
