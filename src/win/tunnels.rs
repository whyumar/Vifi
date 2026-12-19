//! Tunnel providers. Each one turns a profile into a Windows network adapter that carries the
//! default route; the engine and the kill switch only ever see that adapter.
//!
//! * WireGuard  - the official `wireguard.exe` tunnel service
//! * OpenVPN    - the official `openvpn.exe`
//! * IKEv2 / SSTP / L2TP - Windows' built-in VPN client (RAS), no extra software
//! * Proxy      - `tun2socks` + Wintun turn a SOCKS5/HTTP proxy into a virtual adapter

use super::adapters;
use super::{program_files, ps_quote, powershell, run, secure_run_dir, to_wide};
use crate::backend::{Tunnel, TunnelFactory};
use crate::config::*;
use crate::model::*;
use crate::paths::Paths;
use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::NetworkManagement::Rras::*;

pub struct WinTunnels {
    paths: Arc<Paths>,
}

impl WinTunnels {
    pub fn new(paths: Arc<Paths>) -> Self {
        WinTunnels { paths }
    }
}

impl TunnelFactory for WinTunnels {
    fn create(&mut self, p: &Profile, source: Option<&AdapterInfo>) -> Result<Box<dyn Tunnel>, String> {
        let paths = self.paths.clone();
        Ok(match p.kind {
            LinkKind::Vpn => match p.vpn.protocol {
                VpnProtocol::WireGuard => Box::new(WireGuard::new(paths, p.vpn.config.expose().to_string())),
                VpnProtocol::OpenVpn => Box::new(OpenVpn::new(paths, p.vpn.clone())),
                proto => Box::new(Ras::new(paths, p.vpn.clone(), proto)),
            },
            LinkKind::Proxy => Box::new(ProxyTun::new(paths, p.proxy.clone(), source.cloned())),
        })
    }
}

// ------------------------------------------------------------------ shared helpers

fn info_of(a: &AdapterInfo) -> TunnelInfo {
    TunnelInfo {
        adapter_guid: a.guid.clone(),
        adapter_name: a.name.clone(),
        luid: a.luid,
        if_index: a.if_index,
        local_ip: a.ipv4.first().copied(),
    }
}

fn wait_adapter(cancel: &AtomicBool, timeout: Duration, pred: impl Fn(&AdapterInfo) -> bool) -> Result<AdapterInfo, String> {
    let start = Instant::now();
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("Cancelled".into());
        }
        if let Some(a) = adapters::list().into_iter().find(|a| a.up && !a.ipv4.is_empty() && pred(a)) {
            return Ok(a);
        }
        if start.elapsed() > timeout {
            return Err("The network adapter did not come up in time.".into());
        }
        std::thread::sleep(Duration::from_millis(400));
    }
}

fn adapter_present(luid: u64) -> bool {
    adapters::list().iter().any(|a| a.luid == luid && a.up)
}

fn write_private(paths: &Paths, name: &str, content: &str) -> Result<PathBuf, String> {
    secure_run_dir(&paths.run_dir)?;
    let p = paths.run_dir.join(name);
    std::fs::write(&p, content).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(p)
}

fn wipe(p: &PathBuf) {
    // Overwrite before deleting so credentials do not linger in the file system cache.
    if let Ok(meta) = std::fs::metadata(p) {
        let _ = std::fs::write(p, vec![b' '; meta.len() as usize]);
    }
    let _ = std::fs::remove_file(p);
}

fn kill(child: &mut Option<Child>) {
    if let Some(mut c) = child.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
}

// ------------------------------------------------------------------ WireGuard

struct WireGuard {
    paths: Arc<Paths>,
    conf: String,
    luid: Option<u64>,
    installed: bool,
    conf_path: Option<PathBuf>,
}

const WG_NAME: &str = "vifi-wg";

impl WireGuard {
    fn new(paths: Arc<Paths>, conf: String) -> Self {
        WireGuard { paths, conf, luid: None, installed: false, conf_path: None }
    }

    fn exe() -> Result<PathBuf, String> {
        let p = program_files().join("WireGuard").join("wireguard.exe");
        if p.exists() {
            Ok(p)
        } else {
            Err("WireGuard is not installed. Install it from wireguard.com/install and try again.".into())
        }
    }
}

impl Tunnel for WireGuard {
    fn connect(&mut self, cancel: &AtomicBool, log: &mut dyn FnMut(String)) -> Result<TunnelInfo, String> {
        validate_wireguard(&self.conf)?;
        let exe = Self::exe()?;
        let exe_s = exe.to_string_lossy().to_string();
        log("Preparing WireGuard…".into());
        let path = write_private(&self.paths, &format!("{WG_NAME}.conf"), &self.conf)?;
        self.conf_path = Some(path.clone());

        let _ = run(&exe_s, &["/uninstalltunnelservice", WG_NAME], None, Duration::from_secs(20));
        log("Starting the tunnel service…".into());
        let out = run(&exe_s, &["/installtunnelservice", &path.to_string_lossy()], None, Duration::from_secs(30))?;
        if out.code != 0 {
            self.disconnect();
            return Err(format!("WireGuard could not start the tunnel: {}", out.text.trim()));
        }
        self.installed = true;

        log("Waiting for the tunnel adapter…".into());
        match wait_adapter(cancel, Duration::from_secs(30), |a| a.name.eq_ignore_ascii_case(WG_NAME)) {
            Ok(a) => {
                self.luid = Some(a.luid);
                Ok(info_of(&a))
            }
            Err(e) => {
                self.disconnect();
                Err(e)
            }
        }
    }

    fn healthy(&mut self) -> bool {
        self.luid.map_or(false, adapter_present)
    }

    fn disconnect(&mut self) {
        if self.installed {
            if let Ok(exe) = Self::exe() {
                let _ = run(&exe.to_string_lossy(), &["/uninstalltunnelservice", WG_NAME], None, Duration::from_secs(30));
            }
            self.installed = false;
        }
        if let Some(p) = self.conf_path.take() {
            wipe(&p);
        }
        self.luid = None;
    }
}

impl Drop for WireGuard {
    fn drop(&mut self) {
        self.disconnect();
    }
}

// ------------------------------------------------------------------ OpenVPN

struct OpenVpn {
    paths: Arc<Paths>,
    vpn: VpnSettings,
    child: Option<Child>,
    luid: Option<u64>,
    files: Vec<PathBuf>,
}

impl OpenVpn {
    fn new(paths: Arc<Paths>, vpn: VpnSettings) -> Self {
        OpenVpn { paths, vpn, child: None, luid: None, files: Vec::new() }
    }

    fn exe() -> Result<PathBuf, String> {
        for base in [program_files(), PathBuf::from("C:\\Program Files (x86)")] {
            let p = base.join("OpenVPN").join("bin").join("openvpn.exe");
            if p.exists() {
                return Ok(p);
            }
        }
        Err("OpenVPN is not installed. Install it from openvpn.net and try again.".into())
    }
}

impl Tunnel for OpenVpn {
    fn connect(&mut self, cancel: &AtomicBool, log: &mut dyn FnMut(String)) -> Result<TunnelInfo, String> {
        validate_openvpn(self.vpn.config.expose())?;
        let exe = Self::exe()?;
        let conf = write_private(&self.paths, "vifi-ovpn.ovpn", self.vpn.config.expose())?;
        self.files.push(conf.clone());

        let mut args: Vec<String> = vec![
            "--config".into(),
            conf.to_string_lossy().into(),
            "--redirect-gateway".into(),
            "def1".into(),
            "--script-security".into(),
            "1".into(),
            "--verb".into(),
            "3".into(),
        ];
        if !self.vpn.username.is_empty() {
            let auth = write_private(
                &self.paths,
                "vifi-ovpn.auth",
                &format!("{}\n{}\n", self.vpn.username, self.vpn.password.expose()),
            )?;
            self.files.push(auth.clone());
            args.push("--auth-user-pass".into());
            args.push(auth.to_string_lossy().into());
        }

        let before: HashSet<String> = adapters::list().into_iter().map(|a| a.guid).collect();
        log("Starting OpenVPN…".into());
        let mut cmd = Command::new(&exe);
        cmd.args(&args).stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
        super::hide(&mut cmd);
        let mut child = cmd.spawn().map_err(|e| format!("Could not start OpenVPN: {e}"))?;

        let (tx, rx) = mpsc::channel::<String>();
        for stream in [child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>), child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>)]
            .into_iter()
            .flatten()
        {
            let tx = tx.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
        }
        self.child = Some(child);

        let start = Instant::now();
        loop {
            if cancel.load(Ordering::SeqCst) {
                self.disconnect();
                return Err("Cancelled".into());
            }
            if let Some(c) = self.child.as_mut() {
                if let Ok(Some(status)) = c.try_wait() {
                    self.disconnect();
                    return Err(format!("OpenVPN stopped unexpectedly (exit code {}).", status.code().unwrap_or(-1)));
                }
            }
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(line) => {
                    let l = line.to_ascii_lowercase();
                    if l.contains("auth_failed") || l.contains("auth failed") {
                        self.disconnect();
                        return Err("Authentication failed. Check your username and password.".into());
                    }
                    if l.contains("tls error: tls key negotiation failed") {
                        log("Server not answering, retrying…".into());
                    }
                    if l.contains("initialization sequence completed") {
                        break;
                    }
                    if l.contains("exiting due to fatal error") {
                        self.disconnect();
                        return Err("OpenVPN reported a fatal error. Check the config, drivers and credentials.".into());
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {}
            }
            if start.elapsed() > Duration::from_secs(60) {
                self.disconnect();
                return Err("Timed out waiting for the VPN server.".into());
            }
        }

        log("Finding the VPN adapter…".into());
        let result = wait_adapter(cancel, Duration::from_secs(15), |a| {
            !before.contains(&a.guid) && a.kind == AdapterKind::Tunnel
                || a.kind == AdapterKind::Tunnel && {
                    let d = a.description.to_ascii_lowercase();
                    d.contains("tap-windows") || d.contains("wintun") || d.contains("openvpn")
                }
        });
        match result {
            Ok(a) => {
                self.luid = Some(a.luid);
                Ok(info_of(&a))
            }
            Err(e) => {
                self.disconnect();
                Err(e)
            }
        }
    }

    fn healthy(&mut self) -> bool {
        let alive = self.child.as_mut().map_or(false, |c| matches!(c.try_wait(), Ok(None)));
        alive && self.luid.map_or(false, adapter_present)
    }

    fn disconnect(&mut self) {
        kill(&mut self.child);
        for f in self.files.drain(..) {
            wipe(&f);
        }
        self.luid = None;
    }
}

impl Drop for OpenVpn {
    fn drop(&mut self) {
        self.disconnect();
    }
}

// ------------------------------------------------------------------ Windows built-in VPN (RAS)

struct Ras {
    paths: Arc<Paths>,
    vpn: VpnSettings,
    proto: VpnProtocol,
    luid: Option<u64>,
    created: bool,
}

const RAS_NAME: &str = "ViFi VPN";

fn copy_wide<const N: usize>(dst: &mut [u16; N], s: &str) {
    dst.fill(0);
    for (i, c) in s.encode_utf16().take(N - 1).enumerate() {
        dst[i] = c;
    }
}

impl Ras {
    fn new(paths: Arc<Paths>, vpn: VpnSettings, proto: VpnProtocol) -> Self {
        Ras { paths, vpn, proto, luid: None, created: false }
    }

    fn phonebook() -> String {
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        format!("{pd}\\Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk")
    }

    /// (connection handle, adapter LUID) of our connection if it is established.
    fn find_connection() -> Option<(HRASCONN, u64)> {
        unsafe {
            let mut buf: Vec<RASCONNW> = vec![std::mem::zeroed(); 16];
            buf[0].dwSize = std::mem::size_of::<RASCONNW>() as u32;
            let mut cb = (buf.len() * std::mem::size_of::<RASCONNW>()) as u32;
            let mut n = 0u32;
            if RasEnumConnectionsW(Some(buf.as_mut_ptr()), &mut cb, &mut n) != 0 {
                return None;
            }
            for c in buf.iter().take(n as usize) {
                let end = c.szEntryName.iter().position(|x| *x == 0).unwrap_or(c.szEntryName.len());
                if String::from_utf16_lossy(&c.szEntryName[..end]) == RAS_NAME {
                    let luid = ((c.luid.HighPart as u64) << 32) | c.luid.LowPart as u64;
                    return Some((c.hrasconn, luid));
                }
            }
            None
        }
    }
}

impl Tunnel for Ras {
    fn connect(&mut self, cancel: &AtomicBool, log: &mut dyn FnMut(String)) -> Result<TunnelInfo, String> {
        let _ = &self.paths;
        let (tunnel_type, extra) = match self.proto {
            VpnProtocol::Ikev2 => ("Ikev2", String::new()),
            VpnProtocol::Sstp => ("Sstp", String::new()),
            VpnProtocol::L2tp => ("L2tp", format!(" -L2tpPsk {}", ps_quote(self.vpn.psk.expose()))),
            _ => return Err("Not a Windows VPN protocol.".into()),
        };
        log("Creating the Windows VPN connection…".into());
        let script = format!(
            "Remove-VpnConnection -Name {name} -AllUserConnection -Force -ErrorAction SilentlyContinue\n\
             Add-VpnConnection -Name {name} -ServerAddress {server} -TunnelType {tt} -AuthenticationMethod MSChapv2 \
             -EncryptionLevel Required -AllUserConnection -SplitTunneling:$false -RememberCredential:$false -Force{extra}\n",
            name = ps_quote(RAS_NAME),
            server = ps_quote(self.vpn.server.trim()),
            tt = tunnel_type,
            extra = extra,
        );
        let out = powershell(&script, Duration::from_secs(40))?;
        if out.code != 0 {
            return Err(format!("Windows could not create the VPN connection: {}", out.text.trim()));
        }
        self.created = true;
        if cancel.load(Ordering::SeqCst) {
            self.disconnect();
            return Err("Cancelled".into());
        }

        log("Dialing…".into());
        let pb = to_wide(&Self::phonebook());
        let mut hras = HRASCONN::default();
        let code = unsafe {
            let mut p: RASDIALPARAMSW = std::mem::zeroed();
            p.dwSize = std::mem::size_of::<RASDIALPARAMSW>() as u32;
            copy_wide(&mut p.szEntryName, RAS_NAME);
            copy_wide(&mut p.szUserName, self.vpn.username.trim());
            copy_wide(&mut p.szPassword, self.vpn.password.expose());
            let rc = RasDialW(None, PCWSTR(pb.as_ptr()), &p, 0, None, &mut hras);
            // Do not keep the password in memory longer than needed.
            p.szPassword.fill(0);
            rc
        };
        if code != 0 {
            self.disconnect();
            return Err(ras_error(code));
        }

        let (_, luid) = Self::find_connection().ok_or("The VPN connected but Windows did not report it.")?;
        match wait_adapter(cancel, Duration::from_secs(20), |a| a.luid == luid) {
            Ok(a) => {
                self.luid = Some(a.luid);
                Ok(info_of(&a))
            }
            Err(e) => {
                self.disconnect();
                Err(e)
            }
        }
    }

    fn healthy(&mut self) -> bool {
        Self::find_connection().is_some() && self.luid.map_or(false, adapter_present)
    }

    fn disconnect(&mut self) {
        if let Some((h, _)) = Self::find_connection() {
            unsafe {
                let _ = RasHangUpW(h);
            }
            let start = Instant::now();
            while Self::find_connection().is_some() && start.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        if self.created {
            let _ = powershell(
                &format!("Remove-VpnConnection -Name {} -AllUserConnection -Force -ErrorAction SilentlyContinue", ps_quote(RAS_NAME)),
                Duration::from_secs(30),
            );
            self.created = false;
        }
        self.luid = None;
    }
}

impl Drop for Ras {
    fn drop(&mut self) {
        self.disconnect();
    }
}

fn ras_error(code: u32) -> String {
    match code {
        691 => "Authentication failed. Check your username and password.".into(),
        720 | 734 | 742 => "The server rejected the connection (protocol or encryption mismatch).".into(),
        789 | 835 => "The IPsec/L2TP negotiation failed. Check the pre-shared key and that the server allows L2TP.".into(),
        809 => "The server did not answer. Check the address and that the VPN ports are not blocked.".into(),
        800 | 868 => "The server address could not be reached.".into(),
        c => format!("Windows could not establish the VPN (error {c})."),
    }
}

// ------------------------------------------------------------------ Proxy via tun2socks

struct ProxyTun {
    paths: Arc<Paths>,
    proxy: ProxySettings,
    source: Option<AdapterInfo>,
    child: Option<Child>,
    luid: Option<u64>,
    files: Vec<PathBuf>,
}

const TUN_NAME: &str = "vifi-proxy";
const TUN_IP: &str = "198.18.0.1";

fn pct_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn yaml_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn proxy_url(p: &ProxySettings) -> String {
    let scheme = match p.protocol {
        ProxyProtocol::Socks5 => "socks5",
        ProxyProtocol::Http => "http",
    };
    let auth = if p.username.is_empty() {
        String::new()
    } else {
        format!("{}:{}@", pct_encode(&p.username), pct_encode(p.password.expose()))
    };
    let host = if p.host.contains(':') { format!("[{}]", p.host.trim()) } else { p.host.trim().to_string() };
    format!("{scheme}://{auth}{host}:{}", p.port.trim())
}

impl ProxyTun {
    fn new(paths: Arc<Paths>, proxy: ProxySettings, source: Option<AdapterInfo>) -> Self {
        ProxyTun { paths, proxy, source, child: None, luid: None, files: Vec::new() }
    }

    fn netsh(args: &[&str]) -> Result<(), String> {
        let o = run("netsh.exe", args, None, Duration::from_secs(20))?;
        if o.code == 0 {
            Ok(())
        } else {
            Err(format!("netsh {}: {}", args.first().copied().unwrap_or(""), o.text.trim()))
        }
    }
}

impl Tunnel for ProxyTun {
    fn connect(&mut self, cancel: &AtomicBool, log: &mut dyn FnMut(String)) -> Result<TunnelInfo, String> {
        let exe = self.paths.engine_dir.join("tun2socks.exe");
        if !exe.exists() || !self.paths.engine_dir.join("wintun.dll").exists() {
            return Err("Proxy mode needs the tun2socks and Wintun components. Reinstall ViFi or put them in the 'engine' folder.".into());
        }
        let source = match self.source.clone().or_else(|| adapters::list().into_iter().find(|a| a.is_internet_source())) {
            Some(s) => s,
            None => return Err("No connected internet source was found.".into()),
        };

        log("Starting the proxy tunnel…".into());
        let yaml = format!(
            "device: tun://{TUN_NAME}\nproxy: {}\ninterface: {}\nloglevel: warn\n",
            yaml_quote(&proxy_url(&self.proxy)),
            yaml_quote(&source.name)
        );
        let cfg = write_private(&self.paths, "vifi-tun2socks.yaml", &yaml)?;
        self.files.push(cfg.clone());

        let mut cmd = Command::new(&exe);
        cmd.arg("-config").arg(&cfg).current_dir(&self.paths.engine_dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        super::hide(&mut cmd);
        self.child = Some(cmd.spawn().map_err(|e| format!("Could not start tun2socks: {e}"))?);

        log("Creating the virtual adapter…".into());
        let adapter = match wait_adapter_any(cancel, Duration::from_secs(20), |a| a.name.eq_ignore_ascii_case(TUN_NAME)) {
            Ok(a) => a,
            Err(e) => {
                self.disconnect();
                return Err(e);
            }
        };
        let setup = || -> Result<(), String> {
            Self::netsh(&["interface", "ipv4", "set", "address", &format!("name={TUN_NAME}"), "source=static", &format!("address={TUN_IP}"), "mask=255.255.255.0", "gateway=none"])?;
            Self::netsh(&["interface", "ipv4", "set", "interface", TUN_NAME, "metric=1"])?;
            Self::netsh(&["interface", "ipv4", "set", "dnsservers", &format!("name={TUN_NAME}"), "source=static", "address=1.1.1.1", "validate=no"])?;
            // Two /1 routes beat the existing default route without deleting it.
            Self::netsh(&["interface", "ipv4", "add", "route", "0.0.0.0/1", TUN_NAME, TUN_IP, "metric=1", "store=active"])?;
            Self::netsh(&["interface", "ipv4", "add", "route", "128.0.0.0/1", TUN_NAME, TUN_IP, "metric=1", "store=active"])?;
            Ok(())
        };
        log("Routing traffic through the proxy…".into());
        if let Err(e) = setup() {
            self.disconnect();
            return Err(e);
        }

        match wait_adapter(cancel, Duration::from_secs(15), |a| a.luid == adapter.luid) {
            Ok(a) => {
                self.luid = Some(a.luid);
                Ok(info_of(&a))
            }
            Err(e) => {
                self.disconnect();
                Err(e)
            }
        }
    }

    fn healthy(&mut self) -> bool {
        let alive = self.child.as_mut().map_or(false, |c| matches!(c.try_wait(), Ok(None)));
        alive && self.luid.map_or(false, adapter_present)
    }

    fn disconnect(&mut self) {
        kill(&mut self.child); // the Wintun adapter and its routes disappear with the process
        for f in self.files.drain(..) {
            wipe(&f);
        }
        self.luid = None;
    }
}

impl Drop for ProxyTun {
    fn drop(&mut self) {
        self.disconnect();
    }
}

/// Like `wait_adapter` but does not require an IPv4 address yet (a fresh Wintun adapter has none).
fn wait_adapter_any(cancel: &AtomicBool, timeout: Duration, pred: impl Fn(&AdapterInfo) -> bool) -> Result<AdapterInfo, String> {
    let start = Instant::now();
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("Cancelled".into());
        }
        if let Some(a) = adapters::list().into_iter().find(|a| pred(a)) {
            return Ok(a);
        }
        if start.elapsed() > timeout {
            return Err("The virtual adapter did not appear. Is the Wintun driver blocked by security software?".into());
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_urls_are_encoded() {
        let mut p = ProxySettings::default();
        p.host = "proxy.example.com".into();
        p.port = "1080".into();
        assert_eq!(proxy_url(&p), "socks5://proxy.example.com:1080");
        p.username = "us er".into();
        p.password = crate::secret::Secret::new("p@ss:w/rd\"");
        p.protocol = ProxyProtocol::Http;
        assert_eq!(proxy_url(&p), "http://us%20er:p%40ss%3Aw%2Frd%22@proxy.example.com:1080");
    }

    #[test]
    fn yaml_strings_are_escaped() {
        assert_eq!(yaml_quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }

    #[test]
    fn wide_copy_truncates_and_terminates() {
        let mut buf = [1u16; 4];
        copy_wide(&mut buf, "abcdef");
        assert_eq!(buf, [97, 98, 99, 0]);
        let mut buf = [0u16; 4];
        copy_wide(&mut buf, "ab");
        assert_eq!(buf, [97, 98, 0, 0]);
    }
}
