//! Settings, the three profiles, validation, persistence, backup and restore.

use crate::secret::{with_mode, Secret, SecretMode};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

pub const PROFILE_COUNT: usize = 3;
pub const SETTINGS_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LinkKind {
    #[default]
    Vpn,
    Proxy,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum VpnProtocol {
    #[default]
    WireGuard,
    OpenVpn,
    Ikev2,
    Sstp,
    L2tp,
}

impl VpnProtocol {
    pub const ALL: [VpnProtocol; 5] =
        [VpnProtocol::WireGuard, VpnProtocol::OpenVpn, VpnProtocol::Ikev2, VpnProtocol::Sstp, VpnProtocol::L2tp];

    pub fn label(self) -> &'static str {
        match self {
            VpnProtocol::WireGuard => "WireGuard",
            VpnProtocol::OpenVpn => "OpenVPN",
            VpnProtocol::Ikev2 => "IKEv2 (Windows built-in)",
            VpnProtocol::Sstp => "SSTP (Windows built-in)",
            VpnProtocol::L2tp => "L2TP/IPsec (Windows built-in)",
        }
    }

    /// Uses a pasted/loaded config file.
    pub fn is_file_based(self) -> bool {
        matches!(self, VpnProtocol::WireGuard | VpnProtocol::OpenVpn)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ProxyProtocol {
    #[default]
    Socks5,
    Http,
}

impl ProxyProtocol {
    pub const ALL: [ProxyProtocol; 2] = [ProxyProtocol::Socks5, ProxyProtocol::Http];
    pub fn label(self) -> &'static str {
        match self {
            ProxyProtocol::Socks5 => "SOCKS5",
            ProxyProtocol::Http => "HTTP (CONNECT)",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Band {
    #[default]
    Auto,
    Ghz24,
    Ghz5,
}

impl Band {
    pub const ALL: [Band; 3] = [Band::Auto, Band::Ghz24, Band::Ghz5];
    pub fn label(self) -> &'static str {
        match self {
            Band::Auto => "Auto",
            Band::Ghz24 => "2.4 GHz",
            Band::Ghz5 => "5 GHz",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
#[serde(default)]
pub struct VpnSettings {
    pub protocol: VpnProtocol,
    /// Server address for the Windows built-in protocols.
    pub server: String,
    pub username: String,
    pub password: Secret,
    /// Pre-shared key (L2TP/IPsec).
    pub psk: Secret,
    /// Contents of the WireGuard `.conf` or OpenVPN `.ovpn` file (contains private keys).
    pub config: Secret,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct ProxySettings {
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: String,
    pub username: String,
    pub password: Secret,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            protocol: ProxyProtocol::Socks5,
            host: String::new(),
            port: "1080".into(),
            username: String::new(),
            password: Secret::default(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
#[serde(default)]
pub struct Profile {
    pub name: String,
    pub kind: LinkKind,
    pub vpn: VpnSettings,
    pub proxy: ProxySettings,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub enum OutputChoice {
    /// Let Windows pick the Wi-Fi radio.
    #[default]
    Auto,
    /// A specific Wi-Fi adapter (GUID).
    Adapter(String),
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct HotspotSettings {
    pub ssid: String,
    pub password: Secret,
    pub band: Band,
}

impl Default for HotspotSettings {
    fn default() -> Self {
        Self { ssid: String::new(), password: Secret::default(), band: Band::Auto }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Options {
    /// Reconnect the tunnel automatically. Traffic stays blocked until it is back.
    pub auto_reconnect: bool,
    /// Count data per device (needs the optional WinDivert component).
    pub client_counters: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { auto_reconnect: true, client_counters: true }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Settings {
    pub version: u32,
    pub theme: Theme,
    pub active_profile: usize,
    pub profiles: Vec<Profile>,
    /// GUID of the adapter that carries the internet to the tunnel (None = automatic).
    pub source: Option<String>,
    pub output: OutputChoice,
    pub hotspot: HotspotSettings,
    pub options: Options,
}

impl Default for Settings {
    fn default() -> Self {
        let mut s = Settings {
            version: SETTINGS_VERSION,
            theme: Theme::System,
            active_profile: 0,
            profiles: Vec::new(),
            source: None,
            output: OutputChoice::Auto,
            hotspot: HotspotSettings {
                ssid: format!("ViFi-{}", random_string(4, HEX)),
                password: Secret::new(random_string(14, PASSWORD_CHARS)),
                band: Band::Auto,
            },
            options: Options::default(),
        };
        s.sanitize();
        s
    }
}

const HEX: &[u8] = b"0123456789ABCDEF";
const PASSWORD_CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Random string from the OS random source (rejection sampling, no modulo bias).
pub fn random_string(len: usize, alphabet: &[u8]) -> String {
    let limit = 256 - (256 % alphabet.len());
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 32];
    while out.len() < len {
        if getrandom::getrandom(&mut buf).is_err() {
            // Without an OS random source we refuse to invent a "random" password.
            return String::new();
        }
        for &b in buf.iter() {
            if (b as usize) < limit && out.len() < len {
                out.push(alphabet[b as usize % alphabet.len()] as char);
            }
        }
    }
    out
}

pub fn generate_password() -> String {
    random_string(14, PASSWORD_CHARS)
}

impl Settings {
    /// Make a loaded/imported value safe to use.
    pub fn sanitize(&mut self) {
        self.version = SETTINGS_VERSION;
        self.profiles.truncate(PROFILE_COUNT);
        while self.profiles.len() < PROFILE_COUNT {
            let n = self.profiles.len() + 1;
            self.profiles.push(Profile { name: format!("Profile {n}"), ..Profile::default() });
        }
        for (i, p) in self.profiles.iter_mut().enumerate() {
            if p.name.trim().is_empty() {
                p.name = format!("Profile {}", i + 1);
            }
            p.name = p.name.chars().filter(|c| !c.is_control()).take(24).collect();
        }
        if self.active_profile >= PROFILE_COUNT {
            self.active_profile = 0;
        }
    }

    pub fn profile(&self) -> &Profile {
        &self.profiles[self.active_profile.min(PROFILE_COUNT - 1)]
    }

    pub fn profile_mut(&mut self) -> &mut Profile {
        let i = self.active_profile.min(PROFILE_COUNT - 1);
        &mut self.profiles[i]
    }

    /// Reset everything (profiles, hotspot, theme) to a fresh first-run state.
    pub fn restore_defaults(&mut self) {
        *self = Settings::default();
    }
}

// ---------------------------------------------------------------- persistence

pub fn load(path: &Path) -> (Settings, Option<String>) {
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<Settings>(&text) {
            Ok(mut s) => {
                s.sanitize();
                (s, None)
            }
            Err(e) => {
                // Keep the unreadable file so nothing is lost, then start fresh.
                let backup = path.with_extension(format!("corrupt-{}.json", unix_time()));
                let _ = fs::copy(path, &backup);
                (Settings::default(), Some(format!("Settings file was unreadable ({e}); started with defaults.")))
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Settings::default(), None),
        Err(e) => (Settings::default(), Some(format!("Could not read settings: {e}"))),
    }
}

pub fn save(path: &Path, s: &Settings) -> Result<(), String> {
    let text = with_mode(SecretMode::Protect, || serde_json::to_string_pretty(s)).map_err(|e| e.to_string())?;
    write_atomic(path, text.as_bytes())
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------- backup / restore

/// Serialize everything for a backup file.
pub fn export_backup(s: &Settings, include_secrets: bool) -> Result<String, String> {
    let mode = if include_secrets { SecretMode::Plain } else { SecretMode::Omit };
    with_mode(mode, || serde_json::to_string_pretty(s)).map_err(|e| e.to_string())
}

/// Parse a backup. When the backup has no secrets, `keep_secrets_from` fills them in from the
/// current settings wherever the backup left them empty (so restoring never wipes passwords
/// by accident).
pub fn import_backup(text: &str, keep_secrets_from: Option<&Settings>) -> Result<Settings, String> {
    let mut s: Settings = serde_json::from_str(text).map_err(|e| format!("Not a valid ViFi backup: {e}"))?;
    if s.version > SETTINGS_VERSION {
        return Err("This backup was made by a newer version of ViFi.".into());
    }
    s.sanitize();
    if let Some(cur) = keep_secrets_from {
        if s.hotspot.password.is_empty() {
            s.hotspot.password = cur.hotspot.password.clone();
        }
        for (new, old) in s.profiles.iter_mut().zip(cur.profiles.iter()) {
            fill(&mut new.vpn.password, &old.vpn.password);
            fill(&mut new.vpn.psk, &old.vpn.psk);
            fill(&mut new.vpn.config, &old.vpn.config);
            fill(&mut new.proxy.password, &old.proxy.password);
        }
    }
    Ok(s)
}

fn fill(dst: &mut Secret, src: &Secret) {
    if dst.is_empty() {
        *dst = src.clone();
    }
}

// ---------------------------------------------------------------- validation

pub fn validate_hotspot(h: &HotspotSettings) -> Result<(), String> {
    let ssid = h.ssid.as_str();
    if ssid.is_empty() || ssid.len() > 32 {
        return Err("Hotspot name must be 1–32 characters.".into());
    }
    if ssid.chars().any(|c| c.is_control()) {
        return Err("Hotspot name contains invalid characters.".into());
    }
    let pw = h.password.expose();
    if pw.len() < 8 || pw.len() > 63 {
        return Err("Hotspot password must be 8–63 characters.".into());
    }
    if !pw.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err("Hotspot password may only contain standard keyboard characters.".into());
    }
    Ok(())
}

/// Host names and IP literals only. This value ends up in commands, so it is strictly
/// allow-listed.
pub fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub fn parse_port(s: &str) -> Option<u16> {
    s.trim().parse::<u16>().ok().filter(|p| *p != 0)
}

pub fn validate_profile(p: &Profile) -> Result<(), String> {
    match p.kind {
        LinkKind::Vpn => {
            let v = &p.vpn;
            match v.protocol {
                VpnProtocol::WireGuard => validate_wireguard(v.config.expose()).map(|_| ()),
                VpnProtocol::OpenVpn => validate_openvpn(v.config.expose()),
                VpnProtocol::Ikev2 | VpnProtocol::Sstp | VpnProtocol::L2tp => {
                    if !valid_host(v.server.trim()) {
                        return Err("Enter a valid server address.".into());
                    }
                    if v.username.trim().is_empty() || v.password.is_empty() {
                        return Err("Username and password are required.".into());
                    }
                    if v.protocol == VpnProtocol::L2tp && v.psk.is_empty() {
                        return Err("L2TP/IPsec needs a pre-shared key.".into());
                    }
                    if v.username.chars().any(|c| c.is_control()) {
                        return Err("Username contains invalid characters.".into());
                    }
                    Ok(())
                }
            }
        }
        LinkKind::Proxy => {
            let x = &p.proxy;
            if !valid_host(x.host.trim()) {
                return Err("Enter a valid proxy address.".into());
            }
            if parse_port(&x.port).is_none() {
                return Err("Port must be a number from 1 to 65535.".into());
            }
            if x.username.is_empty() != x.password.is_empty() {
                return Err("Fill in both username and password, or leave both empty.".into());
            }
            Ok(())
        }
    }
}

/// Minimal INI reader for WireGuard configs: `(section, [(key, value)])`.
pub fn parse_ini(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            out.push((line[1..line.len() - 1].trim().to_ascii_lowercase(), Vec::new()));
        } else if let (Some((k, v)), Some(last)) = (line.split_once('='), out.last_mut()) {
            last.1.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
pub struct WgInfo {
    pub endpoints: Vec<String>,
}

pub fn validate_wireguard(conf: &str) -> Result<WgInfo, String> {
    if conf.trim().is_empty() {
        return Err("Paste or load your WireGuard configuration.".into());
    }
    let ini = parse_ini(conf);
    let get = |sec: &str, key: &str| -> Vec<String> {
        ini.iter()
            .filter(|(s, _)| s == sec)
            .flat_map(|(_, kv)| kv.iter().filter(|(k, _)| k == key).map(|(_, v)| v.clone()))
            .collect()
    };
    if ini.iter().filter(|(s, _)| s == "interface").count() != 1 {
        return Err("The config needs exactly one [Interface] section.".into());
    }
    for bad in ["preup", "postup", "predown", "postdown"] {
        if !get("interface", bad).is_empty() {
            return Err("Configs with PreUp/PostUp/PreDown/PostDown scripts are refused for safety.".into());
        }
    }
    if get("interface", "privatekey").first().map_or(true, |k| k.len() != 44) {
        return Err("The config has no valid PrivateKey.".into());
    }
    if get("interface", "address").is_empty() {
        return Err("The config has no Address.".into());
    }
    if let Some(t) = get("interface", "table").first() {
        if t.eq_ignore_ascii_case("off") {
            return Err("'Table = off' would stop routing through the tunnel and is not supported.".into());
        }
    }
    let peers = ini.iter().filter(|(s, _)| s == "peer").count();
    if peers == 0 {
        return Err("The config needs at least one [Peer].".into());
    }
    let endpoints = get("peer", "endpoint");
    if endpoints.is_empty() || get("peer", "publickey").len() < peers {
        return Err("Every [Peer] needs a PublicKey and an Endpoint.".into());
    }
    let allowed: Vec<String> = get("peer", "allowedips")
        .iter()
        .flat_map(|v| v.split(',').map(|x| x.trim().to_string()).collect::<Vec<_>>())
        .collect();
    if !allowed.iter().any(|a| a == "0.0.0.0/0") {
        return Err("AllowedIPs must include 0.0.0.0/0 so that all traffic goes through the tunnel.".into());
    }
    Ok(WgInfo { endpoints })
}

pub fn validate_openvpn(conf: &str) -> Result<(), String> {
    if conf.trim().is_empty() {
        return Err("Paste or load your OpenVPN configuration.".into());
    }
    const FORBIDDEN: &[&str] = &[
        "up",
        "down",
        "route-up",
        "route-pre-down",
        "ipchange",
        "tls-verify",
        "auth-user-pass-verify",
        "client-connect",
        "client-disconnect",
        "learn-address",
        "plugin",
        "management",
        "dh-pem-hook",
    ];
    let mut in_block = false;
    let mut has_remote = false;
    for raw in conf.lines() {
        let line = raw.trim();
        if line.starts_with("</") {
            in_block = false;
            continue;
        }
        if line.starts_with('<') {
            in_block = true;
            continue;
        }
        if in_block || line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut it = line.split_whitespace();
        let key = it.next().unwrap_or("").to_ascii_lowercase();
        if FORBIDDEN.contains(&key.as_str()) {
            return Err(format!("OpenVPN option '{key}' runs programs and is refused for safety."));
        }
        if key == "script-security" && it.next().map_or(false, |v| v != "0" && v != "1") {
            return Err("'script-security 2' or higher is refused for safety.".into());
        }
        if key == "remote" {
            has_remote = true;
        }
    }
    if !has_remote {
        return Err("The OpenVPN config has no 'remote' line.".into());
    }
    Ok(())
}

/// Parse "a.b.c.d" for tests and helpers that need an `Ipv4Addr` from user text.
pub fn parse_ipv4(s: &str) -> Option<Ipv4Addr> {
    s.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WG: &str = "[Interface]\nPrivateKey = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n";

    #[test]
    fn default_settings_are_valid() {
        let s = Settings::default();
        assert_eq!(s.profiles.len(), PROFILE_COUNT);
        assert!(validate_hotspot(&s.hotspot).is_ok(), "{:?}", s.hotspot);
        assert!(s.hotspot.ssid.starts_with("ViFi-"));
    }

    #[test]
    fn password_generation_uses_whole_alphabet_length() {
        let p = generate_password();
        assert_eq!(p.len(), 14);
        assert!(p.bytes().all(|b| PASSWORD_CHARS.contains(&b)));
    }

    #[test]
    fn hotspot_validation() {
        let mut h = HotspotSettings { ssid: "Home".into(), password: Secret::new("12345678"), band: Band::Auto };
        assert!(validate_hotspot(&h).is_ok());
        h.password = Secret::new("short");
        assert!(validate_hotspot(&h).is_err());
        h.password = Secret::new("ünïcödé-pass");
        assert!(validate_hotspot(&h).is_err());
        h.password = Secret::new("12345678");
        h.ssid = "x".repeat(33);
        assert!(validate_hotspot(&h).is_err());
        h.ssid = String::new();
        assert!(validate_hotspot(&h).is_err());
    }

    #[test]
    fn host_validation_blocks_shell_metacharacters() {
        assert!(valid_host("vpn.example.com"));
        assert!(valid_host("1.2.3.4"));
        assert!(valid_host("::1"));
        for bad in ["", "a b", "a;b", "a'b", "a\"b", "a$(x)", "-a.com", "a..com", "a|b", "a&b", "a`b"] {
            assert!(!valid_host(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn ports() {
        assert_eq!(parse_port("1080"), Some(1080));
        assert_eq!(parse_port("0"), None);
        assert_eq!(parse_port("70000"), None);
        assert_eq!(parse_port("x"), None);
    }

    #[test]
    fn wireguard_accepts_good_and_rejects_unsafe() {
        let info = validate_wireguard(WG).unwrap();
        assert_eq!(info.endpoints, vec!["vpn.example.com:51820"]);
        let with_script = WG.replace("DNS = 1.1.1.1", "PostUp = calc.exe");
        assert!(validate_wireguard(&with_script).is_err());
        let split = WG.replace("0.0.0.0/0, ::/0", "10.0.0.0/8");
        assert!(validate_wireguard(&split).unwrap_err().contains("0.0.0.0/0"));
        let table_off = WG.replace("DNS = 1.1.1.1", "Table = off");
        assert!(validate_wireguard(&table_off).is_err());
        assert!(validate_wireguard("").is_err());
        assert!(validate_wireguard("[Interface]\n").is_err());
    }

    #[test]
    fn openvpn_refuses_script_hooks() {
        assert!(validate_openvpn("client\nremote vpn.example.com 1194\n").is_ok());
        assert!(validate_openvpn("client\nremote x 1194\nup evil.bat\n").is_err());
        assert!(validate_openvpn("client\nremote x 1194\nscript-security 2\n").is_err());
        assert!(validate_openvpn("client\nremote x 1194\nscript-security 1\n").is_ok());
        assert!(validate_openvpn("client\nremote x 1194\nplugin foo.dll\n").is_err());
        assert!(validate_openvpn("client\n").is_err());
        // Inline certificate blocks are not parsed as options.
        assert!(validate_openvpn("client\nremote x 1194\n<ca>\nup\n</ca>\n").is_ok());
    }

    #[test]
    fn profile_validation() {
        let mut p = Profile::default();
        p.kind = LinkKind::Proxy;
        assert!(validate_profile(&p).is_err());
        p.proxy.host = "proxy.example.com".into();
        assert!(validate_profile(&p).is_ok());
        p.proxy.username = "bob".into();
        assert!(validate_profile(&p).is_err());
        p.proxy.password = Secret::new("pw");
        assert!(validate_profile(&p).is_ok());
        p.proxy.port = "99999".into();
        assert!(validate_profile(&p).is_err());

        let mut v = Profile::default();
        v.vpn.protocol = VpnProtocol::L2tp;
        v.vpn.server = "vpn.example.com".into();
        v.vpn.username = "u".into();
        v.vpn.password = Secret::new("p");
        assert!(validate_profile(&v).is_err());
        v.vpn.psk = Secret::new("k");
        assert!(validate_profile(&v).is_ok());
    }

    #[test]
    fn sanitize_repairs_bad_input() {
        let mut s = Settings { profiles: vec![Profile::default(); 7], active_profile: 99, ..Settings::default() };
        s.sanitize();
        assert_eq!(s.profiles.len(), PROFILE_COUNT);
        assert_eq!(s.active_profile, 0);
        assert!(s.profiles.iter().all(|p| !p.name.is_empty()));
    }

    #[test]
    fn save_and_load_roundtrip_keeps_everything() {
        let dir = std::env::temp_dir().join(format!("vifi-test-{}", random_string(8, HEX)));
        let path = dir.join("settings.json");
        let mut s = Settings::default();
        s.theme = Theme::Dark;
        s.active_profile = 2;
        s.profiles[1].kind = LinkKind::Proxy;
        s.profiles[1].proxy.host = "p.example.com".into();
        s.profiles[1].proxy.password = Secret::new("proxy-pass");
        s.hotspot.band = Band::Ghz5;
        save(&path, &s).unwrap();
        let on_disk = fs::read_to_string(&path).unwrap();
        assert!(!on_disk.contains("proxy-pass"), "secrets must not be stored in plain text");
        let (back, warn) = load(&path);
        assert!(warn.is_none());
        assert_eq!(back, s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_file_is_kept_and_defaults_used() {
        let dir = std::env::temp_dir().join(format!("vifi-test-{}", random_string(8, HEX)));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        fs::write(&path, "{ not json").unwrap();
        let (s, warn) = load(&path);
        assert!(warn.is_some());
        assert_eq!(s.profiles.len(), PROFILE_COUNT);
        let kept = fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).any(|e| {
            e.file_name().to_string_lossy().contains("corrupt")
        });
        assert!(kept, "the unreadable file must be preserved");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_without_secrets_never_wipes_existing_ones() {
        let mut s = Settings::default();
        s.profiles[0].proxy.password = Secret::new("keep-me");
        let text = export_backup(&s, false).unwrap();
        assert!(!text.contains("keep-me"));
        assert!(!text.contains(s.hotspot.password.expose()));
        let restored = import_backup(&text, Some(&s)).unwrap();
        assert_eq!(restored.profiles[0].proxy.password.expose(), "keep-me");
        assert_eq!(restored.hotspot.password, s.hotspot.password);
    }

    #[test]
    fn backup_with_secrets_roundtrips() {
        let mut s = Settings::default();
        s.profiles[2].vpn.config = Secret::new(WG);
        let text = export_backup(&s, true).unwrap();
        assert!(text.contains("vpn.example.com"));
        let restored = import_backup(&text, None).unwrap();
        assert_eq!(restored, s);
    }

    #[test]
    fn import_rejects_garbage_and_future_versions() {
        assert!(import_backup("hello", None).is_err());
        assert!(import_backup("{\"version\": 99}", None).is_err());
    }
}
