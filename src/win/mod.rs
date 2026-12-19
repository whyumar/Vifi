//! Real Windows implementations of the backend traits.
//!
//! This module compiles on Windows, and on other hosts when built with
//! `RUSTFLAGS="--cfg vifi_check_win"` (type-check only) so it can be verified anywhere.
#![allow(dead_code)]

pub mod accounting;
pub mod adapters;
pub mod guard;
pub mod hotspot;
pub mod tunnels;

use crate::backend::*;
use crate::paths::Paths;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

pub fn backends(paths: &Paths) -> Backends {
    let paths = Arc::new(paths.clone());
    Backends {
        net: Box::new(adapters::WinNet),
        tunnels: Box::new(tunnels::WinTunnels::new(paths.clone())),
        guard: Box::new(guard::WfpGuard::new()),
        hotspot: Box::new(hotspot::WinHotspot::new()),
        accounting: Box::new(accounting::WinDivertAccounting::new(paths)),
        ip_probe: Arc::new(public_ip),
    }
}

/// Hide the console window of helper processes.
pub fn hide(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

pub struct Output {
    pub code: i32,
    pub text: String,
}

/// Run a program, optionally feeding stdin, and wait for it (with a timeout).
pub fn run(program: &str, args: &[&str], stdin: Option<&str>, timeout: Duration) -> Result<Output, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    hide(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("Could not start {program}: {e}"))?;
    if let (Some(input), Some(mut si)) = (stdin, child.stdin.take()) {
        let _ = si.write_all(input.as_bytes());
    }
    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let out_t = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(o) = so.as_mut() {
            let _ = o.read_to_end(&mut s);
        }
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(o) = se.as_mut() {
            let _ = o.read_to_end(&mut s);
        }
        s
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} timed out"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(40)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let mut text = String::from_utf8_lossy(&out_t.join().unwrap_or_default()).into_owned();
    text.push_str(&String::from_utf8_lossy(&err_t.join().unwrap_or_default()));
    Ok(Output { code: status.code().unwrap_or(-1), text })
}

/// Run a PowerShell script that is passed on stdin, so secrets never appear on a command line.
pub fn powershell(script: &str, timeout: Duration) -> Result<Output, String> {
    let full = format!("$ErrorActionPreference='Stop'\n{script}\n");
    run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"],
        Some(&full),
        timeout,
    )
}

/// Quote a value as a PowerShell single-quoted string literal.
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Create the run directory and restrict it to SYSTEM and Administrators.
pub fn secure_run_dir(dir: &std::path::Path) -> Result<(), String> {
    static ONCE: Once = Once::new();
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut res = Ok(());
    ONCE.call_once(|| {
        let d = dir.to_string_lossy().to_string();
        res = run(
            "icacls.exe",
            &[&d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
            None,
            Duration::from_secs(15),
        )
        .and_then(|o| if o.code == 0 { Ok(()) } else { Err(format!("Could not secure {}: {}", d, o.text.trim())) });
    });
    res
}

pub fn program_files() -> std::path::PathBuf {
    std::env::var_os("ProgramFiles").map(Into::into).unwrap_or_else(|| "C:\\Program Files".into())
}

/// The address the internet sees for the current default route.
fn public_ip() -> Option<String> {
    let addr = "api.ipify.org:80".to_socket_addrs().ok()?.next()?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(6)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(6))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(6))).ok()?;
    s.write_all(b"GET / HTTP/1.0\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n").ok()?;
    let mut buf = String::new();
    s.read_to_string(&mut buf).ok()?;
    let body = buf.split("\r\n\r\n").nth(1)?.trim();
    body.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
}

thread_local! {
    static COM_READY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make sure COM/WinRT is usable on the current thread (multithreaded apartment).
pub fn ensure_com() {
    use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
    COM_READY.with(|c| {
        if !c.get() {
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            }
            c.set(true);
        }
    });
}

pub fn parse_guid(s: &str) -> Option<windows::core::GUID> {
    let hex: String = s.trim().trim_matches(|c| c == '{' || c == '}').chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    u128::from_str_radix(&hex, 16).ok().map(windows::core::GUID::from_u128)
}

pub fn guid_string(g: &windows::core::GUID) -> String {
    format!("{{{:?}}}", g).to_uppercase()
}

/// Normalise a MAC address to `aa:bb:cc:dd:ee:ff` whatever separator Windows used.
pub fn format_mac_str(s: &str) -> String {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_lowercase();
    if hex.len() != 12 {
        return String::new();
    }
    hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_normalisation() {
        assert_eq!(format_mac_str("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(format_mac_str("aabbccddeeff"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(format_mac_str("nonsense"), "");
    }

    #[test]
    fn powershell_quoting_escapes_quotes() {
        assert_eq!(ps_quote("a'b"), "'a''b'");
        assert_eq!(ps_quote("x; rm"), "'x; rm'");
    }

    #[test]
    fn guid_roundtrip() {
        let g = parse_guid("{6F1C5A3E-8D2B-4E7A-9C41-5B7D3A2F1E01}").unwrap();
        assert_eq!(guid_string(&g), "{6F1C5A3E-8D2B-4E7A-9C41-5B7D3A2F1E01}");
        assert!(parse_guid("nope").is_none());
    }
}
