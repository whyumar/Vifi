//! Optional per-device traffic counters using WinDivert in *sniff* mode.
//!
//! WinDivert copies packets that Windows forwards for the hotspot; nothing is diverted,
//! delayed or modified, so this can never open or close a path. If `WinDivert.dll` is not
//! next to the app the counters are simply unavailable.

use crate::backend::Accounting;
use crate::paths::Paths;
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CString};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{BOOL, HANDLE, HMODULE};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

type OpenFn = unsafe extern "system" fn(*const c_char, i32, i16, u64) -> HANDLE;
type RecvFn = unsafe extern "system" fn(HANDLE, *mut c_void, u32, *mut u32, *mut c_void) -> BOOL;
type CloseFn = unsafe extern "system" fn(HANDLE) -> BOOL;

const LAYER_NETWORK_FORWARD: i32 = 1;
const FLAG_SNIFF: u64 = 0x1;
const FLAG_RECV_ONLY: u64 = 0x4;

pub struct WinDivertAccounting {
    paths: Arc<Paths>,
    counts: Arc<Mutex<HashMap<Ipv4Addr, (u64, u64)>>>,
    stop: Arc<AtomicBool>,
    handle: Option<(isize, CloseFn)>,
    thread: Option<JoinHandle<()>>,
}

impl WinDivertAccounting {
    pub fn new(paths: Arc<Paths>) -> Self {
        WinDivertAccounting {
            paths,
            counts: Arc::new(Mutex::new(HashMap::new())),
            stop: Arc::new(AtomicBool::new(false)),
            handle: None,
            thread: None,
        }
    }
}

/// Source and destination of an IPv4 packet plus its length.
pub fn parse_ipv4(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u64)> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as u64;
    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    Some((src, dst, total.max(pkt.len().min(20) as u64)))
}

impl Accounting for WinDivertAccounting {
    fn start(&mut self) -> bool {
        if self.thread.is_some() {
            return true;
        }
        let dll = self.paths.engine_dir.join("WinDivert.dll");
        if !dll.exists() {
            return false;
        }
        unsafe {
            let wide: Vec<u16> = dll.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
            let Ok(module) = LoadLibraryW(PCWSTR(wide.as_ptr())) else { return false };
            let sym = |m: HMODULE, name: &[u8]| GetProcAddress(m, windows::core::PCSTR(name.as_ptr()));
            let (Some(open), Some(recv), Some(close)) =
                (sym(module, b"WinDivertOpen\0"), sym(module, b"WinDivertRecv\0"), sym(module, b"WinDivertClose\0"))
            else {
                return false;
            };
            let open: OpenFn = std::mem::transmute(open);
            let recv: RecvFn = std::mem::transmute(recv);
            let close: CloseFn = std::mem::transmute(close);

            let filter = CString::new("ip").unwrap();
            let h = open(filter.as_ptr(), LAYER_NETWORK_FORWARD, 0, FLAG_SNIFF | FLAG_RECV_ONLY);
            if h.is_invalid() {
                return false;
            }
            self.stop.store(false, Ordering::SeqCst);
            self.handle = Some((h.0 as isize, close));
            let counts = self.counts.clone();
            let stop = self.stop.clone();
            let hv = h.0 as isize;
            self.thread = std::thread::Builder::new()
                .name("vifi-accounting".into())
                .spawn(move || {
                    let h = HANDLE(hv as *mut c_void);
                    let mut buf = vec![0u8; 65535];
                    let mut addr = [0u8; 128]; // WINDIVERT_ADDRESS is 80 bytes
                    while !stop.load(Ordering::Relaxed) {
                        let mut len = 0u32;
                        let ok = recv(h, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut len, addr.as_mut_ptr() as *mut c_void);
                        if !ok.as_bool() {
                            break; // handle closed (or fatal error)
                        }
                        if let Some((src, dst, n)) = parse_ipv4(&buf[..len as usize]) {
                            if let Ok(mut m) = counts.lock() {
                                if m.len() > 4096 {
                                    m.clear();
                                }
                                m.entry(src).or_insert((0, 0)).1 += n; // sent by `src`
                                m.entry(dst).or_insert((0, 0)).0 += n; // sent to `dst`
                            }
                        }
                    }
                })
                .ok();
        }
        self.thread.is_some()
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some((h, close)) = self.handle.take() {
            unsafe {
                close(HANDLE(h as *mut c_void));
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Ok(mut m) = self.counts.lock() {
            m.clear();
        }
    }

    fn snapshot(&mut self) -> HashMap<Ipv4Addr, (u64, u64)> {
        self.counts.lock().map(|m| m.clone()).unwrap_or_default()
    }
}

impl Drop for WinDivertAccounting {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_headers() {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2] = 0;
        p[3] = 40;
        p[12..16].copy_from_slice(&[192, 168, 137, 5]);
        p[16..20].copy_from_slice(&[8, 8, 8, 8]);
        let (s, d, n) = parse_ipv4(&p).unwrap();
        assert_eq!(s, Ipv4Addr::new(192, 168, 137, 5));
        assert_eq!(d, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(n, 40);
        assert!(parse_ipv4(&p[..10]).is_none());
        p[0] = 0x60;
        assert!(parse_ipv4(&p).is_none());
    }
}
