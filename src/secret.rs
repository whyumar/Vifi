//! Secret strings (passwords, keys) and how they are written to disk.
//!
//! * On Windows, secrets in the settings file are protected with DPAPI, so only the same
//!   Windows user on the same PC can read them.
//! * Backups can optionally carry secrets in plain text (the user chooses this explicitly).
//! * Non-Windows builds exist for development only and use reversible hex encoding.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cell::Cell;
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecretMode {
    /// Encrypt with the OS (settings file on disk).
    Protect,
    /// Write as-is (user-approved backups).
    Plain,
    /// Leave empty (backups without secrets).
    Omit,
}

thread_local! {
    static MODE: Cell<SecretMode> = const { Cell::new(SecretMode::Protect) };
}

/// Run `f` with the given serialization mode for [`Secret`] values on this thread.
pub fn with_mode<T>(mode: SecretMode, f: impl FnOnce() -> T) -> T {
    let prev = MODE.with(|m| m.replace(mode));
    let out = f();
    MODE.with(|m| m.set(prev));
    out
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn set(&mut self, s: String) {
        self.0 = s;
    }
    pub fn as_mut_string(&mut self) -> &mut String {
        &mut self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() { "Secret(empty)" } else { "Secret(***)" })
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let out = match MODE.with(|m| m.get()) {
            SecretMode::Omit => String::new(),
            SecretMode::Plain => self.0.clone(),
            SecretMode::Protect => {
                if self.0.is_empty() {
                    String::new()
                } else {
                    protect(&self.0)
                }
            }
        };
        s.serialize_str(&out)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Ok(Secret(reveal(&raw)))
    }
}

const PREFIX_WIN: &str = "dpapi1:";
const PREFIX_DEV: &str = "dev1:";

/// Encode a secret for the settings file.
pub fn protect(plain: &str) -> String {
    #[cfg(windows)]
    {
        match dpapi::protect(plain.as_bytes()) {
            Some(bytes) => format!("{}{}", PREFIX_WIN, hex_encode(&bytes)),
            // Never fall back to writing plain text on a protection failure.
            None => String::new(),
        }
    }
    #[cfg(not(windows))]
    {
        format!("{}{}", PREFIX_DEV, hex_encode(plain.as_bytes()))
    }
}

/// Decode a value from a settings file or backup. Unknown formats are treated as plain text
/// (that is what a backup with secrets contains).
pub fn reveal(stored: &str) -> String {
    if let Some(h) = stored.strip_prefix(PREFIX_WIN) {
        #[cfg(windows)]
        {
            return hex_decode(h)
                .and_then(|b| dpapi::unprotect(&b))
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
        }
        #[cfg(not(windows))]
        {
            let _ = h;
            return String::new();
        }
    }
    if let Some(h) = stored.strip_prefix(PREFIX_DEV) {
        return hex_decode(h).and_then(|b| String::from_utf8(b).ok()).unwrap_or_default();
    }
    stored.to_string()
}

pub fn hex_encode(b: &[u8]) -> String {
    const T: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(T[(x >> 4) as usize] as char);
        s.push(T[(x & 15) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let val = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Some(val(p[0])? << 4 | val(p[1])?))
        .collect()
}

#[cfg(any(windows, vifi_check_win))]
#[allow(dead_code)]
mod dpapi {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows::core::w;

    pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
        unsafe {
            let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
            let mut out = CRYPT_INTEGER_BLOB::default();
            CryptProtectData(&input, w!("ViFi"), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out).ok()?;
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            let _ = LocalFree(HLOCAL(out.pbData as *mut _));
            Some(v)
        }
    }

    pub fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
        unsafe {
            let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
            let mut out = CRYPT_INTEGER_BLOB::default();
            CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out).ok()?;
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            let _ = LocalFree(HLOCAL(out.pbData as *mut _));
            Some(v)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Holder {
        s: Secret,
    }

    #[test]
    fn hex_roundtrip() {
        let b = [0u8, 1, 15, 16, 255];
        assert_eq!(hex_decode(&hex_encode(&b)).unwrap(), b);
        assert!(hex_decode("abc").is_none());
        assert!(hex_decode("zz").is_none());
    }

    #[test]
    fn modes() {
        let h = Holder { s: Secret::new("hunter2") };
        let plain = with_mode(SecretMode::Plain, || serde_json::to_string(&h).unwrap());
        assert!(plain.contains("hunter2"));
        let omit = with_mode(SecretMode::Omit, || serde_json::to_string(&h).unwrap());
        assert!(!omit.contains("hunter2"));
        let prot = with_mode(SecretMode::Protect, || serde_json::to_string(&h).unwrap());
        assert!(!prot.contains("hunter2"), "protected output must not contain the secret: {prot}");
        let back: Holder = serde_json::from_str(&prot).unwrap();
        #[cfg(not(windows))]
        assert_eq!(back.s.expose(), "hunter2");
        let back: Holder = serde_json::from_str(&plain).unwrap();
        assert_eq!(back.s.expose(), "hunter2");
    }

    #[test]
    fn debug_hides_value() {
        assert!(!format!("{:?}", Secret::new("topsecret")).contains("topsecret"));
    }

    #[test]
    fn mode_is_restored() {
        with_mode(SecretMode::Plain, || {
            with_mode(SecretMode::Omit, || {});
            let h = Holder { s: Secret::new("x") };
            assert!(serde_json::to_string(&h).unwrap().contains(":\"x\""));
        });
    }
}
