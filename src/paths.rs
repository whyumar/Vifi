//! Where ViFi keeps its files. A `portable.flag` file next to the executable switches the app
//! to portable mode: everything lives in a `data` folder beside it and nothing is written to
//! the user profile.

use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Paths {
    pub portable: bool,
    /// settings.json and backups.
    pub data_dir: PathBuf,
    /// Helper binaries shipped with the app (tun2socks, wintun, WinDivert).
    pub engine_dir: PathBuf,
    /// Short-lived runtime files (tunnel configs). Locked down to Administrators/SYSTEM.
    pub run_dir: PathBuf,
}

impl Paths {
    pub fn settings_file(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }
}

pub fn detect() -> Paths {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let portable = exe_dir.join("portable.flag").exists();

    let data_dir = if portable {
        exe_dir.join("data")
    } else {
        std::env::var_os("APPDATA")
            .map(|p| PathBuf::from(p).join("ViFi"))
            .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".config").join("vifi")))
            .unwrap_or_else(|| exe_dir.join("data"))
    };

    let run_dir = std::env::var_os("ProgramData")
        .map(|p| PathBuf::from(p).join("ViFi").join("run"))
        .unwrap_or_else(|| std::env::temp_dir().join("vifi-run"));

    Paths { portable, data_dir, engine_dir: exe_dir.join("engine"), run_dir }
}
