//! Native file dialogs and "open folder". On non-Windows development hosts the dialogs fall
//! back to fixed paths so the rest of the app can be exercised.

use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub enum Kind {
    Backup,
    VpnConfig,
}

pub fn save_backup(dir: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let _ = dir;
        rfd::FileDialog::new().set_file_name("vifi-backup.json").add_filter("ViFi backup", &["json"]).save_file()
    }
    #[cfg(not(windows))]
    {
        Some(dir.join("vifi-backup.json"))
    }
}

pub fn open_file(kind: Kind, dir: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let _ = dir;
        let d = rfd::FileDialog::new();
        match kind {
            Kind::Backup => d.add_filter("ViFi backup", &["json"]).pick_file(),
            Kind::VpnConfig => d.add_filter("VPN configuration", &["conf", "ovpn", "txt"]).pick_file(),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = kind;
        Some(dir.join("vifi-backup.json"))
    }
}

pub fn open_folder(path: &Path) {
    let prog = if cfg!(windows) { "explorer.exe" } else { "xdg-open" };
    let _ = std::process::Command::new(prog).arg(path).spawn();
}
