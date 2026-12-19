//! ViFi: a Windows hotspot whose internet can only ever come through your VPN or proxy.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod backend;
mod config;
mod dialogs;
mod engine;
mod fake;
mod model;
mod paths;
mod secret;
mod theme;
#[cfg(any(windows, vifi_check_win))]
mod win;

use eframe::egui;

fn main() -> eframe::Result<()> {
    // Used by the uninstaller so removing ViFi never leaves hotspot traffic blocked.
    if std::env::args().any(|a| a == "--remove-protection") {
        std::process::exit(match backend::remove_protection() {
            Ok(()) => 0,
            Err(_) => 1,
        });
    }
    let paths = paths::detect();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("ViFi")
            .with_inner_size([470.0, 800.0])
            .with_min_inner_size([420.0, 620.0]),
        ..Default::default()
    };
    eframe::run_native(
        "ViFi",
        options,
        Box::new(move |cc| {
            let be = backend::system_backends(&paths);
            Ok(Box::new(Shell { app: app::App::new(&cc.egui_ctx, paths, be) }))
        }),
    )
}

struct Shell {
    app: app::App,
}

impl eframe::App for Shell {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.app.draw(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.app.shutdown();
    }
}
