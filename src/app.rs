//! The three-tab interface: Home, Clients, Settings.

use crate::backend::Backends;
use crate::config::{self, *};
use crate::dialogs::{self, Kind};
use crate::engine::{self, Command, EngineHandle, HotspotPlan};
use crate::model::*;
use crate::paths::Paths;
use crate::theme::{self, ACCENT, BAD, GOOD, WARN};
use eframe::egui::{self, Align, Align2, Color32, Frame, Layout, Margin, RichText, Rounding, ScrollArea, Stroke, Vec2};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Clients,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Confirm {
    RestoreDefaults,
    StopHotspot,
}

pub struct App {
    paths: Paths,
    settings: Settings,
    saved: Settings,
    dirty_since: Option<Instant>,
    engine: EngineHandle,
    snap: Snapshot,
    tab: Tab,
    show_hotspot_pw: bool,
    backup_with_secrets: bool,
    confirm: Option<Confirm>,
    toast: Option<(String, Instant, bool)>,
    show_log: bool,
    config_error_shown: Option<String>,
}

impl App {
    pub fn new(ctx: &egui::Context, paths: Paths, be: Backends) -> Self {
        theme::install(ctx);
        let (settings, warn) = config::load(&paths.settings_file());
        let repaint_ctx = ctx.clone();
        let engine = engine::spawn(be, settings.options.clone(), Arc::new(move || repaint_ctx.request_repaint()));
        let mut app = App {
            paths,
            saved: settings.clone(),
            settings,
            dirty_since: None,
            engine,
            snap: Snapshot::default(),
            tab: Tab::Home,
            show_hotspot_pw: false,
            backup_with_secrets: false,
            confirm: None,
            toast: None,
            show_log: false,
            config_error_shown: None,
        };
        app.apply_theme(ctx);
        if let Some(w) = warn {
            app.toast(w, true);
        }
        app
    }

    fn toast(&mut self, msg: impl Into<String>, bad: bool) {
        self.toast = Some((msg.into(), Instant::now() + Duration::from_secs(5), bad));
    }

    fn apply_theme(&self, ctx: &egui::Context) {
        ctx.set_theme(match self.settings.theme {
            Theme::System => egui::ThemePreference::System,
            Theme::Light => egui::ThemePreference::Light,
            Theme::Dark => egui::ThemePreference::Dark,
        });
    }

    fn persist(&mut self) {
        match config::save(&self.paths.settings_file(), &self.settings) {
            Ok(()) => self.saved = self.settings.clone(),
            Err(e) => {
                self.saved = self.settings.clone(); // do not retry every frame
                self.toast(format!("Could not save settings: {e}"), true);
            }
        }
        self.dirty_since = None;
    }

    fn autosave(&mut self) {
        if self.settings != self.saved {
            let since = *self.dirty_since.get_or_insert_with(Instant::now);
            if since.elapsed() > Duration::from_millis(600) {
                self.persist();
            }
        } else {
            self.dirty_since = None;
        }
    }

    pub fn shutdown(&mut self) {
        self.persist();
        self.engine.shutdown();
    }

    fn busy_link(&self) -> bool {
        matches!(self.snap.link, LinkState::Connecting(_) | LinkState::Reconnecting(_))
    }

    fn hotspot_active(&self) -> bool {
        matches!(self.snap.hotspot, HotspotState::Starting | HotspotState::Running | HotspotState::Blocked(_))
    }

    // ---------------------------------------------------------------- frame

    pub fn draw(&mut self, ctx: &egui::Context) {
        self.snap = self.engine.snapshot();
        let p = theme::pal(ctx.style().visuals.dark_mode);

        egui::TopBottomPanel::top("top")
            .frame(Frame::none().fill(p.bg).inner_margin(Margin { left: 16.0, right: 16.0, top: 14.0, bottom: 6.0 }))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("ViFi").size(22.0).strong().color(ACCENT));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| self.status_chip(ui));
                });
                ui.add_space(4.0);
                let mut tab = self.tab;
                theme::segmented(ui, &mut tab, &[(Tab::Home, "Home"), (Tab::Clients, "Clients"), (Tab::Settings, "Settings")]);
                self.tab = tab;
            });

        egui::CentralPanel::default().frame(Frame::none().fill(p.bg).inner_margin(Margin::symmetric(16.0, 6.0))).show(ctx, |ui| {
            ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.add_space(4.0);
                match self.tab {
                    Tab::Home => self.home(ui),
                    Tab::Clients => self.clients(ui),
                    Tab::Settings => self.settings_tab(ui, ctx),
                }
                ui.add_space(12.0);
            });
        });

        self.confirm_dialog(ctx);
        self.toast_overlay(ctx);
        self.autosave();
        if self.busy_link() || matches!(self.snap.hotspot, HotspotState::Starting) {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else {
            ctx.request_repaint_after(Duration::from_millis(1000));
        }
    }

    fn status_chip(&self, ui: &mut egui::Ui) {
        let (color, text) = match (&self.snap.link, &self.snap.hotspot) {
            (_, HotspotState::Blocked(_)) => (BAD, "Internet blocked"),
            (_, HotspotState::Running) => (GOOD, "Protected"),
            (LinkState::Connected, _) => (GOOD, "Connected"),
            (LinkState::Connecting(_), _) | (LinkState::Reconnecting(_), _) => (WARN, "Connecting"),
            (LinkState::Failed(_), _) => (BAD, "Error"),
            _ => (theme::pal(theme::dark(ui)).muted, "Offline"),
        };
        ui.label(RichText::new(text).color(color).strong());
        theme::dot(ui, color);
    }

    // ---------------------------------------------------------------- home

    fn home(&mut self, ui: &mut egui::Ui) {
        self.status_banner(ui);
        ui.add_space(8.0);

        // ---- 1. source
        theme::card(ui, "1 · Internet source", |ui| {
            let sources: Vec<AdapterInfo> = self.snap.adapters.iter().filter(|a| a.is_internet_source()).cloned().collect();
            let current = match &self.settings.source {
                Some(g) => sources.iter().find(|a| &a.guid == g).map(|a| a.label()).unwrap_or_else(|| "Selected connection is offline".into()),
                None => "Automatic (system default)".into(),
            };
            let locked = self.busy_link() || self.snap.link == LinkState::Connected;
            ui.add_enabled_ui(!locked, |ui| {
                egui::ComboBox::from_id_salt("source").width(ui.available_width()).selected_text(current).show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.settings.source, None, "Automatic (system default)");
                    for a in &sources {
                        ui.selectable_value(&mut self.settings.source, Some(a.guid.clone()), a.label());
                    }
                });
            });
            if sources.is_empty() {
                theme::small_label(ui, "No connected network found. Plug in Ethernet or join a Wi-Fi network.");
            }
        });
        ui.add_space(8.0);

        // ---- 2. VPN / proxy
        self.connection_card(ui);
        ui.add_space(8.0);

        // ---- 3. hotspot output
        self.hotspot_card(ui);
    }

    fn status_banner(&mut self, ui: &mut egui::Ui) {
        if self.snap.leftover_guard && !self.hotspot_active_by_us() {
            theme::banner(ui, WARN, |ui| {
                ui.label(RichText::new("Protection from an earlier session is still active").strong());
                ui.label("Hotspot traffic stays blocked until you release it. This is by design: it keeps your devices from leaking if the app was closed unexpectedly.");
                if theme::secondary_button(ui, "Release protection and stop old hotspot").clicked() {
                    self.engine.send(Command::ReleaseGuard);
                }
            });
            ui.add_space(8.0);
        }
        match (&self.snap.hotspot, &self.snap.link) {
            (HotspotState::Blocked(why), _) => theme::banner(ui, BAD, |ui| {
                ui.label(RichText::new("Internet is blocked for all hotspot devices").strong().color(BAD));
                ui.label(why);
                if let LinkState::Reconnecting(m) = &self.snap.link {
                    ui.label(theme::muted(ui, m));
                }
            }),
            (HotspotState::Running, _) => theme::banner(ui, GOOD, |ui| {
                ui.label(RichText::new("Hotspot is protected").strong().color(GOOD));
                match &self.snap.public_ip {
                    Some(ip) => ui.label(format!("All traffic leaves through your connection. Exit address: {ip}")),
                    None => ui.label("All traffic leaves through your connection."),
                };
            }),
            _ => {}
        }
    }

    fn hotspot_active_by_us(&self) -> bool {
        matches!(self.snap.hotspot, HotspotState::Running | HotspotState::Starting)
    }

    fn connection_card(&mut self, ui: &mut egui::Ui) {
        let locked = self.busy_link() || self.snap.link == LinkState::Connected;
        theme::card(ui, "2 · VPN or proxy", |ui| {
            let profile_name = self.settings.profile().name.clone();
            theme::small_label(ui, &format!("Profile: {profile_name}  (change in Settings)"));

            ui.add_enabled_ui(!locked, |ui| {
                let p = self.settings.profile_mut();
                theme::segmented(ui, &mut p.kind, &[(LinkKind::Vpn, "VPN"), (LinkKind::Proxy, "Proxy")]);
                ui.add_space(2.0);
                match p.kind {
                    LinkKind::Vpn => Self::vpn_form(ui, &mut p.vpn, &mut self.toast),
                    LinkKind::Proxy => Self::proxy_form(ui, &mut p.proxy),
                }
            });

            ui.add_space(6.0);
            let problem = validate_profile(self.settings.profile()).err();
            if let (Some(e), false) = (&problem, locked) {
                if self.settings.profile().kind == LinkKind::Proxy && self.settings.profile().proxy.host.is_empty()
                    || self.settings.profile().kind == LinkKind::Vpn && !self.settings.profile().vpn.config.is_empty()
                    || self.settings.profile().kind == LinkKind::Vpn && !self.settings.profile().vpn.protocol.is_file_based()
                {
                    ui.label(RichText::new(e).color(WARN).size(12.5));
                }
            }

            // status line
            match &self.snap.link {
                LinkState::Connecting(m) | LinkState::Reconnecting(m) => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(16.0));
                        ui.label(m);
                    });
                }
                LinkState::Connected => {
                    ui.horizontal(|ui| {
                        theme::dot(ui, GOOD);
                        let name = self.snap.tunnel.as_ref().map(|t| t.adapter_name.clone()).unwrap_or_default();
                        ui.label(RichText::new("Connected").color(GOOD).strong());
                        ui.label(theme::muted(ui, &name));
                    });
                }
                LinkState::Failed(e) if e != "Cancelled" => {
                    ui.label(RichText::new(format!("✕ {e}")).color(BAD));
                }
                _ => {}
            }

            ui.add_space(4.0);
            let (label, color, enabled) = match &self.snap.link {
                LinkState::Connected => ("Disconnect", BAD, true),
                LinkState::Connecting(_) | LinkState::Reconnecting(_) => ("Cancel", WARN, true),
                _ => ("Connect", ACCENT, problem.is_none()),
            };
            if theme::primary_button(ui, label, color, enabled).clicked() {
                match &self.snap.link {
                    LinkState::Connected => {
                        if self.hotspot_active() {
                            self.confirm = Some(Confirm::StopHotspot);
                        } else {
                            self.engine.send(Command::Disconnect);
                        }
                    }
                    LinkState::Connecting(_) | LinkState::Reconnecting(_) => {
                        self.engine.cancel();
                        self.engine.send(Command::Disconnect);
                    }
                    _ => {
                        let profile = self.settings.profile().clone();
                        self.persist();
                        self.engine.send(Command::Connect { profile, source: self.settings.source.clone() });
                    }
                }
            }
        });
    }

    fn vpn_form(ui: &mut egui::Ui, v: &mut VpnSettings, toast: &mut Option<(String, Instant, bool)>) {
        theme::small_label(ui, "Type");
        egui::ComboBox::from_id_salt("vpn_proto").width(ui.available_width()).selected_text(v.protocol.label()).show_ui(ui, |ui| {
            for p in VpnProtocol::ALL {
                ui.selectable_value(&mut v.protocol, p, p.label());
            }
        });
        if v.protocol.is_file_based() {
            let (what, hint) = if v.protocol == VpnProtocol::WireGuard {
                ("WireGuard configuration (.conf)", "Needs WireGuard from wireguard.com installed.")
            } else {
                ("OpenVPN configuration (.ovpn)", "Needs OpenVPN from openvpn.net installed.")
            };
            theme::small_label(ui, what);
            let check = if v.protocol == VpnProtocol::WireGuard {
                validate_wireguard(v.config.expose()).map(|w| format!("Loaded · {}", w.endpoints.first().cloned().unwrap_or_default()))
            } else {
                validate_openvpn(v.config.expose()).map(|_| "Loaded".to_string())
            };
            ui.horizontal(|ui| {
                if theme::secondary_button(ui, "Load file…").clicked() {
                    if let Some(path) = dialogs::open_file(Kind::VpnConfig, &std::env::temp_dir()) {
                        match std::fs::metadata(&path).map(|m| m.len()) {
                            Ok(n) if n <= 512 * 1024 => match std::fs::read_to_string(&path) {
                                Ok(t) => v.config.set(t),
                                Err(e) => *toast = Some((format!("Could not read the file: {e}"), Instant::now() + Duration::from_secs(5), true)),
                            },
                            _ => *toast = Some(("That file is too large to be a VPN configuration.".into(), Instant::now() + Duration::from_secs(5), true)),
                        }
                    }
                }
                if !v.config.is_empty() && theme::secondary_button(ui, "Clear").clicked() {
                    v.config.set(String::new());
                }
            });
            match (&check, v.config.is_empty()) {
                (_, true) => theme::small_label(ui, hint),
                (Ok(ok), _) => {
                    ui.label(RichText::new(format!("✓ {ok}")).color(GOOD));
                }
                (Err(e), _) => {
                    ui.label(RichText::new(e).color(WARN).size(12.5));
                }
            }
            egui::CollapsingHeader::new("Paste or edit configuration").id_salt("cfg_edit").show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(v.config.as_mut_string())
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(6)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste the contents of your config file here"),
                );
            });
            if v.protocol == VpnProtocol::OpenVpn {
                theme::text_field(ui, "Username (if required)", &mut v.username, "", false);
                theme::text_field(ui, "Password (if required)", v.password.as_mut_string(), "", true);
            }
        } else {
            theme::text_field(ui, "Server address", &mut v.server, "vpn.example.com", false);
            theme::text_field(ui, "Username", &mut v.username, "", false);
            theme::text_field(ui, "Password", v.password.as_mut_string(), "", true);
            if v.protocol == VpnProtocol::L2tp {
                theme::text_field(ui, "Pre-shared key", v.psk.as_mut_string(), "", true);
            }
        }
    }

    fn proxy_form(ui: &mut egui::Ui, x: &mut ProxySettings) {
        theme::small_label(ui, "Type");
        egui::ComboBox::from_id_salt("proxy_proto").width(ui.available_width()).selected_text(x.protocol.label()).show_ui(ui, |ui| {
            for p in ProxyProtocol::ALL {
                ui.selectable_value(&mut x.protocol, p, p.label());
            }
        });
        ui.horizontal(|ui| {
            let w = ui.available_width();
            ui.vertical(|ui| {
                ui.set_width(w * 0.68);
                theme::text_field(ui, "Address", &mut x.host, "proxy.example.com", false);
            });
            ui.vertical(|ui| {
                theme::text_field(ui, "Port", &mut x.port, "1080", false);
            });
        });
        theme::text_field(ui, "Username (optional)", &mut x.username, "", false);
        theme::text_field(ui, "Password (optional)", x.password.as_mut_string(), "", true);
    }

    fn hotspot_card(&mut self, ui: &mut egui::Ui) {
        let active = self.hotspot_active();
        theme::card(ui, "3 · Hotspot", |ui| {
            // Output antenna
            theme::small_label(ui, "Share through");
            let radios: Vec<AdapterInfo> = self.snap.adapters.iter().filter(|a| a.is_wifi_radio() && a.up).cloned().collect();
            let current = match &self.settings.output {
                OutputChoice::Auto => "All antennas (automatic)".to_string(),
                OutputChoice::Adapter(g) => radios.iter().find(|a| &a.guid == g).map(|a| format!("{} · {}", a.name, a.description)).unwrap_or_else(|| "Selected Wi-Fi adapter is not connected".into()),
            };
            ui.add_enabled_ui(!active, |ui| {
                egui::ComboBox::from_id_salt("output").width(ui.available_width()).selected_text(current).show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.settings.output, OutputChoice::Auto, "All antennas (automatic)");
                    for a in &radios {
                        ui.selectable_value(&mut self.settings.output, OutputChoice::Adapter(a.guid.clone()), format!("{} · {}", a.name, a.description));
                    }
                });

                theme::text_field(ui, "Hotspot name", &mut self.settings.hotspot.ssid, "Network name", false);
                theme::small_label(ui, "Password");
                ui.horizontal(|ui| {
                    let w = (ui.available_width() - 150.0).max(80.0);
                    ui.add(
                        egui::TextEdit::singleline(self.settings.hotspot.password.as_mut_string())
                            .password(!self.show_hotspot_pw)
                            .desired_width(w)
                            .margin(Margin::symmetric(10.0, 8.0)),
                    );
                    if theme::secondary_button(ui, if self.show_hotspot_pw { "Hide" } else { "Show" }).clicked() {
                        self.show_hotspot_pw = !self.show_hotspot_pw;
                    }
                    if theme::secondary_button(ui, "New").on_hover_text("Generate a strong random password").clicked() {
                        self.settings.hotspot.password.set(config::generate_password());
                        self.show_hotspot_pw = true;
                    }
                });
                theme::small_label(ui, "Band");
                let mut band = self.settings.hotspot.band;
                theme::segmented(ui, &mut band, &[(Band::Auto, "Auto"), (Band::Ghz24, "2.4 GHz"), (Band::Ghz5, "5 GHz")]);
                self.settings.hotspot.band = band;
            });

            let problem = validate_hotspot(&self.settings.hotspot).err();
            if let (Some(e), false) = (&problem, active) {
                ui.label(RichText::new(e).color(WARN).size(12.5));
            }
            match &self.snap.hotspot {
                HotspotState::Failed(e) => {
                    ui.label(RichText::new(format!("✕ {e}")).color(BAD));
                }
                HotspotState::Starting => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(16.0));
                        ui.label("Starting hotspot…");
                    });
                }
                _ => {}
            }
            if self.snap.link != LinkState::Connected && !active {
                theme::small_label(ui, "Connect your VPN or proxy first. The hotspot never starts without it.");
            }

            ui.add_space(4.0);
            let connected = self.snap.link == LinkState::Connected;
            let (label, color, enabled) = match &self.snap.hotspot {
                HotspotState::Starting => ("Starting…", WARN, false),
                HotspotState::Running | HotspotState::Blocked(_) => ("Stop hotspot", BAD, true),
                _ => ("Start hotspot", GOOD, connected && problem.is_none()),
            };
            if theme::primary_button(ui, label, color, enabled).clicked() {
                if active {
                    self.engine.send(Command::StopHotspot);
                } else {
                    self.persist();
                    self.engine.send(Command::StartHotspot(HotspotPlan {
                        ssid: self.settings.hotspot.ssid.clone(),
                        password: self.settings.hotspot.password.expose().to_string(),
                        band: self.settings.hotspot.band,
                        radio: match &self.settings.output {
                            OutputChoice::Auto => None,
                            OutputChoice::Adapter(g) => Some(g.clone()),
                        },
                    }));
                }
            }
        });
    }

    // ---------------------------------------------------------------- clients

    fn clients(&mut self, ui: &mut egui::Ui) {
        let running = matches!(self.snap.hotspot, HotspotState::Running | HotspotState::Blocked(_));
        theme::card(ui, "Overview", |ui| {
            ui.columns(3, |c| {
                stat(&mut c[0], "Devices", &self.snap.clients.len().to_string());
                stat(&mut c[1], "Download", &theme_speed(self.snap.total_rx_bps));
                stat(&mut c[2], "Upload", &theme_speed(self.snap.total_tx_bps));
            });
            ui.add_space(4.0);
            ui.columns(2, |c| {
                stat(&mut c[0], "Total downloaded", &fmt_bytes(self.snap.total_rx));
                stat(&mut c[1], "Total uploaded", &fmt_bytes(self.snap.total_tx));
            });
        });
        ui.add_space(8.0);

        if !running {
            theme::card(ui, "", |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(24.0);
                    ui.label(RichText::new("Hotspot is off").size(17.0).strong());
                    ui.label(theme::muted(ui, "Start the hotspot on the Home tab to see connected devices."));
                    ui.add_space(24.0);
                });
            });
            return;
        }
        if self.snap.clients.is_empty() {
            theme::card(ui, "", |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(24.0);
                    ui.label(RichText::new("No devices connected yet").size(17.0).strong());
                    ui.label(theme::muted(ui, &format!("Join “{}” from a phone or laptop.", self.settings.hotspot.ssid)));
                    ui.add_space(24.0);
                });
            });
        }
        let per_client = self.snap.per_client_counters;
        for c in self.snap.clients.clone() {
            theme::card(ui, "", |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&c.name).size(15.5).strong());
                        let ip = c.ip.map(|i| i.to_string()).unwrap_or_else(|| "—".into());
                        ui.label(theme::muted(ui, &format!("{ip}  ·  {}", c.mac)).size(12.0));
                        ui.label(theme::muted(ui, &format!("Connected {}", fmt_duration(c.connected_secs))).size(12.0));
                    });
                    ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                        if per_client {
                            ui.vertical(|ui| {
                                ui.with_layout(Layout::top_down(Align::Max), |ui| {
                                    ui.label(RichText::new(format!("↓ {}", theme_speed(c.rx_bps))).color(GOOD));
                                    ui.label(RichText::new(format!("↑ {}", theme_speed(c.tx_bps))).color(ACCENT));
                                    ui.label(theme::muted(ui, &format!("{} / {}", fmt_bytes(c.rx_total), fmt_bytes(c.tx_total))).size(12.0));
                                });
                            });
                        }
                    });
                });
            });
            ui.add_space(6.0);
        }
        if !per_client {
            theme::small_label(
                ui,
                "Per-device data usage needs the optional WinDivert component (see the README). Totals above are always available.",
            );
        }
    }

    // ---------------------------------------------------------------- settings

    fn settings_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        theme::card(ui, "Appearance", |ui| {
            let mut t = self.settings.theme;
            if theme::segmented(ui, &mut t, &[(Theme::System, "System"), (Theme::Light, "Light"), (Theme::Dark, "Dark")]) {
                self.settings.theme = t;
                self.apply_theme(ctx);
            }
        });
        ui.add_space(8.0);

        theme::card(ui, "Profile", |ui| {
            theme::small_label(ui, "Each profile keeps its own VPN or proxy settings.");
            let locked = self.busy_link() || self.snap.link == LinkState::Connected;
            ui.add_enabled_ui(!locked, |ui| {
                let names: Vec<String> = self.settings.profiles.iter().map(|p| p.name.clone()).collect();
                let mut idx = self.settings.active_profile;
                ui.horizontal(|ui| {
                    let w = (ui.available_width() - 8.0 * 2.0) / 3.0;
                    for (i, n) in names.iter().enumerate() {
                        let sel = idx == i;
                        let b = egui::Button::new(RichText::new(n).color(if sel { Color32::WHITE } else { theme::pal(theme::dark(ui)).text }))
                            .fill(if sel { ACCENT } else { theme::pal(theme::dark(ui)).field })
                            .stroke(Stroke::NONE)
                            .min_size(Vec2::new(w, 36.0));
                        if ui.add(b).clicked() {
                            idx = i;
                        }
                    }
                });
                self.settings.active_profile = idx;
                theme::small_label(ui, "Name");
                ui.add(egui::TextEdit::singleline(&mut self.settings.profile_mut().name).char_limit(24).margin(Margin::symmetric(10.0, 8.0)));
            });
            if locked {
                theme::small_label(ui, "Disconnect to switch profiles.");
            } else {
                theme::small_label(ui, "Switch profile, then go to Home to connect with it.");
            }
        });
        ui.add_space(8.0);

        theme::card(ui, "Behaviour", |ui| {
            let mut o = self.settings.options.clone();
            ui.checkbox(&mut o.auto_reconnect, "Reconnect automatically if the VPN drops");
            theme::small_label(ui, "While reconnecting, hotspot devices have no internet at all. They never fall back to your normal connection.");
            ui.add_space(4.0);
            ui.checkbox(&mut o.client_counters, "Show data usage per device");
            theme::small_label(ui, "Needs the optional WinDivert component.");
            if o != self.settings.options {
                self.settings.options = o.clone();
                self.engine.send(Command::SetOptions(o));
            }
        });
        ui.add_space(8.0);

        theme::card(ui, "Backup", |ui| {
            ui.checkbox(&mut self.backup_with_secrets, "Include passwords and keys");
            theme::small_label(
                ui,
                if self.backup_with_secrets {
                    "The backup file will contain your passwords in readable form. Keep it private."
                } else {
                    "Passwords and keys are left out. Restoring keeps the ones you already have."
                },
            );
            ui.horizontal(|ui| {
                if theme::secondary_button(ui, "Back up settings…").clicked() {
                    self.do_backup();
                }
                if theme::secondary_button(ui, "Restore from file…").clicked() {
                    self.do_restore(ctx);
                }
            });
        });
        ui.add_space(8.0);

        theme::card(ui, "Reset", |ui| {
            theme::small_label(ui, "Restore every setting, profile and the theme to how ViFi first started.");
            if ui.add(egui::Button::new(RichText::new("Restore defaults").color(BAD)).stroke(Stroke::new(1.0, BAD.gamma_multiply(0.6))).rounding(Rounding::same(10.0))).clicked() {
                self.confirm = Some(Confirm::RestoreDefaults);
            }
        });
        ui.add_space(8.0);

        theme::card(ui, "About", |ui| {
            ui.label(format!("ViFi {} · open source (MIT)", env!("CARGO_PKG_VERSION")));
            let mode = if self.paths.portable { "Portable" } else { "Installed" };
            theme::small_label(ui, &format!("{mode} · settings in {}", self.paths.data_dir.display()));
            ui.horizontal(|ui| {
                if theme::secondary_button(ui, "Open settings folder").clicked() {
                    let _ = std::fs::create_dir_all(&self.paths.data_dir);
                    dialogs::open_folder(&self.paths.data_dir);
                }
                if theme::secondary_button(ui, if self.show_log { "Hide log" } else { "Show log" }).clicked() {
                    self.show_log = !self.show_log;
                }
            });
            if self.show_log {
                Frame::none().fill(theme::pal(theme::dark(ui)).field).rounding(Rounding::same(10.0)).inner_margin(Margin::same(8.0)).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if self.snap.log.is_empty() {
                        theme::small_label(ui, "Nothing yet.");
                    }
                    for l in self.snap.log.iter().rev().take(60) {
                        ui.label(RichText::new(l).monospace().size(11.5));
                    }
                });
            }
        });
    }

    fn do_backup(&mut self) {
        let Some(path) = dialogs::save_backup(&self.paths.data_dir) else { return };
        let res = config::export_backup(&self.settings, self.backup_with_secrets).and_then(|t| config::write_atomic(&path, t.as_bytes()));
        match res {
            Ok(()) => self.toast(format!("Backup saved to {}", path.display()), false),
            Err(e) => self.toast(format!("Backup failed: {e}"), true),
        }
    }

    fn do_restore(&mut self, ctx: &egui::Context) {
        if self.busy_link() || self.snap.link == LinkState::Connected {
            self.toast("Disconnect before restoring a backup.", true);
            return;
        }
        let Some(path) = dialogs::open_file(Kind::Backup, &self.paths.data_dir) else { return };
        let text = match std::fs::metadata(&path).map(|m| m.len()) {
            Ok(n) if n <= 2 * 1024 * 1024 => std::fs::read_to_string(&path).map_err(|e| e.to_string()),
            Ok(_) => Err("That file is too large to be a ViFi backup.".into()),
            Err(e) => Err(e.to_string()),
        };
        match text.and_then(|t| config::import_backup(&t, Some(&self.settings))) {
            Ok(s) => {
                self.settings = s;
                self.apply_theme(ctx);
                self.engine.send(Command::SetOptions(self.settings.options.clone()));
                self.persist();
                self.toast("Settings restored.", false);
            }
            Err(e) => self.toast(format!("Restore failed: {e}"), true),
        }
    }

    // ---------------------------------------------------------------- overlays

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(kind) = self.confirm else { return };
        let (title, body, action) = match kind {
            Confirm::RestoreDefaults => ("Restore defaults?", "All settings, profiles and passwords will be reset. This cannot be undone.", "Restore defaults"),
            Confirm::StopHotspot => ("Disconnect?", "The hotspot will be stopped too, because it cannot run without the connection.", "Disconnect"),
        };
        let mut close = false;
        egui::Window::new(title).collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, [0.0, 0.0]).fixed_size([320.0, 0.0]).show(ctx, |ui| {
            ui.label(body);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if theme::secondary_button(ui, "Cancel").clicked() {
                    close = true;
                }
                if ui.add(egui::Button::new(RichText::new(action).color(Color32::WHITE)).fill(BAD).rounding(Rounding::same(10.0))).clicked() {
                    match kind {
                        Confirm::RestoreDefaults => {
                            if self.snap.link == LinkState::Connected || self.busy_link() {
                                self.toast("Disconnect first, then restore defaults.", true);
                            } else {
                                self.settings.restore_defaults();
                                self.apply_theme(ctx);
                                self.engine.send(Command::SetOptions(self.settings.options.clone()));
                                self.persist();
                                self.toast("Defaults restored.", false);
                            }
                        }
                        Confirm::StopHotspot => self.engine.send(Command::Disconnect),
                    }
                    close = true;
                }
            });
        });
        if close {
            self.confirm = None;
        }
    }

    fn toast_overlay(&mut self, ctx: &egui::Context) {
        if let Some((msg, until, bad)) = self.toast.clone() {
            if Instant::now() > until {
                self.toast = None;
                return;
            }
            let color = if bad { BAD } else { GOOD };
            egui::Area::new(egui::Id::new("toast")).anchor(Align2::CENTER_BOTTOM, [0.0, -16.0]).order(egui::Order::Foreground).show(ctx, |ui| {
                Frame::none()
                    .fill(theme::pal(ctx.style().visuals.dark_mode).card)
                    .stroke(Stroke::new(1.0, color))
                    .rounding(Rounding::same(12.0))
                    .inner_margin(Margin::symmetric(14.0, 10.0))
                    .shadow(egui::Shadow { offset: Vec2::new(0.0, 4.0), blur: 14.0, spread: 0.0, color: Color32::from_black_alpha(60) })
                    .show(ui, |ui| {
                        ui.set_max_width(380.0);
                        ui.label(RichText::new(msg).color(color));
                    });
            });
        }
        let _ = &self.config_error_shown;
    }
}

fn stat(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.vertical(|ui| {
        theme::small_label(ui, label);
        ui.label(RichText::new(value).size(17.0).strong());
    });
}

fn theme_speed(bps: u64) -> String {
    fmt_speed(bps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeWorld;

    fn app_with(w: &FakeWorld, ctx: &egui::Context) -> App {
        let dir = std::env::temp_dir().join(format!("vifi-ui-{}", config::random_string(8, b"0123456789")));
        let paths = Paths { portable: true, data_dir: dir.clone(), engine_dir: dir.join("engine"), run_dir: dir.join("run") };
        App::new(ctx, paths, w.backends())
    }

    fn frame(app: &mut App, ctx: &egui::Context) {
        let _ = ctx.run(egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(470.0, 780.0))), ..Default::default() }, |c| app.draw(c));
    }

    fn wait_for(app: &mut App, ctx: &egui::Context, cond: impl Fn(&Snapshot) -> bool) {
        for _ in 0..200 {
            frame(app, ctx);
            if cond(&app.snap) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("condition not reached; link={:?} hotspot={:?}", app.snap.link, app.snap.hotspot);
    }

    #[test]
    fn every_tab_renders_in_every_state_without_panicking() {
        let w = FakeWorld::new();
        let ctx = egui::Context::default();
        let mut app = app_with(&w, &ctx);
        for theme in [Theme::Light, Theme::Dark, Theme::System] {
            app.settings.theme = theme;
            app.apply_theme(&ctx);
            for tab in [Tab::Home, Tab::Clients, Tab::Settings] {
                app.tab = tab;
                frame(&mut app, &ctx);
            }
        }
        // Fill in a proxy, connect, start the hotspot and look at every tab again.
        app.settings.profile_mut().kind = LinkKind::Proxy;
        app.settings.profile_mut().proxy.host = "proxy.example.com".into();
        app.engine.send(Command::Connect { profile: app.settings.profile().clone(), source: None });
        wait_for(&mut app, &ctx, |s| s.link == LinkState::Connected);
        app.engine.send(Command::StartHotspot(HotspotPlan { ssid: "Test".into(), password: "supersecret1".into(), band: Band::Auto, radio: None }));
        wait_for(&mut app, &ctx, |s| s.hotspot == HotspotState::Running);
        w.with(|g| {
            g.clients = vec![RawClient { mac: "aa:bb:cc:dd:ee:01".into(), ip: Some("192.168.137.20".parse().unwrap()), name: Some("Pixel".into()) }];
        });
        std::thread::sleep(Duration::from_millis(1300));
        for tab in [Tab::Home, Tab::Clients, Tab::Settings] {
            app.tab = tab;
            frame(&mut app, &ctx);
        }
        // Lose the tunnel: UI must show the blocked state.
        w.kill_tunnel();
        wait_for(&mut app, &ctx, |s| matches!(s.hotspot, HotspotState::Blocked(_)));
        for tab in [Tab::Home, Tab::Clients, Tab::Settings] {
            app.tab = tab;
            frame(&mut app, &ctx);
        }
        app.shutdown();
        assert_eq!(w.guard_mode(), GuardMode::Off);
    }

    #[test]
    fn settings_survive_a_restart() {
        let w = FakeWorld::new();
        let ctx = egui::Context::default();
        let mut app = app_with(&w, &ctx);
        app.settings.theme = Theme::Dark;
        app.settings.active_profile = 1;
        app.settings.profile_mut().name = "Work".into();
        app.settings.profile_mut().kind = LinkKind::Proxy;
        app.settings.profile_mut().proxy.host = "p.example.com".into();
        app.settings.profile_mut().proxy.password = crate::secret::Secret::new("pw");
        app.settings.hotspot.ssid = "MyNet".into();
        let paths = app.paths.clone();
        app.shutdown();

        let (back, warn) = config::load(&paths.settings_file());
        assert!(warn.is_none());
        assert_eq!(back.theme, Theme::Dark);
        assert_eq!(back.active_profile, 1);
        assert_eq!(back.profile().name, "Work");
        assert_eq!(back.profile().proxy.host, "p.example.com");
        assert_eq!(back.profile().proxy.password.expose(), "pw");
        assert_eq!(back.hotspot.ssid, "MyNet");
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }
}
