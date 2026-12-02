//! The settings/status window. It exists only while open: closing it destroys the window and
//! its GPU context (eframe `run_and_return`), and the app keeps running in the tray.

use crate::controller::Controller;
use crate::tray::{self, Cmd, Tray};
use easy_dpi::config::{Config, SplitAt};
use easy_dpi::doctor::Severity;
use easy_dpi::engine::domains;
use easy_dpi::selftest::Block;
use easy_dpi::{icon, launcher, presets, updater};
use eframe::egui;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

/// Opens the window and returns when it is closed (or Quit was chosen).
pub fn run(ctl: &mut Controller, tray: &Tray) {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("easy-dpi")
            .with_inner_size([580.0, 760.0])
            .with_min_inner_size([440.0, 480.0])
            .with_icon(Arc::new(egui::IconData { rgba: icon::rgba(64, true), width: 64, height: 64 })),
        run_and_return: true,
        ..Default::default()
    };
    let result = eframe::run_native(
        "easy-dpi",
        options,
        Box::new(|cc| {
            add_symbol_font(&cc.egui_ctx);
            tray::set_egui_ctx(Some(cc.egui_ctx.clone()));
            Ok(Box::new(Gui::new(ctl, tray)))
        }),
    );
    tray::set_egui_ctx(None);
    if let Err(e) = result {
        ctl.error = Some(format!("window error: {e}"));
    }
}

/// egui's built-in fonts lack symbols the window uses (● ✔ ⚠ ✖ ⚙), which then render as empty
/// boxes. Windows' own Segoe UI Symbol is added as a fallback for both font families. It's read
/// from disk only while the window is open, so nothing extra is embedded in the exe. If the font
/// is missing, the built-in fonts are kept as they are.
fn add_symbol_font(ctx: &egui::Context) {
    let Ok(bytes) = std::fs::read(easy_dpi::winpath::windows_dir().join("Fonts").join("seguisym.ttf")) else { return };
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert("segoe-ui-symbol".into(), Arc::new(egui::FontData::from_owned(bytes)));
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts.families.entry(family).or_default().push("segoe-ui-symbol".into());
    }
    ctx.set_fonts(fonts);
}

struct Gui<'a> {
    ctl: &'a mut Controller,
    tray: &'a Tray,
    dns_servers: String,
    extra: String,
    /// The "change Windows DNS?" confirmation row is showing.
    confirm_dns: bool,
}

const GREEN: egui::Color32 = egui::Color32::from_rgb(60, 180, 90);
const AMBER: egui::Color32 = egui::Color32::from_rgb(210, 150, 40);
const RED: egui::Color32 = egui::Color32::from_rgb(220, 80, 80);

impl<'a> Gui<'a> {
    fn new(ctl: &'a mut Controller, tray: &'a Tray) -> Self {
        ctl.refresh_installs();
        ctl.refresh_dns_state();
        let c = &ctl.cfg;
        Self { dns_servers: c.dns_servers.join("\n"), extra: c.extra_domains.join("\n"), ctl, tray, confirm_dns: false }
    }

    fn apply_text_fields(&mut self) -> Result<(), String> {
        let c = &mut self.ctl.cfg;
        c.dns_servers = self.dns_servers.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
        if c.dns_fix {
            c.dns_server_addrs()?;
        }
        let extra: Vec<String> = self.extra.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
        if let Some(bad) = extra.iter().find(|d| !domains::valid_extra(&domains::normalize(d))) {
            return Err(format!("\"{bad}\" isn't a domain name (use e.g. cdn.example.net, at least two parts)"));
        }
        c.extra_domains = extra;
        Ok(())
    }

    fn toggle(&mut self) {
        if !self.ctl.running()
            && let Err(e) = self.apply_text_fields() {
                self.ctl.error = Some(e);
                return;
            }
        self.ctl.toggle();
        self.tray.update(self.ctl.running());
    }

    fn preset_picker(&mut self, ui: &mut egui::Ui) {
        let c = &mut self.ctl.cfg;
        let current = presets::current(c);
        ui.horizontal(|ui| {
            ui.strong("Preset:");
            egui::ComboBox::from_id_salt("preset")
                .width(260.0)
                .selected_text(current.map_or("Custom", |p| p.name))
                .show_ui(ui, |ui| {
                    for p in presets::PRESETS {
                        if ui.selectable_label(current == Some(p), p.name).on_hover_text(p.description).clicked() {
                            p.apply(c);
                        }
                    }
                });
            if current != Some(presets::default_preset()) && ui.small_button("Use recommended").clicked() {
                presets::default_preset().apply(c);
            }
        });
        let text = current.map_or("Your own desync settings (changed under \"TLS desync\").", |p| p.description);
        ui.label(egui::RichText::new(text).small().weak());
    }

    fn engine_settings(&mut self, ui: &mut egui::Ui) {
        self.preset_picker(ui);
        let c = &mut self.ctl.cfg;
        ui.collapsing("Which traffic is changed", |ui| {
            ui.label("Only TLS handshakes whose host name is a target domain. Everything else is sent on unchanged.");
            ui.checkbox(&mut c.app_only, "Only connections opened by the target app")
                .on_hover_text("The target app's own executables (all release channels and its updater). The target in a browser is then NOT handled.");
            ui.checkbox(&mut c.ip_fallback, "Match by IP if the host name can't be read (not strict)")
                .on_hover_text(
                    "Normally a handshake is held until its host name is visible. If that fails, this matches by IPs that only target names resolved to. \
                     A shared IP (e.g. Cloudflare) could rarely be mistaken for the target.",
                );
        });
        ui.collapsing("TLS desync (set by the preset)", |ui| {
            ui.checkbox(&mut c.split, "Split the ClientHello into two TCP segments");
            ui.add_enabled_ui(c.split, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Cut at:");
                    let mut bytes = matches!(c.split_at, SplitAt::Bytes(_));
                    ui.radio_value(&mut bytes, true, "fixed byte");
                    ui.radio_value(&mut bytes, false, "middle of host name");
                    match (bytes, c.split_at) {
                        (true, SplitAt::Bytes(mut n)) => {
                            ui.add(egui::DragValue::new(&mut n).range(1..=200));
                            c.split_at = SplitAt::Bytes(n);
                        }
                        (true, SplitAt::MidSni) => c.split_at = SplitAt::Bytes(2),
                        (false, _) => c.split_at = SplitAt::MidSni,
                    }
                });
                ui.checkbox(&mut c.reverse_split, "Send second part first (reverse)");
            });
            ui.separator();
            ui.checkbox(&mut c.fake_low_ttl, "Fake ClientHello with low TTL");
            ui.add_enabled_ui(c.fake_low_ttl, |ui| {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut c.auto_ttl, "auto TTL from server hops");
                    ui.label("fallback TTL:");
                    ui.add(egui::DragValue::new(&mut c.fixed_ttl).range(1..=30));
                });
            });
            ui.checkbox(&mut c.fake_bad_checksum, "Fake ClientHello with bad TCP checksum");
            ui.checkbox(&mut c.fake_wrong_seq, "Fake ClientHello with old SEQ/ACK");
            ui.horizontal(|ui| {
                ui.label("Fake repeats:");
                ui.add(egui::DragValue::new(&mut c.fake_repeats).range(1..=5));
                ui.label("Fake host:");
                ui.text_edit_singleline(&mut c.fake_sni);
            });
        });
        ui.collapsing("DNS fix", |ui| {
            ui.checkbox(&mut c.dns_fix, "Answer target DNS lookups through these resolvers");
            ui.colored_label(
                AMBER,
                "While on, EVERY DNS query on this PC passes through easy-dpi. Only target names are answered by \
                 the app; all others are sent on unchanged. Needed when your ISP blocks target DNS lookups.",
            );
            ui.add_enabled_ui(c.dns_fix, |ui| {
                ui.label("IPv4 resolvers, ip:port, tried in order (port 53 is usually filtered):");
                ui.add(egui::TextEdit::multiline(&mut self.dns_servers).desired_rows(2).hint_text("77.88.8.8:1253"));
            });
            ui.checkbox(&mut c.flush_dns_on_start, "Flush the Windows DNS cache on Start (whole system)");
        });
        ui.collapsing("Extra target domains (one per line)", |ui| {
            ui.add(egui::TextEdit::multiline(&mut self.extra).desired_rows(3).hint_text("cdn.example.net"));
        });
        ui.checkbox(&mut c.verbose_log, "Verbose log (one line per target connection)");
        if ui.button("Reset engine settings to defaults").clicked() {
            let keep = (c.was_running, c.start_on_launch, c.launch_target, c.target_path.clone(), c.auto_update, std::mem::take(&mut c.learned_hosts), std::mem::take(&mut c.last_update_tag), std::mem::take(&mut c.last_update_exe));
            *c = Config::default();
            (c.was_running, c.start_on_launch, c.launch_target, c.target_path, c.auto_update, c.learned_hosts, c.last_update_tag, c.last_update_exe) = keep;
            self.dns_servers = c.dns_servers.join("\n");
            self.extra.clear();
        }
    }

    /// Windows' own DNS for the active adapter: one click to Cloudflare encrypted DNS, one to undo.
    fn system_dns(&mut self, ui: &mut egui::Ui) {
        ui.collapsing("Windows DNS (Cloudflare encrypted DNS)", |ui| {
            ui.label(
                egui::RichText::new(
                    "Sets this PC's network adapter to Cloudflare DNS (1.1.1.1 / 1.0.0.1 and 2606:4700:4700::1111 / ::1001) \
                     with DNS over HTTPS on (automatic template), for IPv4 and IPv6. This is a Windows setting for ALL \
                     programs; it defeats ISP DNS poisoning without touching your antivirus. Your current settings are \
                     saved first, and Restore puts them back.",
                )
                .small(),
            );
            ui.horizontal_wrapped(|ui| {
                ui.label("Now:");
                match &self.ctl.dns_state {
                    Some(s) => ui.monospace(s),
                    None => ui.weak("reading…"),
                };
            });
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!self.ctl.dns_busy, |ui| {
                    if self.confirm_dns {
                        ui.colored_label(AMBER, "Change Windows DNS for this adapter?");
                        if ui.button("Yes, apply").clicked() {
                            self.confirm_dns = false;
                            self.ctl.apply_cloudflare_dns();
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_dns = false;
                        }
                    } else {
                        if ui.button("Use Cloudflare encrypted DNS…").clicked() {
                            self.confirm_dns = true;
                        }
                        if ui
                            .add_enabled(self.ctl.dns_backup_exists, egui::Button::new("Restore previous DNS"))
                            .on_disabled_hover_text("Nothing saved: Apply was never used on this PC.")
                            .clicked()
                        {
                            self.ctl.restore_dns();
                        }
                    }
                });
                if self.ctl.dns_busy {
                    ui.spinner();
                }
            });
            if let Some((ok, msg)) = &self.ctl.dns_result {
                ui.colored_label(if *ok { GREEN } else { RED }, msg);
            }
        });
    }

    fn updates(&mut self, ui: &mut egui::Ui) {
        ui.collapsing(format!("Updates (version {})", updater::Version::current()), |ui| {
            let mut on = self.ctl.cfg.auto_update;
            if ui
                .checkbox(&mut on, "Install new versions automatically")
                .on_hover_text(format!(
                    "Checks github.com/{} every 6 hours. Only a newer release whose exe is signed by the pinned \
                     easy-dpi certificate is installed; the previous exe is kept as easy-dpi.exe.old.",
                    updater::REPO
                ))
                .changed()
            {
                self.ctl.set_auto_update(on);
            }
            ui.horizontal(|ui| {
                let busy = self.ctl.update.busy.load(Relaxed);
                if ui.add_enabled(!busy, egui::Button::new("Check now")).clicked() {
                    self.ctl.check_update_now();
                }
                if self.ctl.update.pending.lock().is_some()
                    && !self.ctl.update.ready.load(Relaxed)
                    && ui.button("Install now").on_hover_text("Restarts easy-dpi into the new version.").clicked()
                {
                    self.ctl.install_pending_update();
                }
                let status = self.ctl.update.status.lock().clone();
                ui.label(if status.is_empty() { "Not checked yet this session.".into() } else { status });
            });
        });
    }

    fn app_settings(&mut self, ui: &mut egui::Ui) {
        ui.collapsing("Startup", |ui| {
            let mut auto = self.ctl.autostart;
            if ui
                .checkbox(&mut auto, "Run at Windows startup (in the tray, no UAC prompt)")
                .on_hover_text("Copies easy-dpi to Program Files (so other programs can't replace it) and creates the Task Scheduler task \"easy-dpi\" (run with highest privileges at logon). Off: removes both.")
                .changed()
            {
                self.ctl.set_autostart(auto);
            }
            let c = &mut self.ctl.cfg;
            let mut changed = ui
                .checkbox(&mut c.start_on_launch, "Start the engine automatically when easy-dpi launches")
                .on_hover_text("Off: the engine comes back in whatever state it was in when you quit.")
                .changed();
            changed |= ui.checkbox(&mut c.launch_target, "Launch the target app after the engine starts").changed();
            ui.add_enabled_ui(c.launch_target, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Path:");
                    let hint = launcher::resolve_with("", &self.ctl.installs)
                        .map(|p| format!("auto: {}", p.display()))
                        .unwrap_or_else(|| "auto-detect".into());
                    changed |= ui
                        .add(egui::TextEdit::singleline(&mut c.target_path).hint_text(hint).desired_width(f32::INFINITY))
                        .on_hover_text("Leave empty to detect it. A path into an app-x.y.z folder is re-pointed at the newest version automatically.")
                        .changed();
                });
            });
            if changed {
                self.ctl.save();
            }
        });
        ui.collapsing("Target app (detected)", |ui| {
            if self.ctl.installs.is_empty() {
                ui.label("No Discord install found for this Windows user.");
            }
            for i in &self.ctl.installs {
                let ver = i.version.map_or_else(|| "version ?".into(), |v| v.to_string());
                let path = i.exe.as_ref().or(i.updater.as_ref()).map(|p| p.display().to_string()).unwrap_or_default();
                ui.label(format!("Discord {} {ver}", i.channel)).on_hover_text(path);
            }
            ui.horizontal(|ui| {
                if ui.button("Launch now").clicked() {
                    self.ctl.launch_target_now();
                }
                if ui.button("Re-scan").clicked() {
                    self.ctl.refresh_installs();
                }
            });
        });
        self.updates(ui);
        self.system_dns(ui);
    }

    fn stats(&self, ui: &mut egui::Ui) {
        let s = &self.ctl.stats;
        let n = |a: &std::sync::atomic::AtomicU64| a.load(Relaxed).to_string();
        egui::Grid::new("stats").num_columns(4).spacing([16.0, 4.0]).show(ui, |ui| {
            ui.label("Handshakes seen");
            ui.monospace(n(&s.hellos));
            ui.label("Passed untouched");
            ui.monospace(n(&s.passed));
            ui.end_row();
            ui.label("Target matched");
            ui.monospace(n(&s.matched));
            ui.label("Held for 2nd packet");
            ui.monospace(n(&s.held));
            ui.end_row();
            ui.label("Desync packets sent");
            ui.monospace(n(&s.desync_sent));
            ui.label("Other packets passed");
            ui.monospace(n(&s.other_passed));
            ui.end_row();
            ui.label("Not target app");
            ui.monospace(n(&s.skipped_not_app));
            ui.label("Matched by IP");
            ui.monospace(n(&s.matched_by_ip));
            ui.end_row();
            ui.label("DNS answered / failed");
            ui.monospace(format!("{} / {}", n(&s.dns_restored), n(&s.dns_failed)));
            ui.label("Errors / hold timeouts");
            ui.monospace(format!("{} / {}", n(&s.errors), n(&s.hold_timeouts)));
            ui.end_row();
            ui.label("Target from other apps").on_hover_text("Discord connections opened by programs other than the Discord app (e.g. a browser tab)");
            ui.monospace(n(&s.matched_other_app));
            ui.label("New endpoints found");
            ui.monospace(n(&s.discovered));
            ui.end_row();
        });
    }

    /// Per-endpoint results of the last diagnosis.
    fn endpoints(&self, ui: &mut egui::Ui) {
        if self.ctl.host_reports.is_empty() {
            return;
        }
        egui::Grid::new("endpoints").num_columns(3).spacing([12.0, 2.0]).show(ui, |ui| {
            for r in &self.ctl.host_reports {
                let col = match r.block {
                    Block::Open => GREEN,
                    Block::IpBlocked => RED,
                    _ => AMBER,
                };
                ui.monospace(r.host);
                ui.colored_label(col, r.block.describe());
                ui.weak(r.system_ip.map(|i| i.to_string()).unwrap_or_else(|| "no address".into()))
                    .on_hover_text(format!("system path {:?}, trusted path {:?} ({:?})", r.system, r.trusted, r.trusted_ip));
                ui.end_row();
            }
        });
    }

    /// Host names the Discord app used that aren't target domains (endpoint discovery).
    fn candidates(&mut self, ui: &mut egui::Ui) {
        let Some(engine) = &self.ctl.engine else { return };
        let list = engine.candidates();
        if list.is_empty() {
            return;
        }
        ui.collapsing(format!("Other hosts the Discord app uses ({})", list.len()), |ui| {
            ui.label(
                egui::RichText::new(
                    "Not changed by easy-dpi. Add one only if it fails to load; it then counts as a target from the next Start.",
                )
                .small()
                .weak(),
            );
            let mut add = None;
            for (name, count) in list.iter().take(20) {
                ui.horizontal(|ui| {
                    if ui.small_button("Add").clicked() {
                        add = Some(name.clone());
                    }
                    ui.monospace(name);
                    ui.weak(format!("×{count}"));
                });
            }
            if let Some(name) = add {
                self.ctl.add_extra_domain(&name);
                self.extra = self.ctl.cfg.extra_domains.join("\n");
            }
        });
    }

    fn diagnostics(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Diagnostics");
            ui.add_enabled_ui(!self.ctl.doctor_busy, |ui| {
                if ui
                    .button("⚙ Fix the target automatically")
                    .on_hover_text(
                        "Tests whether the target gets through, and if not, turns on the DNS fix and tries each preset \
                         until it works. Changes only easy-dpi's own settings, never Kaspersky's.",
                    )
                    .clicked()
                {
                    self.ctl.auto_fix();
                }
                if ui.button("Test now").on_hover_text("Run the end-to-end test once, changing nothing.").clicked() {
                    self.ctl.diagnose();
                }
            });
            if self.ctl.doctor_busy {
                ui.spinner();
                ui.label("working…");
            }
        });

        self.endpoints(ui);
        let mentions_kaspersky = self.ctl.findings.iter().any(|f| f.detail.contains("Kaspersky") || f.title.contains("Kaspersky"));
        for f in &self.ctl.findings {
            let (col, mark) = match f.severity {
                Severity::Ok => (GREEN, "✔"),
                Severity::Warn => (AMBER, "⚠"),
                Severity::Problem => (RED, "✖"),
            };
            ui.horizontal_top(|ui| {
                ui.colored_label(col, mark);
                ui.vertical(|ui| {
                    ui.strong(&f.title);
                    ui.label(egui::RichText::new(&f.detail).small());
                });
            });
        }
        if mentions_kaspersky {
            ui.horizontal(|ui| {
                if ui.button("Open Kaspersky").on_hover_text("Opens Kaspersky's own window. easy-dpi never changes anything in it.").clicked() {
                    self.ctl.open_kaspersky();
                }
                if ui.button("Re-test").clicked() {
                    self.ctl.diagnose();
                }
            });
        }
        self.candidates(ui);
    }
}

impl eframe::App for Gui<'_> {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.ctl.drain_logs();
        self.ctl.pump();
        if self.ctl.update_due() {
            self.ctl.install_update(); // sets `quit` once the new version has been started
        }
        if tray::quit_requested() || self.ctl.quit {
            self.ctl.quit = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        while let Ok(cmd) = self.tray.rx.try_recv() {
            match cmd {
                Cmd::Open => ctx.send_viewport_cmd(egui::ViewportCommand::Focus),
                Cmd::Toggle => self.toggle(),
                Cmd::Quit => {
                    self.ctl.quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        // Counters refresh once a second while the window is open and the engine runs; otherwise
        // egui only repaints on input. Closed window = no repaints at all.
        if self.ctl.doctor_busy || self.ctl.dns_busy || self.ctl.update.busy.load(Relaxed) {
            ctx.request_repaint_after(Duration::from_millis(200));
        } else if self.ctl.running() {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            let running = self.ctl.running();
            ui.horizontal(|ui| {
                ui.heading("easy-dpi");
                let (txt, col) =
                    if running { ("● running", egui::Color32::from_rgb(60, 180, 90)) } else { ("● stopped", egui::Color32::GRAY) };
                ui.colored_label(col, txt);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Quit").on_hover_text("Stop and exit (closing the window keeps it in the tray)").clicked() {
                        self.ctl.quit = true;
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    let label = if running { "Stop" } else { "Start" };
                    if ui.add(egui::Button::new(egui::RichText::new(label).size(18.0)).min_size([90.0, 32.0].into())).clicked() {
                        self.toggle();
                    }
                });
            });
            if let Some(e) = &self.ctl.error {
                ui.colored_label(egui::Color32::from_rgb(220, 80, 80), e);
            }
            ui.separator();
            egui::ScrollArea::vertical().id_salt("settings").max_height(ui.available_height() * 0.62).show(ui, |ui| {
                ui.add_enabled_ui(!running, |ui| self.engine_settings(ui));
                if running {
                    ui.label(egui::RichText::new("Stop to change engine settings.").small().weak());
                }
                self.app_settings(ui);
            });
            ui.separator();
            self.diagnostics(ui);
            ui.separator();
            self.stats(ui);
            ui.separator();
            ui.horizontal(|ui| {
                ui.strong("Log");
                if ui.small_button("Clear").clicked() {
                    self.ctl.logs.clear();
                }
            });
            egui::ScrollArea::vertical().id_salt("log").stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
                for l in &self.ctl.logs {
                    ui.monospace(l);
                }
            });
        });
    }
}
