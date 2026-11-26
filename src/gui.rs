//! The settings/status window. It exists only while open: closing it destroys the window and
//! its GPU context (eframe `run_and_return`), and the app keeps running in the tray.

use crate::controller::Controller;
use crate::tray::{self, Cmd, Tray};
use easy_dpi::config::{Config, SplitAt};
use easy_dpi::doctor::Severity;
use easy_dpi::{icon, launcher, presets};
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
            tray::set_egui_ctx(Some(cc.egui_ctx.clone()));
            Ok(Box::new(Gui::new(ctl, tray)))
        }),
    );
    tray::set_egui_ctx(None);
    if let Err(e) = result {
        ctl.error = Some(format!("window error: {e}"));
    }
}

struct Gui<'a> {
    ctl: &'a mut Controller,
    tray: &'a Tray,
    dns_servers: String,
    extra: String,
}

impl<'a> Gui<'a> {
    fn new(ctl: &'a mut Controller, tray: &'a Tray) -> Self {
        let c = &ctl.cfg;
        Self {
            dns_servers: c.dns_servers.join("\n"),
            extra: c.extra_domains.join("\n"),
            ctl,
            tray,
        }
    }

    fn apply_text_fields(&mut self) -> Result<(), String> {
        let c = &mut self.ctl.cfg;
        c.dns_servers = self.dns_servers.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
        if c.dns_fix {
            c.dns_server_addrs()?;
        }
        c.extra_domains = self.extra.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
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
                egui::Color32::from_rgb(210, 150, 40),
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
            let keep = (c.was_running, c.start_on_launch, c.launch_target, c.target_path.clone());
            *c = Config::default();
            (c.was_running, c.start_on_launch, c.launch_target, c.target_path) = keep;
            self.dns_servers = c.dns_servers.join("\n");
            self.extra.clear();
        }
    }

    fn app_settings(&mut self, ui: &mut egui::Ui) {
        ui.collapsing("Startup", |ui| {
            let mut auto = self.ctl.autostart;
            if ui
                .checkbox(&mut auto, "Run at Windows startup (in the tray, no UAC prompt)")
                .on_hover_text("Creates/removes the Task Scheduler task \"easy-dpi\" (run with highest privileges at logon).")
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
                    let hint = launcher::default_path().map(|p| p.display().to_string()).unwrap_or_default();
                    changed |= ui.add(egui::TextEdit::singleline(&mut c.target_path).hint_text(hint).desired_width(f32::INFINITY)).changed();
                });
            });
            if changed {
                self.ctl.save();
            }
        });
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
        });
    }

    fn diagnostics(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Diagnostics");
            ui.add_enabled_ui(!self.ctl.doctor_busy, |ui| {
                if ui
                    .button("🩺 Fix the target automatically")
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

        let mentions_kaspersky = self.ctl.findings.iter().any(|f| f.detail.contains("Kaspersky") || f.title.contains("Kaspersky"));
        for f in &self.ctl.findings {
            let (col, mark) = match f.severity {
                Severity::Ok => (egui::Color32::from_rgb(60, 180, 90), "✔"),
                Severity::Warn => (egui::Color32::from_rgb(210, 150, 40), "⚠"),
                Severity::Problem => (egui::Color32::from_rgb(220, 80, 80), "✖"),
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
    }
}

impl eframe::App for Gui<'_> {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.ctl.drain_logs();
        self.ctl.pump_doctor();
        if tray::quit_requested() {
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
        if self.ctl.doctor_busy {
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
