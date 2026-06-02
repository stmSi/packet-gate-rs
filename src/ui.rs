use std::{
    cmp::Ordering,
    collections::{HashSet, VecDeque},
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use eframe::egui;

use crate::{
    core::{
        AppError, ApplicationNetworkUsage, Config, InterfaceCounters, MAX_RATE_BPS,
        NetworkSnapshot, ProgramKind, Protocol, RateLimitPolicy,
    },
    daemon,
    ipc::Status,
    platform,
};

const DEFAULT_UI_SCALE: f32 = 1.15;
const MIN_UI_SCALE: f32 = 0.8;
const MAX_UI_SCALE: f32 = 1.8;
const MAX_DAEMON_LOG_LINES: usize = 300;

struct PacketGateApp {
    status: Status,
    config: Config,
    message: String,
    snapshot: NetworkSnapshot,
    interface_rates: Vec<InterfaceRate>,
    last_sample: Instant,
    search: String,
    sort_column: SortColumn,
    sort_descending: bool,
    rule_filter: ApplicationRuleFilter,
    show_user_programs: bool,
    show_system_programs: bool,
    show_elevation_command: bool,
    show_logger_window: bool,
    monitoring_tab: MonitoringTab,
    show_application_type_column: bool,
    show_application_download_column: bool,
    show_application_upload_column: bool,
    show_application_current_column: bool,
    show_application_total_column: bool,
    show_application_sockets_column: bool,
    show_application_pids_column: bool,
    ui_scale: f32,
    daemon_process: Option<ManagedDaemon>,
    daemon_logs: Arc<Mutex<VecDeque<String>>>,
    selected_application_id: Option<String>,
    rate_limit_interface: String,
    rate_limit_download_enabled: bool,
    rate_limit_upload_enabled: bool,
    rate_limit_download_mbps: f64,
    rate_limit_upload_mbps: f64,
    last_rate_limit_config_path: Option<PathBuf>,
}

impl Default for PacketGateApp {
    fn default() -> Self {
        let snapshot = platform::collect_network_snapshot();
        let rate_limit_interface = preferred_rate_limit_interface(&snapshot.interfaces);
        Self {
            status: daemon::status_snapshot(),
            config: Config::default(),
            message: snapshot
                .note
                .clone()
                .unwrap_or_else(|| "monitoring".to_owned()),
            interface_rates: zero_interface_rates(&snapshot.interfaces),
            snapshot,
            last_sample: Instant::now(),
            search: String::new(),
            sort_column: SortColumn::Current,
            sort_descending: true,
            rule_filter: ApplicationRuleFilter::All,
            show_user_programs: true,
            show_system_programs: true,
            show_elevation_command: false,
            show_logger_window: false,
            monitoring_tab: MonitoringTab::Applications,
            show_application_type_column: true,
            show_application_download_column: true,
            show_application_upload_column: true,
            show_application_current_column: true,
            show_application_total_column: true,
            show_application_sockets_column: false,
            show_application_pids_column: false,
            ui_scale: DEFAULT_UI_SCALE,
            daemon_process: None,
            daemon_logs: Arc::new(Mutex::new(VecDeque::new())),
            selected_application_id: None,
            rate_limit_interface,
            rate_limit_download_enabled: true,
            rate_limit_upload_enabled: true,
            rate_limit_download_mbps: 50.0,
            rate_limit_upload_mbps: 10.0,
            last_rate_limit_config_path: None,
        }
    }
}

impl eframe::App for PacketGateApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        apply_pretty_style(ui.ctx());
        ui.ctx().set_zoom_factor(self.ui_scale);
        self.refresh_daemon_process();

        if self.last_sample.elapsed() >= self.sample_interval() {
            self.refresh_monitoring();
        }
        ui.ctx().request_repaint_after(self.sample_interval());

        egui::Panel::top("header").show_inside(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading(egui::RichText::new("Packet Gate").strong().size(22.0));
                ui.add_space(6.0);
                status_badge(ui, &self.status.platform.to_string(), false);
                status_badge(
                    ui,
                    if self.daemon_is_running() {
                        "daemon running"
                    } else {
                        "daemon offline"
                    },
                    self.daemon_is_running(),
                );
                ui.separator();
                ui.label(egui::RichText::new(&self.message).weak());
                ui.separator();
                self.show_scale_controls(ui);
            });
        });

        egui::Panel::left("controls")
            .resizable(true)
            .default_size(340.0)
            .min_size(280.0)
            .max_size(480.0)
            .show_inside(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("controls_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.show_rate_limit_controls(ui);

                        ui.add_space(16.0);
                        self.show_daemon_controls(ui);

                        if self.snapshot.requires_elevation {
                            ui.add_space(16.0);
                            callout(ui, true, |ui| {
                                ui.label(format!(
                                    "{} process entries need elevated access",
                                    self.snapshot.permission_denied_processes
                                ));
                                ui.horizontal(|ui| {
                                    if ui.button("Privileged command").clicked() {
                                        self.show_elevation_command = !self.show_elevation_command;
                                    }
                                    if self.show_elevation_command {
                                        let command = privileged_command_text();
                                        if ui.button("Copy").clicked() {
                                            ui.ctx().copy_text(command.clone());
                                            self.message = "privileged command copied".to_owned();
                                        }
                                    }
                                });
                                if self.show_elevation_command {
                                    let command = privileged_command_text();
                                    ui.add_space(4.0);
                                    ui.monospace(command);
                                }
                            });
                        }
                    });
            });

        egui::CentralPanel::default_margins().show_inside(ui, |ui| {
            self.show_totals(ui);
            ui.add_space(12.0);
            self.show_monitoring_tabs(ui);
        });

        self.show_logger_popup(ui.ctx());
    }
}

impl Drop for PacketGateApp {
    fn drop(&mut self) {
        self.stop_daemon_process();
    }
}

impl PacketGateApp {
    fn sample_interval(&self) -> Duration {
        Duration::from_millis(self.config.sample_interval_ms.clamp(100, 10_000))
    }

    fn refresh_monitoring(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_sample);
        let mut next_snapshot = platform::collect_network_snapshot();
        merge_application_history(
            &self.snapshot.applications,
            &mut next_snapshot.applications,
            elapsed,
            next_snapshot.packet_metering_available,
        );
        self.interface_rates = calculate_interface_rates(
            &self.snapshot.interfaces,
            &next_snapshot.interfaces,
            elapsed,
        );
        self.status = daemon::status_snapshot();
        self.snapshot = next_snapshot;
        self.last_sample = now;
        self.message = self
            .snapshot
            .note
            .clone()
            .unwrap_or_else(|| "refreshed".to_owned());
    }

    fn show_rate_limit_controls(&mut self, ui: &mut egui::Ui) {
        section_heading(ui, "Rate Limit");
        self.ensure_rate_limit_interface();

        let selected_application = self.selected_application().cloned();
        if let Some(application) = &selected_application {
            ui.label(egui::RichText::new("Selected application").weak());
            ui.label(egui::RichText::new(&application.name).strong());
            ui.monospace(format!(
                "{} | iface {} | PIDs {} | sockets {}",
                application.program_kind,
                application_interfaces_text(application),
                format_pids(&application.pids),
                application.active_sockets
            ));
        } else {
            ui.label(egui::RichText::new("Click an application row to target it.").weak());
        }

        self.show_selected_application_actions(ui, selected_application.is_some());

        ui.add_space(8.0);
        ui.label(egui::RichText::new("Target interface").strong());
        let interfaces = self
            .snapshot
            .interfaces
            .iter()
            .map(|interface| interface.name.clone())
            .collect::<Vec<_>>();

        egui::ComboBox::from_id_salt("rate_limit_interface")
            .selected_text(if self.rate_limit_interface.is_empty() {
                "select interface"
            } else {
                &self.rate_limit_interface
            })
            .show_ui(ui, |ui| {
                for interface in &interfaces {
                    ui.selectable_value(
                        &mut self.rate_limit_interface,
                        interface.clone(),
                        interface,
                    );
                }
            });
        if is_loopback_interface(&self.rate_limit_interface) {
            ui.label(
                egui::RichText::new("lo only affects local loopback traffic")
                    .small()
                    .color(egui::Color32::from_rgb(230, 177, 83)),
            );
        }

        ui.horizontal(|ui| {
            ui.checkbox(&mut self.rate_limit_download_enabled, "Down");
            ui.add_enabled(
                self.rate_limit_download_enabled,
                egui::DragValue::new(&mut self.rate_limit_download_mbps)
                    .speed(1.0)
                    .range(0.1..=100_000.0)
                    .suffix(" Mbps"),
            );
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.rate_limit_upload_enabled, "Up");
            ui.add_enabled(
                self.rate_limit_upload_enabled,
                egui::DragValue::new(&mut self.rate_limit_upload_mbps)
                    .speed(1.0)
                    .range(0.1..=100_000.0)
                    .suffix(" Mbps"),
            );
        });

        ui.horizontal(|ui| {
            if ui.button("Apply Interface Limit").clicked() {
                self.apply_interface_limit_from_ui(ui.ctx());
            }
            if ui
                .button("Undo Interface")
                .on_hover_text("Remove Packet Gate rules from the selected interface.")
                .clicked()
            {
                self.undo_target_interface_rule(ui.ctx());
            }
        });
        ui.horizontal(|ui| {
            if ui.button("Copy Apply Cmd").clicked() {
                self.copy_privileged_rate_limit_command(ui.ctx());
            }
            if ui
                .button("Copy Undo Cmd")
                .on_hover_text("Copy the privileged command that removes Packet Gate rules.")
                .clicked()
            {
                self.copy_target_interface_clear_command(ui.ctx());
            }
        });

        if let Some(path) = &self.last_rate_limit_config_path {
            ui.label(
                egui::RichText::new(format!("Generated file: {}", path.display()))
                    .small()
                    .weak(),
            );
        }
    }

    fn show_daemon_controls(&mut self, ui: &mut egui::Ui) {
        section_heading(ui, "Daemon");
        ui.horizontal(|ui| {
            let running = self.daemon_is_running();
            if ui
                .add_enabled(!running, egui::Button::new("Start"))
                .on_hover_text("Start the local packet-gate daemon process.")
                .clicked()
            {
                self.start_daemon_process();
            }
            if ui
                .add_enabled(running, egui::Button::new("Stop"))
                .on_hover_text("Stop the daemon process started by this UI.")
                .clicked()
            {
                self.stop_daemon_process();
            }
            if ui.button("Status").clicked() {
                self.refresh_daemon_process();
                self.message = if self.daemon_is_running() {
                    "daemon process is running".to_owned()
                } else {
                    "daemon process is stopped".to_owned()
                };
            }
        });
        ui.label(if self.daemon_is_running() {
            egui::RichText::new("running").color(egui::Color32::from_rgb(124, 207, 186))
        } else {
            egui::RichText::new("stopped").weak()
        });

        ui.add_space(6.0);
        let logs_text = self.daemon_logs_text();
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Logs").strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add(egui::Button::new("<>").min_size(egui::vec2(30.0, 26.0)))
                    .on_hover_text("Open full logger")
                    .clicked()
                {
                    self.show_logger_window = true;
                }
                if ui
                    .add_enabled(!logs_text.is_empty(), egui::Button::new("Clear"))
                    .clicked()
                {
                    self.clear_daemon_logs();
                }
                if ui
                    .add_enabled(!logs_text.is_empty(), egui::Button::new("Copy"))
                    .on_hover_text("Copy all daemon logs")
                    .clicked()
                {
                    ui.ctx().copy_text(logs_text.clone());
                    self.message = "daemon logs copied".to_owned();
                }
            });
        });
        show_log_body(ui, &logs_text, Some(180.0), "daemon_logs_compact");
    }

    fn show_logger_popup(&mut self, context: &egui::Context) {
        if !self.show_logger_window {
            return;
        }

        let mut open = self.show_logger_window;
        let logs_text = self.daemon_logs_text();
        let log_count = self.daemon_log_count();

        egui::Window::new("Logger")
            .open(&mut open)
            .resizable(true)
            .default_size(egui::vec2(920.0, 560.0))
            .min_size(egui::vec2(520.0, 320.0))
            .show(context, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(format!("{log_count} lines")).weak());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!logs_text.is_empty(), egui::Button::new("Clear"))
                            .clicked()
                        {
                            self.clear_daemon_logs();
                            self.message = "daemon logs cleared".to_owned();
                        }
                        if ui
                            .add_enabled(!logs_text.is_empty(), egui::Button::new("Copy All"))
                            .clicked()
                        {
                            context.copy_text(logs_text.clone());
                            self.message = "daemon logs copied".to_owned();
                        }
                    });
                });
                ui.add_space(6.0);
                show_log_body(ui, &logs_text, None, "daemon_logs_popup");
            });

        self.show_logger_window = open;
    }

    fn daemon_is_running(&self) -> bool {
        self.daemon_process.is_some() || self.status.running
    }

    fn start_daemon_process(&mut self) {
        self.start_daemon_process_with_config(None);
    }

    fn start_daemon_process_with_config(&mut self, config_path: Option<&Path>) {
        self.refresh_daemon_process();
        if self.daemon_process.is_some() {
            self.message = "daemon process is already running".to_owned();
            return;
        }

        let executable = match std::env::current_exe() {
            Ok(path) => path,
            Err(error) => {
                self.message = format!("failed to locate current executable: {error}");
                return;
            }
        };

        let mut command = Command::new(executable);
        command.arg("daemon");
        if let Some(path) = config_path {
            command.arg("--config").arg(path);
        }

        let mut child = match command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(error) => {
                self.message = format!("failed to start daemon: {error}");
                return;
            }
        };

        append_daemon_log(
            &self.daemon_logs,
            config_path.map_or_else(
                || "daemon start requested".to_owned(),
                |path| format!("daemon start requested with config {}", path.display()),
            ),
        );
        if let Some(stdout) = child.stdout.take() {
            spawn_daemon_log_reader(stdout, "stdout", Arc::clone(&self.daemon_logs));
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_daemon_log_reader(stderr, "stderr", Arc::clone(&self.daemon_logs));
        }

        self.daemon_process = Some(ManagedDaemon { child });
        self.message = "daemon process started".to_owned();
    }

    fn stop_daemon_process(&mut self) {
        let Some(mut daemon) = self.daemon_process.take() else {
            return;
        };

        append_daemon_log(&self.daemon_logs, "daemon stop requested".to_owned());
        match daemon.child.kill() {
            Ok(()) => match daemon.child.wait() {
                Ok(status) => {
                    append_daemon_log(&self.daemon_logs, format!("daemon stopped with {status}"));
                    self.message = format!("daemon stopped with {status}");
                }
                Err(error) => {
                    append_daemon_log(
                        &self.daemon_logs,
                        format!("failed to wait for daemon: {error}"),
                    );
                    self.message = format!("failed to wait for daemon: {error}");
                }
            },
            Err(error) => {
                append_daemon_log(&self.daemon_logs, format!("failed to stop daemon: {error}"));
                self.message = format!("failed to stop daemon: {error}");
            }
        }
    }

    fn refresh_daemon_process(&mut self) {
        let finished = match self.daemon_process.as_mut() {
            Some(daemon) => match daemon.child.try_wait() {
                Ok(Some(status)) => Some(Ok(status)),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            },
            None => None,
        };

        match finished {
            Some(Ok(status)) => {
                append_daemon_log(&self.daemon_logs, format!("daemon exited with {status}"));
                self.daemon_process = None;
                self.message = format!("daemon exited with {status}");
            }
            Some(Err(error)) => {
                append_daemon_log(
                    &self.daemon_logs,
                    format!("failed to query daemon: {error}"),
                );
                self.daemon_process = None;
                self.message = format!("failed to query daemon: {error}");
            }
            None => {}
        }
    }

    fn daemon_logs_text(&self) -> String {
        self.daemon_logs
            .lock()
            .ok()
            .map(|logs| logs.iter().cloned().collect::<Vec<_>>().join("\n"))
            .unwrap_or_default()
    }

    fn daemon_log_count(&self) -> usize {
        self.daemon_logs.lock().ok().map_or(0, |logs| logs.len())
    }

    fn clear_daemon_logs(&self) {
        if let Ok(mut logs) = self.daemon_logs.lock() {
            logs.clear();
        }
    }

    fn show_selected_application_actions(&mut self, ui: &mut egui::Ui, app_selected: bool) {
        let button_width = sidebar_button_width(ui);

        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    app_selected,
                    egui::Button::new("Limit").min_size(egui::vec2(button_width, 28.0)),
                )
                .on_hover_text("Limit the selected app's currently active and newly observed sockets.")
                .clicked()
            {
                self.apply_selected_application_limit(ui.ctx(), false);
            }
            if ui
                .add_enabled(
                    app_selected,
                    egui::Button::new("Block").min_size(egui::vec2(button_width, 28.0)),
                )
                .on_hover_text("Drop traffic for the selected app's currently active and newly observed sockets.")
                .clicked()
            {
                self.apply_selected_application_limit(ui.ctx(), true);
            }
        });

        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    app_selected,
                    egui::Button::new("Only App").min_size(egui::vec2(button_width, 28.0)),
                )
                .on_hover_text(
                    "Block the selected interface and allow only this app's observed sockets.",
                )
                .clicked()
            {
                self.apply_selected_application_allowlist(ui.ctx());
            }
            if ui
                .add_enabled(
                    app_selected,
                    egui::Button::new("Undo Rule").min_size(egui::vec2(button_width, 28.0)),
                )
                .on_hover_text(
                    "Remove Packet Gate limit/block/only rules from this app's target interface.",
                )
                .clicked()
            {
                self.undo_selected_application_rule(ui.ctx());
            }
        });

        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    app_selected,
                    egui::Button::new("Copy Limit").min_size(egui::vec2(button_width, 28.0)),
                )
                .clicked()
            {
                self.copy_selected_application_command(ui.ctx(), false);
            }
            if ui
                .add_enabled(
                    app_selected,
                    egui::Button::new("Copy Block").min_size(egui::vec2(button_width, 28.0)),
                )
                .clicked()
            {
                self.copy_selected_application_command(ui.ctx(), true);
            }
        });

        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    app_selected,
                    egui::Button::new("Copy Only").min_size(egui::vec2(button_width, 28.0)),
                )
                .clicked()
            {
                self.copy_selected_application_allowlist_command(ui.ctx());
            }
            if ui
                .add_enabled(
                    app_selected,
                    egui::Button::new("Copy Undo").min_size(egui::vec2(button_width, 28.0)),
                )
                .clicked()
            {
                self.copy_selected_application_clear_command(ui.ctx());
            }
        });
    }

    fn selected_application(&self) -> Option<&ApplicationNetworkUsage> {
        let selected_id = self.selected_application_id.as_deref()?;
        self.snapshot
            .applications
            .iter()
            .find(|application| application_identity(application) == selected_id)
    }

    fn select_application(&mut self, application: &ApplicationNetworkUsage) {
        self.selected_application_id = Some(application_identity(application));
        if let Some(interface) = preferred_application_interface(application) {
            self.rate_limit_interface = interface.to_owned();
        }
    }

    fn ensure_rate_limit_interface(&mut self) {
        if self.rate_limit_interface.is_empty() {
            self.rate_limit_interface = preferred_rate_limit_interface(&self.snapshot.interfaces);
        }
    }

    fn apply_interface_limit_from_ui(&mut self, context: &egui::Context) {
        let path = match self.write_rate_limit_config() {
            Ok(path) => path,
            Err(error) => {
                self.message = error;
                return;
            }
        };

        self.start_or_copy_privileged_config(context, &path, "interface rate limit");
    }

    fn apply_selected_application_limit(&mut self, context: &egui::Context, block: bool) {
        let Some(application) = self.selected_application().cloned() else {
            self.message = "click an application row before applying an app rule".to_owned();
            return;
        };
        self.apply_application_limit(context, &application, block);
    }

    fn apply_application_limit(
        &mut self,
        context: &egui::Context,
        application: &ApplicationNetworkUsage,
        block: bool,
    ) {
        self.select_application(application);
        let path = match self.write_application_config(application, block) {
            Ok(path) => path,
            Err(error) => {
                self.message = error;
                return;
            }
        };

        let action = if block { "app block" } else { "app rate limit" };
        self.start_or_copy_privileged_config(context, &path, action);
    }

    fn apply_selected_application_allowlist(&mut self, context: &egui::Context) {
        let Some(application) = self.selected_application().cloned() else {
            self.message = "click an application row before applying only-app mode".to_owned();
            return;
        };
        self.apply_application_allowlist(context, &application);
    }

    fn apply_application_allowlist(
        &mut self,
        context: &egui::Context,
        application: &ApplicationNetworkUsage,
    ) {
        self.select_application(application);
        let path = match self.write_application_allowlist_config(application) {
            Ok(path) => path,
            Err(error) => {
                self.message = error;
                return;
            }
        };

        self.start_or_copy_privileged_config(context, &path, "only-app rule");
    }

    fn start_or_copy_privileged_config(
        &mut self,
        context: &egui::Context,
        path: &Path,
        action: &str,
    ) {
        if !can_apply_rate_limits_directly() {
            context.copy_text(privileged_daemon_command_text(Some(path)));
            append_daemon_log(
                &self.daemon_logs,
                format!(
                    "{action} requires {}; privileged command copied",
                    privilege_label()
                ),
            );
            self.message = format!(
                "{action} needs {}; privileged command copied",
                privilege_label()
            );
            return;
        }

        if self.daemon_process.is_some() {
            self.stop_daemon_process();
        }
        self.start_daemon_process_with_config(Some(path));
    }

    fn undo_target_interface_rule(&mut self, context: &egui::Context) {
        self.ensure_rate_limit_interface();
        let interface = self.rate_limit_interface.trim().to_owned();
        if interface.is_empty() {
            self.message = "select an interface before undoing a rule".to_owned();
            return;
        }

        self.clear_interface_rules(context, &interface, "interface undo");
    }

    fn copy_target_interface_clear_command(&mut self, context: &egui::Context) {
        self.ensure_rate_limit_interface();
        let interface = self.rate_limit_interface.trim().to_owned();
        if interface.is_empty() {
            self.message = "select an interface before copying an undo command".to_owned();
            return;
        }

        self.copy_clear_command_for_interface(context, &interface);
    }

    fn undo_selected_application_rule(&mut self, context: &egui::Context) {
        let Some(application) = self.selected_application().cloned() else {
            self.message = "click an application row before undoing an app rule".to_owned();
            return;
        };
        self.undo_application_rule(context, &application);
    }

    fn undo_application_rule(
        &mut self,
        context: &egui::Context,
        application: &ApplicationNetworkUsage,
    ) {
        self.select_application(application);
        let Some(interface) = self.interface_for_application_rule(application) else {
            self.message =
                "select the interface that has Packet Gate rules before undoing".to_owned();
            return;
        };

        self.clear_interface_rules(context, &interface, "app rule undo");
    }

    fn clear_interface_rules(&mut self, context: &egui::Context, interface: &str, action: &str) {
        if !can_apply_rate_limits_directly() {
            context.copy_text(privileged_clear_limits_command_text(interface));
            self.remove_interface_policies(interface);
            append_daemon_log(
                &self.daemon_logs,
                format!(
                    "{action} requires {}; privileged undo command copied for interface {interface}; local rule marker removed",
                    privilege_label()
                ),
            );
            self.message = format!(
                "{action} needs {}; privileged undo command copied for {interface}; local rule marker removed",
                privilege_label()
            );
            return;
        }

        if self.daemon_process.is_some() {
            self.stop_daemon_process();
        }

        append_daemon_log(
            &self.daemon_logs,
            format!("clear limits requested for interface {interface}"),
        );
        match platform::clear_interface_rate_limit(interface) {
            Ok(()) => {
                self.remove_interface_policies(interface);
                self.message = format!("cleared Packet Gate rules on {interface}");
            }
            Err(error) => {
                append_daemon_log(
                    &self.daemon_logs,
                    format!("failed to clear limits on {interface}: {error}"),
                );
                self.message = format!(
                    "failed to clear limits on {interface}: {error}; copy the undo command and run it with {}",
                    privilege_label()
                );
            }
        }
    }

    fn remove_interface_policies(&mut self, interface: &str) {
        self.config
            .policies
            .retain(|policy| policy.interface.as_deref() != Some(interface));
        if self.config.policies.is_empty() {
            self.last_rate_limit_config_path = None;
        }
    }

    fn copy_selected_application_command(&mut self, context: &egui::Context, block: bool) {
        let path = match self.write_selected_application_config(block) {
            Ok(path) => path,
            Err(error) => {
                self.message = error;
                return;
            }
        };

        context.copy_text(privileged_daemon_command_text(Some(&path)));
        self.message = if block {
            "privileged app block command copied".to_owned()
        } else {
            "privileged app rate-limit command copied".to_owned()
        };
    }

    fn copy_selected_application_allowlist_command(&mut self, context: &egui::Context) {
        let Some(application) = self.selected_application().cloned() else {
            self.message = "click an application row before copying an only-app command".to_owned();
            return;
        };
        let path = match self.write_application_allowlist_config(&application) {
            Ok(path) => path,
            Err(error) => {
                self.message = error;
                return;
            }
        };

        context.copy_text(privileged_daemon_command_text(Some(&path)));
        self.message = "privileged only-app command copied".to_owned();
    }

    fn copy_selected_application_clear_command(&mut self, context: &egui::Context) {
        let Some(application) = self.selected_application().cloned() else {
            self.message = "click an application row before copying an undo command".to_owned();
            return;
        };
        self.copy_application_clear_command(context, &application);
    }

    fn copy_application_clear_command(
        &mut self,
        context: &egui::Context,
        application: &ApplicationNetworkUsage,
    ) {
        self.select_application(application);
        let Some(interface) = self.interface_for_application_rule(application) else {
            self.message =
                "select the interface that has Packet Gate rules before copying".to_owned();
            return;
        };

        context.copy_text(privileged_clear_limits_command_text(&interface));
        self.message = format!("privileged undo command copied for {interface}");
    }

    fn copy_clear_command_for_interface(&mut self, context: &egui::Context, interface: &str) {
        context.copy_text(privileged_clear_limits_command_text(interface));
        self.message = format!("privileged undo command copied for {interface}");
    }

    fn copy_privileged_rate_limit_command(&mut self, context: &egui::Context) {
        let path = match self.write_rate_limit_config() {
            Ok(path) => path,
            Err(error) => {
                self.message = error;
                return;
            }
        };

        let command = privileged_daemon_command_text(Some(&path));
        context.copy_text(command);
        self.message = "privileged rate-limit command copied".to_owned();
    }

    fn write_rate_limit_config(&mut self) -> Result<PathBuf, String> {
        let config = build_interface_rate_limit_config(
            &self.rate_limit_interface,
            self.config.cleanup_on_exit,
            self.config.sample_interval_ms,
            self.rate_limit_download_enabled,
            self.rate_limit_download_mbps,
            self.rate_limit_upload_enabled,
            self.rate_limit_upload_mbps,
        )?;
        let text = toml::to_string_pretty(&config)
            .map_err(|error| format!("failed to serialize rate-limit config: {error}"))?;
        let path = generated_temp_config_path("packet-gate-ui-rate-limit");
        fs::write(&path, text).map_err(|error| {
            format!(
                "failed to write rate-limit config '{}': {error}",
                path.display()
            )
        })?;

        self.config = config;
        self.last_rate_limit_config_path = Some(path.clone());
        Ok(path)
    }

    fn write_selected_application_config(&mut self, block: bool) -> Result<PathBuf, String> {
        let application = self
            .selected_application()
            .cloned()
            .ok_or_else(|| "click an application row before applying an app rule".to_owned())?;
        self.write_application_config(&application, block)
    }

    fn write_application_config(
        &mut self,
        application: &ApplicationNetworkUsage,
        block: bool,
    ) -> Result<PathBuf, String> {
        self.select_application(application);
        let draft = self.rate_limit_draft(block);
        let config = build_application_rate_limit_config(application, &draft)?;
        self.write_generated_config(config, "packet-gate-ui-app-rate-limit.toml")
    }

    fn write_application_allowlist_config(
        &mut self,
        application: &ApplicationNetworkUsage,
    ) -> Result<PathBuf, String> {
        self.select_application(application);
        let draft = self.rate_limit_draft(false);
        let config = build_application_allowlist_config(application, &draft)?;
        self.write_generated_config(config, "packet-gate-ui-app-allowlist.toml")
    }

    fn rate_limit_draft(&self, block: bool) -> RateLimitDraft {
        RateLimitDraft {
            interface: self.rate_limit_interface.clone(),
            cleanup_on_exit: self.config.cleanup_on_exit,
            sample_interval_ms: self.config.sample_interval_ms,
            block,
            download_enabled: self.rate_limit_download_enabled,
            download_mbps: self.rate_limit_download_mbps,
            upload_enabled: self.rate_limit_upload_enabled,
            upload_mbps: self.rate_limit_upload_mbps,
        }
    }

    fn write_generated_config(
        &mut self,
        config: Config,
        filename: &str,
    ) -> Result<PathBuf, String> {
        let text = toml::to_string_pretty(&config)
            .map_err(|error| format!("failed to serialize rate-limit config: {error}"))?;
        let path = generated_temp_config_path(filename);
        fs::write(&path, text).map_err(|error| {
            format!(
                "failed to write rate-limit config '{}': {error}",
                path.display()
            )
        })?;

        self.config = config;
        self.last_rate_limit_config_path = Some(path.clone());
        Ok(path)
    }

    fn show_totals(&self, ui: &mut egui::Ui) {
        let download_bps = self
            .interface_rates
            .iter()
            .map(|interface| interface.download_bps)
            .sum::<u64>();
        let upload_bps = self
            .interface_rates
            .iter()
            .map(|interface| interface.upload_bps)
            .sum::<u64>();
        let total_bytes = self
            .snapshot
            .interfaces
            .iter()
            .map(|interface| interface.rx_bytes + interface.tx_bytes)
            .sum::<u64>();

        let metrics = [
            ("Down", format_rate(download_bps)),
            ("Up", format_rate(upload_bps)),
            ("Current", format_rate(download_bps + upload_bps)),
            ("Total", format_bytes(total_bytes)),
            (
                "Active sockets",
                self.snapshot.observed_sockets().to_string(),
            ),
        ];

        ui.columns(metrics.len(), |columns| {
            for (column, (label, value)) in columns.iter_mut().zip(metrics.iter()) {
                metric(column, label, value);
            }
        });
    }

    fn show_monitoring_tabs(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(
                &mut self.monitoring_tab,
                MonitoringTab::Applications,
                "Applications",
            );
            ui.selectable_value(
                &mut self.monitoring_tab,
                MonitoringTab::Interfaces,
                "Interfaces",
            );
        });
        ui.separator();
        ui.add_space(8.0);

        match self.monitoring_tab {
            MonitoringTab::Applications => self.show_applications(ui),
            MonitoringTab::Interfaces => self.show_interfaces(ui),
        }
    }

    fn show_interfaces(&self, ui: &mut egui::Ui) {
        section_heading(ui, "Interfaces");

        let max_current_bps = self
            .interface_rates
            .iter()
            .map(InterfaceRate::current_bps)
            .max()
            .unwrap_or(0);

        egui::Grid::new("interfaces")
            .striped(true)
            .num_columns(5)
            .spacing([20.0, 8.0])
            .show(ui, |ui| {
                ui.strong("Interface");
                ui.strong("Down");
                ui.strong("Up");
                ui.strong("Total");
                ui.strong("Current");
                ui.end_row();

                for interface in &self.interface_rates {
                    ui.monospace(&interface.name);
                    ui.monospace(format_rate(interface.download_bps));
                    ui.monospace(format_rate(interface.upload_bps));
                    ui.monospace(format_bytes(interface.total_bytes));
                    ui.add(usage_bar(
                        progress_fraction(interface.current_bps(), max_current_bps),
                        &format_rate(interface.current_bps()),
                    ));
                    ui.end_row();
                }
            });
    }

    fn show_applications(&mut self, ui: &mut egui::Ui) {
        if self.snapshot.packet_metering_available {
            callout(ui, false, |ui| {
                ui.label("Per-application speed is measured from packet headers only.");
            });
        } else {
            callout(ui, true, |ui| {
                ui.label("Per-application speed needs elevated packet-meter access.");
            });
        }
        ui.add_space(10.0);
        section_heading(ui, "Applications");
        self.show_application_filters(ui);

        let applications = self
            .filtered_applications()
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        let max_current = applications
            .iter()
            .map(application_activity_value)
            .max()
            .unwrap_or(0);
        let max_total = applications
            .iter()
            .map(application_total_bytes)
            .max()
            .unwrap_or(0);

        egui::ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("applications")
                .striped(true)
                .num_columns(application_grid_column_count(
                    self.show_application_type_column,
                    self.show_application_download_column,
                    self.show_application_upload_column,
                    self.show_application_current_column,
                    self.show_application_total_column,
                    self.show_application_sockets_column,
                    self.show_application_pids_column,
                ))
                .spacing([18.0, 8.0])
                .show(ui, |ui| {
                    sort_header(
                        ui,
                        "Application",
                        SortColumn::Name,
                        &mut self.sort_column,
                        &mut self.sort_descending,
                    );
                    sort_header(
                        ui,
                        "Rule",
                        SortColumn::Rule,
                        &mut self.sort_column,
                        &mut self.sort_descending,
                    );
                    if self.show_application_type_column {
                        sort_header(
                            ui,
                            "Type",
                            SortColumn::Kind,
                            &mut self.sort_column,
                            &mut self.sort_descending,
                        );
                    }
                    if self.show_application_download_column {
                        sort_header(
                            ui,
                            "Down",
                            SortColumn::Download,
                            &mut self.sort_column,
                            &mut self.sort_descending,
                        );
                    }
                    if self.show_application_upload_column {
                        sort_header(
                            ui,
                            "Up",
                            SortColumn::Upload,
                            &mut self.sort_column,
                            &mut self.sort_descending,
                        );
                    }
                    if self.show_application_current_column {
                        sort_header(
                            ui,
                            "Current",
                            SortColumn::Current,
                            &mut self.sort_column,
                            &mut self.sort_descending,
                        );
                    }
                    if self.show_application_total_column {
                        sort_header(
                            ui,
                            "Total",
                            SortColumn::Total,
                            &mut self.sort_column,
                            &mut self.sort_descending,
                        );
                    }
                    if self.show_application_sockets_column {
                        sort_header(
                            ui,
                            "Sockets",
                            SortColumn::Sockets,
                            &mut self.sort_column,
                            &mut self.sort_descending,
                        );
                    }
                    if self.show_application_pids_column {
                        ui.strong("PIDs");
                    }
                    ui.strong("Actions");
                    ui.end_row();

                    let metering_available = self.snapshot.packet_metering_available;
                    for application in &applications {
                        let identity = application_identity(application);
                        let selected = self
                            .selected_application_id
                            .as_deref()
                            .is_some_and(|selected| selected == identity.as_str());
                        if ui.selectable_label(selected, &application.name).clicked() {
                            self.select_application(application);
                        }
                        let indicator = self.application_policy_indicator(application);
                        policy_state_badge(ui, &indicator);
                        if self.show_application_type_column {
                            ui.monospace(application.program_kind.to_string());
                        }
                        if self.show_application_download_column {
                            ui.monospace(format_application_rate(
                                application.download_bps,
                                metering_available,
                            ));
                        }
                        if self.show_application_upload_column {
                            ui.monospace(format_application_rate(
                                application.upload_bps,
                                metering_available,
                            ));
                        }
                        if self.show_application_current_column {
                            ui.add(usage_bar(
                                progress_fraction(
                                    application_activity_value(application),
                                    max_current,
                                ),
                                &format_application_usage(application, metering_available),
                            ));
                        }
                        if self.show_application_total_column {
                            ui.add(usage_bar(
                                progress_fraction(application_total_bytes(application), max_total),
                                &format_application_total(application, metering_available),
                            ));
                        }
                        if self.show_application_sockets_column {
                            ui.monospace(application.active_sockets.to_string());
                        }
                        if self.show_application_pids_column {
                            ui.monospace(format_pids(&application.pids));
                        }
                        ui.horizontal(|ui| {
                            if ui
                                .small_button("Limit")
                                .on_hover_text("Limit this application's network traffic.")
                                .clicked()
                            {
                                self.apply_application_limit(ui.ctx(), application, false);
                            }
                            if ui
                                .small_button("Block")
                                .on_hover_text("Block this application's network traffic.")
                                .clicked()
                            {
                                self.apply_application_limit(ui.ctx(), application, true);
                            }
                            if ui
                                .small_button("Only")
                                .on_hover_text(
                                    "Block the selected interface and allow only this app.",
                                )
                                .clicked()
                            {
                                self.apply_application_allowlist(ui.ctx(), application);
                            }
                            if ui
                                .add_enabled(
                                    indicator.state != ApplicationPolicyState::None,
                                    egui::Button::new("Undo"),
                                )
                                .on_hover_text(
                                    "Remove Packet Gate rules from this app's target interface.",
                                )
                                .clicked()
                            {
                                self.undo_application_rule(ui.ctx(), application);
                            }
                        });
                        ui.end_row();
                    }
                });
        });
    }

    fn show_application_filters(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.add_sized(
                [320.0, 30.0],
                egui::TextEdit::singleline(&mut self.search).hint_text("Search applications"),
            );
            ui.checkbox(&mut self.show_user_programs, "User");
            let system_label = if self.system_filter_needs_privilege() {
                format!("System (needs {})", privilege_label())
            } else {
                "System".to_owned()
            };
            ui.checkbox(&mut self.show_system_programs, system_label)
                .on_hover_text(
                    "System process visibility and per-app speeds may require elevated privileges.",
                );
            ui.label(egui::RichText::new("Rules").weak());
            egui::ComboBox::from_id_salt("application_rule_filter")
                .selected_text(self.rule_filter.label())
                .show_ui(ui, |ui| {
                    for filter in ApplicationRuleFilter::ALL {
                        ui.selectable_value(&mut self.rule_filter, filter, filter.label());
                    }
                });
            ui.separator();
            ui.label(egui::RichText::new("Columns").weak());
            let mut reset_sort = false;
            reset_sort |= column_visibility_checkbox(
                ui,
                &mut self.show_application_type_column,
                "Type",
                self.sort_column,
                SortColumn::Kind,
            );
            reset_sort |= column_visibility_checkbox(
                ui,
                &mut self.show_application_download_column,
                "Down",
                self.sort_column,
                SortColumn::Download,
            );
            reset_sort |= column_visibility_checkbox(
                ui,
                &mut self.show_application_upload_column,
                "Up",
                self.sort_column,
                SortColumn::Upload,
            );
            reset_sort |= column_visibility_checkbox(
                ui,
                &mut self.show_application_current_column,
                "Current",
                self.sort_column,
                SortColumn::Current,
            );
            reset_sort |= column_visibility_checkbox(
                ui,
                &mut self.show_application_total_column,
                "Total",
                self.sort_column,
                SortColumn::Total,
            );
            reset_sort |= column_visibility_checkbox(
                ui,
                &mut self.show_application_sockets_column,
                "Sockets",
                self.sort_column,
                SortColumn::Sockets,
            );
            ui.checkbox(&mut self.show_application_pids_column, "PIDs");
            if reset_sort {
                self.reset_application_sort_to_visible_column();
            }
        });
        ui.add_space(8.0);
    }

    fn filtered_applications(&self) -> Vec<&ApplicationNetworkUsage> {
        let query = self.search.trim().to_ascii_lowercase();
        let mut applications = self
            .snapshot
            .applications
            .iter()
            .filter(|application| self.kind_visible(application.program_kind))
            .filter(|application| application_matches_query(application, &query))
            .filter(|application| {
                self.rule_filter
                    .matches(self.application_policy_indicator(application).state)
            })
            .collect::<Vec<_>>();

        applications.sort_by(|left, right| self.compare_application_rows(left, right));
        if self.sort_descending {
            applications.reverse();
        }

        applications
    }

    fn kind_visible(&self, kind: ProgramKind) -> bool {
        match kind {
            ProgramKind::User => self.show_user_programs,
            ProgramKind::System => self.show_system_programs,
        }
    }

    fn system_filter_needs_privilege(&self) -> bool {
        self.snapshot.requires_elevation || !self.snapshot.packet_metering_available
    }

    fn compare_application_rows(
        &self,
        left: &ApplicationNetworkUsage,
        right: &ApplicationNetworkUsage,
    ) -> Ordering {
        let ordering = match self.sort_column {
            SortColumn::Rule => rule_sort_rank(self.application_policy_indicator(left).state).cmp(
                &rule_sort_rank(self.application_policy_indicator(right).state),
            ),
            column => compare_applications(left, right, column),
        };

        ordering.then_with(|| left.name.cmp(&right.name))
    }

    fn reset_application_sort_to_visible_column(&mut self) {
        self.sort_column = if self.show_application_current_column {
            SortColumn::Current
        } else if self.show_application_total_column {
            SortColumn::Total
        } else if self.show_application_download_column {
            SortColumn::Download
        } else if self.show_application_upload_column {
            SortColumn::Upload
        } else if self.show_application_type_column {
            SortColumn::Kind
        } else {
            SortColumn::Rule
        };
        self.sort_descending = true;
    }

    fn application_policy_indicator(
        &self,
        application: &ApplicationNetworkUsage,
    ) -> ApplicationPolicyIndicator {
        let mut limited = None;
        let mut blocked_by_interface = None;
        for policy in self.config.policies.iter().filter(|policy| policy.enabled) {
            if !policy_targets_application(policy, application) {
                if policy_is_interface_wide_block(policy) {
                    blocked_by_interface = Some(ApplicationPolicyIndicator {
                        state: ApplicationPolicyState::Blocked,
                        detail: policy_rule_detail(policy),
                    });
                }
                continue;
            }

            let detail = policy_rule_detail(policy);
            if policy.allow {
                return ApplicationPolicyIndicator {
                    state: ApplicationPolicyState::Allowed,
                    detail,
                };
            }
            if policy.block {
                return ApplicationPolicyIndicator {
                    state: ApplicationPolicyState::Blocked,
                    detail,
                };
            }
            if policy.has_rate() {
                limited = Some(ApplicationPolicyIndicator {
                    state: ApplicationPolicyState::Limited,
                    detail,
                });
            }
        }

        limited
            .or(blocked_by_interface)
            .unwrap_or_else(|| ApplicationPolicyIndicator {
                state: ApplicationPolicyState::None,
                detail: "No Packet Gate app rule configured.".to_owned(),
            })
    }

    fn interface_for_application_rule(
        &mut self,
        application: &ApplicationNetworkUsage,
    ) -> Option<String> {
        if let Some(interface) = self
            .config
            .policies
            .iter()
            .filter(|policy| policy.enabled && policy_targets_application(policy, application))
            .find_map(|policy| policy.interface.as_ref())
            .filter(|interface| !interface.trim().is_empty())
        {
            return Some(interface.trim().to_owned());
        }

        if let Some(interface) = self
            .config
            .policies
            .iter()
            .filter(|policy| policy.enabled)
            .find_map(|policy| policy.interface.as_ref())
            .filter(|interface| !interface.trim().is_empty())
        {
            return Some(interface.trim().to_owned());
        }

        self.ensure_rate_limit_interface();
        let interface = self.rate_limit_interface.trim();
        if interface.is_empty() {
            None
        } else {
            Some(interface.to_owned())
        }
    }

    fn show_scale_controls(&mut self, ui: &mut egui::Ui) {
        ui.label(egui::RichText::new("UI").weak());
        if ui.button("-").on_hover_text("Smaller UI").clicked() {
            self.ui_scale = stepped_scale(self.ui_scale, -0.1);
        }
        ui.monospace(format!("{:.0}%", self.ui_scale * 100.0));
        if ui.button("+").on_hover_text("Larger UI").clicked() {
            self.ui_scale = stepped_scale(self.ui_scale, 0.1);
        }
    }
}

struct ManagedDaemon {
    child: Child,
}

#[derive(Clone, Debug)]
struct RateLimitDraft {
    interface: String,
    cleanup_on_exit: bool,
    sample_interval_ms: u64,
    block: bool,
    download_enabled: bool,
    download_mbps: f64,
    upload_enabled: bool,
    upload_mbps: f64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InterfaceRate {
    name: String,
    download_bps: u64,
    upload_bps: u64,
    total_bytes: u64,
}

impl InterfaceRate {
    fn current_bps(&self) -> u64 {
        self.download_bps + self.upload_bps
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MonitoringTab {
    Applications,
    Interfaces,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SortColumn {
    Name,
    Rule,
    Kind,
    Download,
    Upload,
    Current,
    Total,
    Sockets,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplicationRuleFilter {
    All,
    None,
    Allowed,
    Limited,
    Blocked,
}

impl ApplicationRuleFilter {
    const ALL: [Self; 5] = [
        Self::All,
        Self::None,
        Self::Allowed,
        Self::Limited,
        Self::Blocked,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::All => "All rules",
            Self::None => "No rule",
            Self::Allowed => "Allowed",
            Self::Limited => "Limited",
            Self::Blocked => "Blocked",
        }
    }

    fn matches(self, state: ApplicationPolicyState) -> bool {
        match self {
            Self::All => true,
            Self::None => state == ApplicationPolicyState::None,
            Self::Allowed => state == ApplicationPolicyState::Allowed,
            Self::Limited => state == ApplicationPolicyState::Limited,
            Self::Blocked => state == ApplicationPolicyState::Blocked,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplicationPolicyState {
    None,
    Allowed,
    Limited,
    Blocked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ApplicationPolicyIndicator {
    state: ApplicationPolicyState,
    detail: String,
}

pub fn run() -> Result<(), AppError> {
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        viewport: egui::ViewportBuilder::default().with_inner_size([1120.0, 780.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Packet Gate",
        options,
        Box::new(|_creation_context| Ok(Box::<PacketGateApp>::default())),
    )
    .map_err(|error| AppError::Ui(error.to_string()))
}

fn zero_interface_rates(interfaces: &[InterfaceCounters]) -> Vec<InterfaceRate> {
    interfaces
        .iter()
        .map(|interface| InterfaceRate {
            name: interface.name.clone(),
            download_bps: 0,
            upload_bps: 0,
            total_bytes: interface.rx_bytes + interface.tx_bytes,
        })
        .collect()
}

fn preferred_rate_limit_interface(interfaces: &[InterfaceCounters]) -> String {
    interfaces
        .iter()
        .find(|interface| {
            !is_loopback_interface(&interface.name)
                && interface.rx_bytes.saturating_add(interface.tx_bytes) > 0
        })
        .or_else(|| {
            interfaces
                .iter()
                .find(|interface| !is_loopback_interface(&interface.name))
        })
        .or_else(|| interfaces.first())
        .map(|interface| interface.name.clone())
        .unwrap_or_default()
}

fn is_loopback_interface(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "lo" || name.starts_with("lo:") || name.contains("loopback")
}

fn calculate_interface_rates(
    previous: &[InterfaceCounters],
    current: &[InterfaceCounters],
    elapsed: Duration,
) -> Vec<InterfaceRate> {
    let elapsed_seconds = elapsed.as_secs_f64().max(0.001);
    current
        .iter()
        .map(|interface| {
            let previous = previous
                .iter()
                .find(|previous| previous.name == interface.name);
            let (download_bps, upload_bps) = previous
                .map(|previous| {
                    (
                        bytes_per_second(previous.rx_bytes, interface.rx_bytes, elapsed_seconds),
                        bytes_per_second(previous.tx_bytes, interface.tx_bytes, elapsed_seconds),
                    )
                })
                .unwrap_or((0, 0));

            InterfaceRate {
                name: interface.name.clone(),
                download_bps,
                upload_bps,
                total_bytes: interface.rx_bytes + interface.tx_bytes,
            }
        })
        .collect()
}

fn calculate_application_rates(
    previous: &[ApplicationNetworkUsage],
    current: &mut [ApplicationNetworkUsage],
    elapsed: Duration,
    metering_available: bool,
) {
    if !metering_available {
        return;
    }

    let elapsed_seconds = elapsed.as_secs_f64().max(0.001);
    for application in current {
        let previous = previous
            .iter()
            .find(|previous| application_identity(previous) == application_identity(application));
        let current_download_bytes = application.download_bytes;
        let current_upload_bytes = application.upload_bytes;

        let (download_bps, upload_bps) = previous
            .map(|previous| {
                (
                    bytes_per_second(
                        previous.download_bytes,
                        current_download_bytes,
                        elapsed_seconds,
                    ),
                    bytes_per_second(previous.upload_bytes, current_upload_bytes, elapsed_seconds),
                )
            })
            .unwrap_or((0, 0));

        if let Some(previous) = previous {
            application.download_bytes = application.download_bytes.max(previous.download_bytes);
            application.upload_bytes = application.upload_bytes.max(previous.upload_bytes);
        }

        application.download_bps = Some(download_bps);
        application.upload_bps = Some(upload_bps);
    }
}

fn merge_application_history(
    previous: &[ApplicationNetworkUsage],
    current: &mut Vec<ApplicationNetworkUsage>,
    elapsed: Duration,
    metering_available: bool,
) {
    calculate_application_rates(previous, current, elapsed, metering_available);

    let current_identities = current
        .iter()
        .map(application_identity)
        .collect::<HashSet<_>>();

    for previous_application in previous {
        if current_identities.contains(&application_identity(previous_application)) {
            continue;
        }

        let mut retained = previous_application.clone();
        retained.active_sockets = 0;
        if metering_available {
            retained.download_bps = Some(0);
            retained.upload_bps = Some(0);
        } else {
            retained.download_bps = None;
            retained.upload_bps = None;
        }
        current.push(retained);
    }
}

fn bytes_per_second(previous: u64, current: u64, elapsed_seconds: f64) -> u64 {
    if current < previous {
        return 0;
    }

    ((current - previous) as f64 / elapsed_seconds).round() as u64
}

fn spawn_daemon_log_reader(
    stream: impl Read + Send + 'static,
    label: &'static str,
    logs: Arc<Mutex<VecDeque<String>>>,
) {
    thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines() {
            match line {
                Ok(line) => append_daemon_log(&logs, format!("{label}: {line}")),
                Err(error) => {
                    append_daemon_log(&logs, format!("{label}: failed to read log: {error}"));
                    break;
                }
            }
        }
    });
}

fn append_daemon_log(logs: &Arc<Mutex<VecDeque<String>>>, line: String) {
    if let Ok(mut logs) = logs.lock() {
        logs.push_back(line);
        while logs.len() > MAX_DAEMON_LOG_LINES {
            let _removed = logs.pop_front();
        }
    }
}

fn show_log_body(
    ui: &mut egui::Ui,
    logs_text: &str,
    max_height: Option<f32>,
    id_salt: &'static str,
) {
    egui::Frame::new()
        .fill(egui::Color32::from_rgb(18, 21, 23))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(58, 66, 69)))
        .corner_radius(egui::CornerRadius::same(7))
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let scroll_height = max_height.unwrap_or_else(|| ui.available_height().max(180.0));
            egui::ScrollArea::both()
                .id_salt(id_salt)
                .max_height(scroll_height)
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if logs_text.is_empty() {
                        ui.label(egui::RichText::new("no daemon logs yet").weak());
                    } else {
                        let mut log_view = logs_text;
                        ui.add(
                            egui::TextEdit::multiline(&mut log_view)
                                .id_salt(id_salt)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .cursor_at_end(false)
                                .background_color(egui::Color32::TRANSPARENT),
                        );
                    }
                });
        });
}

fn build_interface_rate_limit_config(
    interface: &str,
    cleanup_on_exit: bool,
    sample_interval_ms: u64,
    download_enabled: bool,
    download_mbps: f64,
    upload_enabled: bool,
    upload_mbps: f64,
) -> Result<Config, String> {
    let interface = interface.trim();
    if interface.is_empty() {
        return Err("select a network interface before applying a limit".to_owned());
    }
    if !download_enabled && !upload_enabled {
        return Err("enable at least one download or upload limit".to_owned());
    }

    let download_bps = if download_enabled {
        Some(mbps_to_bps("download", download_mbps)?)
    } else {
        None
    };
    let upload_bps = if upload_enabled {
        Some(mbps_to_bps("upload", upload_mbps)?)
    } else {
        None
    };

    let config = Config {
        cleanup_on_exit,
        sample_interval_ms,
        policies: vec![RateLimitPolicy {
            name: "UI interface cap".to_owned(),
            enabled: true,
            block: false,
            allow: false,
            interface: Some(interface.to_owned()),
            process_name: None,
            app_path: None,
            remote_ip: None,
            remote_port: None,
            protocol: Some(Protocol::Any),
            download_bps,
            upload_bps,
        }],
    };
    config.validate().map_err(|error| error.to_string())?;
    Ok(config)
}

fn build_application_rate_limit_config(
    application: &ApplicationNetworkUsage,
    draft: &RateLimitDraft,
) -> Result<Config, String> {
    let interface = draft.interface.trim();
    if interface.is_empty() {
        return Err("select a network interface before applying an app rule".to_owned());
    }
    if !draft.block && !draft.download_enabled && !draft.upload_enabled {
        return Err("enable at least one download or upload limit".to_owned());
    }

    let download_bps = if !draft.block && draft.download_enabled {
        Some(mbps_to_bps("download", draft.download_mbps)?)
    } else {
        None
    };
    let upload_bps = if !draft.block && draft.upload_enabled {
        Some(mbps_to_bps("upload", draft.upload_mbps)?)
    } else {
        None
    };
    let (process_name, app_path) = application_target(application);

    let config = Config {
        cleanup_on_exit: draft.cleanup_on_exit,
        sample_interval_ms: draft.sample_interval_ms,
        policies: vec![RateLimitPolicy {
            name: policy_name_for_application(&application.name),
            enabled: true,
            block: draft.block,
            allow: false,
            interface: Some(interface.to_owned()),
            process_name,
            app_path,
            remote_ip: None,
            remote_port: None,
            protocol: Some(Protocol::Any),
            download_bps,
            upload_bps,
        }],
    };
    config.validate().map_err(|error| error.to_string())?;
    Ok(config)
}

fn build_application_allowlist_config(
    application: &ApplicationNetworkUsage,
    draft: &RateLimitDraft,
) -> Result<Config, String> {
    let interface = draft.interface.trim();
    if interface.is_empty() {
        return Err("select a network interface before applying only-app mode".to_owned());
    }

    let (process_name, app_path) = application_target(application);
    let config = Config {
        cleanup_on_exit: draft.cleanup_on_exit,
        sample_interval_ms: draft.sample_interval_ms,
        policies: vec![
            RateLimitPolicy {
                name: "Block all traffic".to_owned(),
                enabled: true,
                block: true,
                allow: false,
                interface: Some(interface.to_owned()),
                process_name: None,
                app_path: None,
                remote_ip: None,
                remote_port: None,
                protocol: Some(Protocol::Any),
                download_bps: None,
                upload_bps: None,
            },
            RateLimitPolicy {
                name: policy_name_for_application(&application.name),
                enabled: true,
                block: false,
                allow: true,
                interface: Some(interface.to_owned()),
                process_name,
                app_path,
                remote_ip: None,
                remote_port: None,
                protocol: Some(Protocol::Any),
                download_bps: None,
                upload_bps: None,
            },
        ],
    };
    config.validate().map_err(|error| error.to_string())?;
    Ok(config)
}

fn application_target(application: &ApplicationNetworkUsage) -> (Option<String>, Option<PathBuf>) {
    match &application.app_path {
        Some(path) => (None, Some(path.clone())),
        None => (Some(application.name.clone()), None),
    }
}

fn policy_name_for_application(name: &str) -> String {
    let mut sanitized = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, ' ' | '-' | '_' | '.') {
                character
            } else {
                '_'
            }
        })
        .take(55)
        .collect::<String>();
    if sanitized.trim().is_empty() {
        sanitized = "Application".to_owned();
    }
    format!("{sanitized} app rule")
}

fn mbps_to_bps(label: &str, mbps: f64) -> Result<u64, String> {
    if !mbps.is_finite() || mbps <= 0.0 {
        return Err(format!("{label} limit must be greater than 0 Mbps"));
    }

    let bps = (mbps * 1_000_000.0).round();
    if bps > MAX_RATE_BPS as f64 {
        return Err(format!("{label} limit must be <= 100 Gbps"));
    }

    Ok(bps as u64)
}

fn generated_temp_config_path(name: &str) -> PathBuf {
    let name = name.trim_end_matches(".toml");
    std::env::temp_dir().join(format!("{name}-{}.toml", std::process::id()))
}

fn sort_header(
    ui: &mut egui::Ui,
    text: &str,
    column: SortColumn,
    active_column: &mut SortColumn,
    descending: &mut bool,
) {
    let suffix = if *active_column == column {
        if *descending { " v" } else { " ^" }
    } else {
        ""
    };

    if ui.button(format!("{text}{suffix}")).clicked() {
        if *active_column == column {
            *descending = !*descending;
        } else {
            *active_column = column;
            *descending = true;
        }
    }
}

fn compare_applications(
    left: &ApplicationNetworkUsage,
    right: &ApplicationNetworkUsage,
    column: SortColumn,
) -> Ordering {
    match column {
        SortColumn::Name => left.name.cmp(&right.name),
        SortColumn::Rule => Ordering::Equal,
        SortColumn::Kind => left
            .program_kind
            .to_string()
            .cmp(&right.program_kind.to_string()),
        SortColumn::Download => compare_option_u64(left.download_bps, right.download_bps),
        SortColumn::Upload => compare_option_u64(left.upload_bps, right.upload_bps),
        SortColumn::Current => compare_option_u64(
            Some(application_activity_value(left)),
            Some(application_activity_value(right)),
        ),
        SortColumn::Total => compare_option_u64(
            Some(application_total_bytes(left)),
            Some(application_total_bytes(right)),
        ),
        SortColumn::Sockets => left.active_sockets.cmp(&right.active_sockets),
    }
    .then_with(|| left.name.cmp(&right.name))
}

fn rule_sort_rank(state: ApplicationPolicyState) -> u8 {
    match state {
        ApplicationPolicyState::None => 0,
        ApplicationPolicyState::Allowed => 1,
        ApplicationPolicyState::Limited => 2,
        ApplicationPolicyState::Blocked => 3,
    }
}

fn compare_option_u64(left: Option<u64>, right: Option<u64>) -> Ordering {
    left.unwrap_or(0).cmp(&right.unwrap_or(0))
}

fn sidebar_button_width(ui: &egui::Ui) -> f32 {
    ((ui.available_width() - ui.spacing().item_spacing.x) / 2.0).max(80.0)
}

fn apply_pretty_style(context: &egui::Context) {
    let mut style = (*context.global_style()).clone();
    style.text_styles = [
        (
            egui::TextStyle::Small,
            egui::FontId::new(10.0, egui::FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Body,
            egui::FontId::new(14.0, egui::FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Button,
            egui::FontId::new(14.0, egui::FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Heading,
            egui::FontId::new(21.0, egui::FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Monospace,
            egui::FontId::new(14.0, egui::FontFamily::Monospace),
        ),
    ]
    .into();
    style.spacing.item_spacing = egui::vec2(12.0, 9.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = egui::Margin::symmetric(14, 12);
    style.spacing.menu_margin = egui::Margin::symmetric(12, 10);
    style.spacing.interact_size = egui::vec2(48.0, 28.0);
    style.spacing.slider_width = 180.0;
    style.spacing.text_edit_width = 300.0;
    style.visuals = egui::Visuals::dark();
    style.visuals.panel_fill = egui::Color32::from_rgb(22, 24, 26);
    style.visuals.window_fill = egui::Color32::from_rgb(28, 31, 33);
    style.visuals.extreme_bg_color = egui::Color32::from_rgb(14, 16, 18);
    style.visuals.faint_bg_color = egui::Color32::from_rgb(31, 35, 38);
    style.visuals.code_bg_color = egui::Color32::from_rgb(18, 21, 23);
    style.visuals.hyperlink_color = egui::Color32::from_rgb(91, 178, 196);
    style.visuals.warn_fg_color = egui::Color32::from_rgb(230, 177, 83);
    style.visuals.window_corner_radius = egui::CornerRadius::same(8);
    style.visuals.menu_corner_radius = egui::CornerRadius::same(8);
    style.visuals.selection.bg_fill = egui::Color32::from_rgb(49, 129, 111);
    style.visuals.selection.stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(232, 245, 241));
    style.visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(31, 34, 37);
    style.visuals.widgets.noninteractive.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(58, 66, 69));
    style.visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(40, 44, 47);
    style.visuals.widgets.inactive.weak_bg_fill = egui::Color32::from_rgb(35, 39, 42);
    style.visuals.widgets.inactive.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(72, 82, 84));
    style.visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(52, 65, 64);
    style.visuals.widgets.hovered.weak_bg_fill = egui::Color32::from_rgb(48, 58, 58);
    style.visuals.widgets.hovered.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(89, 156, 141));
    style.visuals.widgets.active.bg_fill = egui::Color32::from_rgb(49, 129, 111);
    style.visuals.widgets.active.weak_bg_fill = egui::Color32::from_rgb(45, 103, 92);
    style.visuals.widgets.active.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(124, 207, 186));
    style.visuals.widgets.open.bg_fill = egui::Color32::from_rgb(48, 58, 58);
    style.visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::same(7);
    style.visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(7);
    style.visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(7);
    style.visuals.widgets.active.corner_radius = egui::CornerRadius::same(7);
    style.visuals.widgets.open.corner_radius = egui::CornerRadius::same(7);
    style.visuals.button_frame = true;
    style.visuals.striped = true;
    style.interaction.interact_radius = 8.0;
    context.set_global_style(style);
}

fn stepped_scale(current: f32, delta: f32) -> f32 {
    ((current + delta).clamp(MIN_UI_SCALE, MAX_UI_SCALE) * 10.0).round() / 10.0
}

fn application_total_bps(application: &ApplicationNetworkUsage) -> Option<u64> {
    match (application.download_bps, application.upload_bps) {
        (None, None) => None,
        (download_bps, upload_bps) => Some(download_bps.unwrap_or(0) + upload_bps.unwrap_or(0)),
    }
}

fn application_total_bytes(application: &ApplicationNetworkUsage) -> u64 {
    application
        .download_bytes
        .saturating_add(application.upload_bytes)
}

fn application_activity_value(application: &ApplicationNetworkUsage) -> u64 {
    application_total_bps(application).unwrap_or(application.active_sockets as u64)
}

fn application_grid_column_count(
    show_type: bool,
    show_download: bool,
    show_upload: bool,
    show_current: bool,
    show_total: bool,
    show_sockets: bool,
    show_pids: bool,
) -> usize {
    3 + usize::from(show_type)
        + usize::from(show_download)
        + usize::from(show_upload)
        + usize::from(show_current)
        + usize::from(show_total)
        + usize::from(show_sockets)
        + usize::from(show_pids)
}

fn column_visibility_checkbox(
    ui: &mut egui::Ui,
    visible: &mut bool,
    label: &str,
    active_sort_column: SortColumn,
    column: SortColumn,
) -> bool {
    ui.checkbox(visible, label).changed() && !*visible && active_sort_column == column
}

fn format_application_rate(value: Option<u64>, metering_available: bool) -> String {
    if metering_available {
        value.map(format_rate).unwrap_or_else(|| format_rate(0))
    } else {
        format!("needs {}", privilege_label())
    }
}

fn format_application_usage(
    application: &ApplicationNetworkUsage,
    metering_available: bool,
) -> String {
    if metering_available {
        application_total_bps(application)
            .map(format_rate)
            .unwrap_or_else(|| format_rate(0))
    } else {
        format!("needs {}", privilege_label())
    }
}

fn format_application_total(
    application: &ApplicationNetworkUsage,
    metering_available: bool,
) -> String {
    if metering_available || application_total_bytes(application) > 0 {
        format_bytes(application_total_bytes(application))
    } else {
        format!("needs {}", privilege_label())
    }
}

fn application_identity(application: &ApplicationNetworkUsage) -> String {
    application
        .app_path
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| format!("{}:{}", application.program_kind, application.name))
}

fn preferred_application_interface(application: &ApplicationNetworkUsage) -> Option<&str> {
    application
        .interfaces
        .iter()
        .find(|interface| !is_loopback_interface(interface))
        .or_else(|| application.interfaces.first())
        .map(String::as_str)
}

fn application_interfaces_text(application: &ApplicationNetworkUsage) -> String {
    if application.interfaces.is_empty() {
        "unknown".to_owned()
    } else {
        application.interfaces.join(", ")
    }
}

fn application_matches_query(application: &ApplicationNetworkUsage, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }

    application.name.to_ascii_lowercase().contains(query)
        || application.app_path.as_ref().is_some_and(|path| {
            path.display()
                .to_string()
                .to_ascii_lowercase()
                .contains(query)
        })
        || application
            .pids
            .iter()
            .any(|pid| pid.to_string().contains(query))
}

fn policy_targets_application(
    policy: &RateLimitPolicy,
    application: &ApplicationNetworkUsage,
) -> bool {
    policy.process_name.as_ref() == Some(&application.name)
        || policy
            .app_path
            .as_ref()
            .is_some_and(|path| application.app_path.as_ref() == Some(path))
}

fn policy_is_interface_wide_block(policy: &RateLimitPolicy) -> bool {
    policy.block && policy.process_name.is_none() && policy.app_path.is_none()
}

fn policy_rule_detail(policy: &RateLimitPolicy) -> String {
    let mut parts = Vec::new();
    if let Some(interface) = &policy.interface {
        parts.push(format!("interface {interface}"));
    }
    if policy.allow {
        parts.push("allowed".to_owned());
    }
    if policy.block {
        parts.push("blocked".to_owned());
    }
    if let Some(download_bps) = policy.download_bps {
        parts.push(format!("down {}", format_bitrate(download_bps)));
    }
    if let Some(upload_bps) = policy.upload_bps {
        parts.push(format!("up {}", format_bitrate(upload_bps)));
    }
    if parts.is_empty() {
        "Configured Packet Gate rule.".to_owned()
    } else {
        parts.join(" | ")
    }
}

fn format_bitrate(bits_per_second: u64) -> String {
    const KBPS: f64 = 1_000.0;
    const MBPS: f64 = KBPS * 1_000.0;
    const GBPS: f64 = MBPS * 1_000.0;

    let value = bits_per_second as f64;
    if value >= GBPS {
        format!("{:.2} Gbps", value / GBPS)
    } else if value >= MBPS {
        format!("{:.1} Mbps", value / MBPS)
    } else if value >= KBPS {
        format!("{:.1} Kbps", value / KBPS)
    } else {
        format!("{bits_per_second} bps")
    }
}

fn policy_state_badge(ui: &mut egui::Ui, indicator: &ApplicationPolicyIndicator) {
    let (text, fill, stroke, text_color) = match indicator.state {
        ApplicationPolicyState::None => (
            "none",
            egui::Color32::from_rgb(38, 43, 46),
            egui::Color32::from_rgb(70, 79, 83),
            egui::Color32::from_rgb(174, 184, 188),
        ),
        ApplicationPolicyState::Allowed => (
            "allowed",
            egui::Color32::from_rgb(39, 91, 80),
            egui::Color32::from_rgb(91, 178, 151),
            egui::Color32::from_rgb(226, 247, 240),
        ),
        ApplicationPolicyState::Limited => (
            "limited",
            egui::Color32::from_rgb(37, 72, 82),
            egui::Color32::from_rgb(81, 151, 174),
            egui::Color32::from_rgb(225, 244, 249),
        ),
        ApplicationPolicyState::Blocked => (
            "blocked",
            egui::Color32::from_rgb(82, 42, 39),
            egui::Color32::from_rgb(187, 88, 79),
            egui::Color32::from_rgb(255, 232, 228),
        ),
    };

    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, stroke))
        .corner_radius(egui::CornerRadius::same(14))
        .inner_margin(egui::Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).strong().color(text_color));
        })
        .response
        .on_hover_text(&indicator.detail);
}

fn status_badge(ui: &mut egui::Ui, text: &str, active: bool) {
    let (fill, stroke, text_color) = if active {
        (
            egui::Color32::from_rgb(39, 91, 80),
            egui::Color32::from_rgb(91, 178, 151),
            egui::Color32::from_rgb(226, 247, 240),
        )
    } else {
        (
            egui::Color32::from_rgb(38, 43, 46),
            egui::Color32::from_rgb(80, 91, 96),
            egui::Color32::from_rgb(214, 222, 224),
        )
    };

    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, stroke))
        .corner_radius(egui::CornerRadius::same(14))
        .inner_margin(egui::Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).strong().color(text_color));
        });
}

fn section_heading(ui: &mut egui::Ui, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .strong()
            .size(17.0)
            .color(egui::Color32::from_rgb(230, 236, 236)),
    );
    ui.add_space(2.0);
    ui.separator();
    ui.add_space(6.0);
}

fn callout(ui: &mut egui::Ui, warning: bool, add_contents: impl FnOnce(&mut egui::Ui)) {
    let (fill, stroke) = if warning {
        (
            egui::Color32::from_rgb(48, 42, 28),
            egui::Color32::from_rgb(134, 103, 52),
        )
    } else {
        (
            egui::Color32::from_rgb(28, 42, 45),
            egui::Color32::from_rgb(63, 123, 133),
        )
    };

    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, stroke))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui);
        });
}

fn metric(ui: &mut egui::Ui, label: &str, value: &str) {
    egui::Frame::new()
        .fill(egui::Color32::from_rgb(32, 36, 38))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(66, 77, 79)))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(egui::RichText::new(label).small().weak());
            ui.add_space(2.0);
            ui.label(egui::RichText::new(value).strong().monospace().size(16.0));
        });
}

fn usage_bar(fraction: f32, text: &str) -> egui::ProgressBar {
    egui::ProgressBar::new(fraction.clamp(0.0, 1.0))
        .desired_width(170.0)
        .desired_height(24.0)
        .fill(egui::Color32::from_rgb(63, 151, 127))
        .corner_radius(egui::CornerRadius::same(6))
        .text(text.to_owned())
}

fn progress_fraction(value: u64, max_value: u64) -> f32 {
    if max_value == 0 {
        0.0
    } else {
        value as f32 / max_value as f32
    }
}

fn format_rate(bytes_per_second: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_second))
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    let bytes = bytes as f64;
    if bytes >= GB {
        format!("{:.2} GB", bytes / GB)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes / MB)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes / KB)
    } else {
        format!("{bytes:.0} B")
    }
}

fn format_pids(pids: &[u32]) -> String {
    let mut text = pids
        .iter()
        .take(4)
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    if pids.len() > 4 {
        text.push_str(", ...");
    }
    text
}

fn privileged_command_text() -> String {
    privileged_daemon_command_text(None)
}

fn privileged_daemon_command_text(config_path: Option<&Path>) -> String {
    #[cfg(target_os = "windows")]
    {
        let arguments = powershell_daemon_arguments(config_path);
        return std::env::current_exe().map_or_else(
            |_| {
                format!(
                    "powershell -NoProfile -Command Start-Process -Verb RunAs -FilePath packet-gate-rs -ArgumentList {arguments}"
                )
            },
            |path| {
                format!(
                    "powershell -NoProfile -Command Start-Process -Verb RunAs -FilePath '{}' -ArgumentList {arguments}",
                    escape_powershell_single_quoted(&path.display().to_string()),
                )
            },
        );
    }

    #[cfg(not(target_os = "windows"))]
    {
        let arguments = config_path.map_or_else(
            || "daemon".to_owned(),
            |path| {
                format!(
                    "daemon --config {}",
                    shell_single_quote(&path.display().to_string())
                )
            },
        );
        std::env::current_exe().map_or_else(
            |_| format!("sudo packet-gate-rs {arguments}"),
            |path| {
                format!(
                    "sudo {} {arguments}",
                    shell_single_quote(&path.display().to_string())
                )
            },
        )
    }
}

fn privileged_clear_limits_command_text(interface: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        let arguments = powershell_clear_limits_arguments(interface);
        return std::env::current_exe().map_or_else(
            |_| {
                format!(
                    "powershell -NoProfile -Command Start-Process -Verb RunAs -FilePath packet-gate-rs -ArgumentList {arguments}"
                )
            },
            |path| {
                format!(
                    "powershell -NoProfile -Command Start-Process -Verb RunAs -FilePath '{}' -ArgumentList {arguments}",
                    escape_powershell_single_quoted(&path.display().to_string()),
                )
            },
        );
    }

    #[cfg(not(target_os = "windows"))]
    {
        let arguments = format!("clear-limits {}", shell_single_quote(interface));
        std::env::current_exe().map_or_else(
            |_| format!("sudo packet-gate-rs {arguments}"),
            |path| {
                format!(
                    "sudo {} {arguments}",
                    shell_single_quote(&path.display().to_string())
                )
            },
        )
    }
}

#[cfg(target_os = "windows")]
fn powershell_daemon_arguments(config_path: Option<&Path>) -> String {
    match config_path {
        Some(path) => format!(
            "@('daemon','--config','{}')",
            escape_powershell_single_quoted(&path.display().to_string())
        ),
        None => "@('daemon')".to_owned(),
    }
}

#[cfg(target_os = "windows")]
fn powershell_clear_limits_arguments(interface: &str) -> String {
    format!(
        "@('clear-limits','{}')",
        escape_powershell_single_quoted(interface)
    )
}

#[cfg(target_os = "windows")]
fn escape_powershell_single_quoted(value: &str) -> String {
    value.replace('\'', "''")
}

#[cfg(not(target_os = "windows"))]
fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn privilege_label() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "admin"
    }

    #[cfg(target_os = "linux")]
    {
        "root"
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        "privileged"
    }
}

fn can_apply_rate_limits_directly() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_effective_uid() == Some(0)
    }

    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn linux_effective_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|uid| uid.parse::<u32>().ok())
}

#[cfg(test)]
mod tests {
    use std::{path::PathBuf, time::Duration};

    use crate::core::{
        ApplicationNetworkUsage, InterfaceCounters, ProgramKind, Protocol, RateLimitPolicy,
    };

    use super::{
        ApplicationRuleFilter, PacketGateApp, RateLimitDraft, SortColumn,
        application_activity_value, application_grid_column_count,
        build_application_allowlist_config, build_application_rate_limit_config,
        build_interface_rate_limit_config, calculate_application_rates, calculate_interface_rates,
        format_application_total, format_application_usage, format_bytes, format_rate, mbps_to_bps,
        merge_application_history, preferred_application_interface, preferred_rate_limit_interface,
        privilege_label,
    };

    #[test]
    fn formats_rates_with_units() {
        assert_eq!(format_rate(512), "512 B/s");
        assert_eq!(format_rate(2048), "2.0 KB/s");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.00 MB");
    }

    #[test]
    fn application_grid_counts_visible_columns() {
        assert_eq!(
            application_grid_column_count(true, true, true, true, true, false, false),
            8
        );
        assert_eq!(
            application_grid_column_count(true, true, true, true, true, true, true),
            10
        );
        assert_eq!(
            application_grid_column_count(false, false, false, false, false, false, false),
            3
        );
    }

    #[test]
    fn hidden_active_column_resets_application_sort() {
        let mut app = PacketGateApp::default();
        app.sort_column = SortColumn::Download;
        app.show_application_download_column = false;

        app.reset_application_sort_to_visible_column();

        assert_eq!(app.sort_column, SortColumn::Current);
        assert!(app.sort_descending);

        app.show_application_current_column = false;
        app.show_application_total_column = false;
        app.show_application_upload_column = false;
        app.show_application_type_column = false;

        app.reset_application_sort_to_visible_column();

        assert_eq!(app.sort_column, SortColumn::Rule);
    }

    #[test]
    fn calculates_interface_rates_from_deltas() {
        let previous = vec![InterfaceCounters {
            name: "eth0".to_owned(),
            rx_bytes: 1_000,
            tx_bytes: 500,
        }];
        let current = vec![InterfaceCounters {
            name: "eth0".to_owned(),
            rx_bytes: 3_000,
            tx_bytes: 1_500,
        }];

        let rates = calculate_interface_rates(&previous, &current, Duration::from_secs(2));

        assert_eq!(rates[0].download_bps, 1_000);
        assert_eq!(rates[0].upload_bps, 500);
    }

    #[test]
    fn prefers_non_loopback_rate_limit_interface() {
        let interfaces = vec![
            InterfaceCounters {
                name: "lo".to_owned(),
                rx_bytes: 10_000,
                tx_bytes: 10_000,
            },
            InterfaceCounters {
                name: "wlan0".to_owned(),
                rx_bytes: 1,
                tx_bytes: 0,
            },
        ];

        assert_eq!(preferred_rate_limit_interface(&interfaces), "wlan0");
    }

    #[test]
    fn application_current_needs_privileged_metering_without_rates() {
        let application = ApplicationNetworkUsage {
            name: "waterfox-g".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![1234],
            app_path: None,
            interfaces: vec!["wlan0".to_owned()],
            active_sockets: 3,
            download_bytes: 0,
            upload_bytes: 0,
            download_bps: None,
            upload_bps: None,
        };

        assert_eq!(application_activity_value(&application), 3);
        assert_eq!(
            format_application_usage(&application, false),
            format!("needs {}", privilege_label())
        );
    }

    #[test]
    fn app_rule_uses_application_interface_when_known() {
        let application = ApplicationNetworkUsage {
            name: "net-test".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![1234],
            app_path: None,
            interfaces: vec!["wlan0".to_owned()],
            active_sockets: 1,
            download_bytes: 0,
            upload_bytes: 0,
            download_bps: None,
            upload_bps: None,
        };
        let mut app = PacketGateApp::default();
        app.rate_limit_interface = "lo".to_owned();

        app.write_application_config(&application, true)
            .expect("config should be written");

        assert_eq!(preferred_application_interface(&application), Some("wlan0"));
        assert_eq!(app.config.policies[0].interface.as_deref(), Some("wlan0"));
    }

    #[test]
    fn remove_interface_policies_keeps_unrelated_rules() {
        let mut app = PacketGateApp::default();
        app.config.policies = vec![
            test_policy("wlan0", "wifi limit"),
            test_policy("eth0", "ethernet limit"),
        ];
        app.last_rate_limit_config_path = Some(PathBuf::from("/tmp/packet-gate-test.toml"));

        app.remove_interface_policies("wlan0");

        assert_eq!(app.config.policies.len(), 1);
        assert_eq!(app.config.policies[0].interface.as_deref(), Some("eth0"));
        assert!(app.last_rate_limit_config_path.is_some());

        app.remove_interface_policies("eth0");

        assert!(app.config.policies.is_empty());
        assert!(app.last_rate_limit_config_path.is_none());
    }

    #[test]
    fn filters_applications_by_rule_state() {
        let mut app = PacketGateApp::default();
        app.snapshot.applications = vec![
            test_application("browser"),
            test_application("downloader"),
            test_application("shell"),
        ];
        app.config.policies = vec![
            test_app_policy("browser", ApplicationRuleFilter::Blocked),
            test_app_policy("downloader", ApplicationRuleFilter::Limited),
        ];
        app.rule_filter = ApplicationRuleFilter::Blocked;

        let names = app
            .filtered_applications()
            .into_iter()
            .map(|application| application.name.as_str())
            .collect::<Vec<_>>();

        assert_eq!(names, ["browser"]);

        app.rule_filter = ApplicationRuleFilter::None;
        let names = app
            .filtered_applications()
            .into_iter()
            .map(|application| application.name.as_str())
            .collect::<Vec<_>>();

        assert_eq!(names, ["shell"]);
    }

    #[test]
    fn sorts_applications_by_rule_state() {
        let mut app = PacketGateApp::default();
        app.snapshot.applications = vec![
            test_application("plain"),
            test_application("allowed"),
            test_application("limited"),
            test_application("blocked"),
        ];
        app.config.policies = vec![
            test_app_policy("allowed", ApplicationRuleFilter::Allowed),
            test_app_policy("limited", ApplicationRuleFilter::Limited),
            test_app_policy("blocked", ApplicationRuleFilter::Blocked),
        ];
        app.sort_column = SortColumn::Rule;
        app.sort_descending = true;

        let names = app
            .filtered_applications()
            .into_iter()
            .map(|application| application.name.as_str())
            .collect::<Vec<_>>();

        assert_eq!(names, ["blocked", "limited", "allowed", "plain"]);
    }

    #[test]
    fn calculates_application_rates_from_totals() {
        let previous = vec![ApplicationNetworkUsage {
            name: "waterfox-g".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![1234],
            app_path: None,
            interfaces: vec!["wlan0".to_owned()],
            active_sockets: 2,
            download_bytes: 1_000,
            upload_bytes: 200,
            download_bps: None,
            upload_bps: None,
        }];
        let mut current = vec![ApplicationNetworkUsage {
            name: "waterfox-g".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![1234],
            app_path: None,
            interfaces: vec!["wlan0".to_owned()],
            active_sockets: 2,
            download_bytes: 5_000,
            upload_bytes: 1_200,
            download_bps: None,
            upload_bps: None,
        }];

        calculate_application_rates(&previous, &mut current, Duration::from_secs(2), true);

        assert_eq!(current[0].download_bps, Some(2_000));
        assert_eq!(current[0].upload_bps, Some(500));
    }

    #[test]
    fn converts_mbps_to_bps_for_rate_limits() {
        assert_eq!(mbps_to_bps("download", 12.5), Ok(12_500_000));
        assert!(mbps_to_bps("download", 0.0).is_err());
    }

    #[test]
    fn builds_interface_rate_limit_config_from_ui_values() {
        let config = build_interface_rate_limit_config("eth0", true, 1000, true, 50.0, true, 10.0)
            .expect("config");

        assert_eq!(config.policies.len(), 1);
        let policy = &config.policies[0];
        assert_eq!(policy.interface.as_deref(), Some("eth0"));
        assert_eq!(policy.protocol, Some(Protocol::Any));
        assert_eq!(policy.download_bps, Some(50_000_000));
        assert_eq!(policy.upload_bps, Some(10_000_000));
    }

    #[test]
    fn builds_application_block_config_from_ui_values() {
        let application = ApplicationNetworkUsage {
            name: "waterfox-g".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![1234],
            app_path: None,
            interfaces: vec!["wlan0".to_owned()],
            active_sockets: 2,
            download_bytes: 0,
            upload_bytes: 0,
            download_bps: None,
            upload_bps: None,
        };
        let draft = RateLimitDraft {
            interface: "wlan0".to_owned(),
            cleanup_on_exit: true,
            sample_interval_ms: 1000,
            block: true,
            download_enabled: false,
            download_mbps: 50.0,
            upload_enabled: false,
            upload_mbps: 10.0,
        };

        let config = build_application_rate_limit_config(&application, &draft).expect("config");

        let policy = &config.policies[0];
        assert!(policy.block);
        assert_eq!(policy.process_name.as_deref(), Some("waterfox-g"));
        assert_eq!(policy.interface.as_deref(), Some("wlan0"));
        assert_eq!(policy.download_bps, None);
        assert_eq!(policy.upload_bps, None);
    }

    #[test]
    fn builds_application_allowlist_config_from_ui_values() {
        let application = ApplicationNetworkUsage {
            name: "waterfox-g".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![1234],
            app_path: None,
            interfaces: vec!["wlan0".to_owned()],
            active_sockets: 2,
            download_bytes: 0,
            upload_bytes: 0,
            download_bps: None,
            upload_bps: None,
        };
        let draft = RateLimitDraft {
            interface: "wlan0".to_owned(),
            cleanup_on_exit: true,
            sample_interval_ms: 1000,
            block: false,
            download_enabled: false,
            download_mbps: 50.0,
            upload_enabled: false,
            upload_mbps: 10.0,
        };

        let config = build_application_allowlist_config(&application, &draft).expect("config");

        assert_eq!(config.policies.len(), 2);
        assert!(config.policies[0].block);
        assert!(config.policies[1].allow);
        assert_eq!(
            config.policies[1].process_name.as_deref(),
            Some("waterfox-g")
        );
        assert_eq!(config.policies[1].interface.as_deref(), Some("wlan0"));
    }

    #[test]
    fn rejects_interface_rate_limit_without_rate() {
        let error = build_interface_rate_limit_config("eth0", true, 1000, false, 50.0, false, 10.0)
            .expect_err("missing rate should fail");

        assert!(error.contains("enable at least one"));
    }

    #[test]
    fn keeps_application_total_after_sockets_disappear() {
        let previous = vec![ApplicationNetworkUsage {
            name: "stream-player".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![4242],
            app_path: None,
            interfaces: vec!["wlan0".to_owned()],
            active_sockets: 4,
            download_bytes: 8 * 1024 * 1024,
            upload_bytes: 512 * 1024,
            download_bps: Some(4096),
            upload_bps: Some(256),
        }];
        let mut current = Vec::new();

        merge_application_history(&previous, &mut current, Duration::from_secs(1), true);

        assert_eq!(current.len(), 1);
        assert_eq!(current[0].active_sockets, 0);
        assert_eq!(current[0].download_bytes, 8 * 1024 * 1024);
        assert_eq!(current[0].upload_bytes, 512 * 1024);
        assert_eq!(current[0].download_bps, Some(0));
        assert_eq!(current[0].upload_bps, Some(0));
        assert_eq!(format_application_total(&current[0], true), "8.50 MB");
    }

    #[test]
    fn application_totals_never_decrease_between_snapshots() {
        let previous = vec![ApplicationNetworkUsage {
            name: "stream-player".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![4242],
            app_path: None,
            interfaces: vec!["wlan0".to_owned()],
            active_sockets: 4,
            download_bytes: 8 * 1024 * 1024,
            upload_bytes: 512 * 1024,
            download_bps: Some(4096),
            upload_bps: Some(256),
        }];
        let mut current = vec![ApplicationNetworkUsage {
            name: "stream-player".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![4242],
            app_path: None,
            interfaces: vec!["wlan0".to_owned()],
            active_sockets: 1,
            download_bytes: 1024,
            upload_bytes: 128,
            download_bps: None,
            upload_bps: None,
        }];

        merge_application_history(&previous, &mut current, Duration::from_secs(1), true);

        assert_eq!(current.len(), 1);
        assert_eq!(current[0].download_bytes, 8 * 1024 * 1024);
        assert_eq!(current[0].upload_bytes, 512 * 1024);
        assert_eq!(current[0].download_bps, Some(0));
        assert_eq!(current[0].upload_bps, Some(0));
    }

    fn test_policy(interface: &str, name: &str) -> RateLimitPolicy {
        RateLimitPolicy {
            name: name.to_owned(),
            enabled: true,
            block: false,
            allow: false,
            interface: Some(interface.to_owned()),
            process_name: None,
            app_path: None,
            remote_ip: None,
            remote_port: None,
            protocol: Some(Protocol::Any),
            download_bps: Some(1_000_000),
            upload_bps: None,
        }
    }

    fn test_application(name: &str) -> ApplicationNetworkUsage {
        ApplicationNetworkUsage {
            name: name.to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![1234],
            app_path: None,
            interfaces: vec!["wlan0".to_owned()],
            active_sockets: 1,
            download_bytes: 0,
            upload_bytes: 0,
            download_bps: None,
            upload_bps: None,
        }
    }

    fn test_app_policy(process_name: &str, rule: ApplicationRuleFilter) -> RateLimitPolicy {
        RateLimitPolicy {
            name: format!("{process_name} rule"),
            enabled: true,
            block: rule == ApplicationRuleFilter::Blocked,
            allow: rule == ApplicationRuleFilter::Allowed,
            interface: Some("wlan0".to_owned()),
            process_name: Some(process_name.to_owned()),
            app_path: None,
            remote_ip: None,
            remote_port: None,
            protocol: Some(Protocol::Any),
            download_bps: (rule == ApplicationRuleFilter::Limited).then_some(1_000_000),
            upload_bps: None,
        }
    }
}
