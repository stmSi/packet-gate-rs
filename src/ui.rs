use std::{
    cmp::Ordering,
    collections::HashSet,
    time::{Duration, Instant},
};

use eframe::egui;

use crate::{
    core::{
        AppError, ApplicationNetworkUsage, Config, InterfaceCounters, NetworkSnapshot, ProgramKind,
    },
    daemon,
    ipc::Status,
    platform,
};

const DEFAULT_UI_SCALE: f32 = 1.15;
const MIN_UI_SCALE: f32 = 0.8;
const MAX_UI_SCALE: f32 = 1.8;

#[derive(Debug)]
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
    show_user_programs: bool,
    show_system_programs: bool,
    show_elevation_command: bool,
    ui_scale: f32,
}

impl Default for PacketGateApp {
    fn default() -> Self {
        let snapshot = platform::collect_network_snapshot();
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
            show_user_programs: true,
            show_system_programs: true,
            show_elevation_command: false,
            ui_scale: DEFAULT_UI_SCALE,
        }
    }
}

impl eframe::App for PacketGateApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        apply_pretty_style(ui.ctx());
        ui.ctx().set_zoom_factor(self.ui_scale);

        if self.last_sample.elapsed() >= self.sample_interval() {
            self.refresh_monitoring();
        }
        ui.ctx().request_repaint_after(self.sample_interval());

        egui::Panel::top("header").show_inside(ui, |ui| {
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(29, 32, 34))
                .inner_margin(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.heading(egui::RichText::new("Packet Gate").strong().size(22.0));
                        ui.add_space(6.0);
                        status_badge(ui, &self.status.platform.to_string(), false);
                        status_badge(
                            ui,
                            if self.status.running {
                                "daemon running"
                            } else {
                                "daemon offline"
                            },
                            self.status.running,
                        );
                        ui.separator();
                        ui.label(egui::RichText::new(&self.message).weak());
                        ui.separator();
                        self.show_scale_controls(ui);
                    });
                });
        });

        egui::Panel::left("filters")
            .resizable(true)
            .default_size(320.0)
            .min_size(280.0)
            .max_size(440.0)
            .show_inside(ui, |ui| {
                section_heading(ui, "Monitor");
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("Search applications")
                        .desired_width(f32::INFINITY),
                );
                ui.horizontal(|ui| {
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
                });

                ui.add_space(16.0);
                section_heading(ui, "Config");
                ui.checkbox(&mut self.config.cleanup_on_exit, "Cleanup on exit");
                ui.add(
                    egui::Slider::new(&mut self.config.sample_interval_ms, 100..=10_000)
                        .text("Sample ms"),
                );
                ui.label(format!("Policies: {}", self.config.policies.len()));

                ui.add_space(12.0);
                if ui.button("Refresh").clicked() {
                    self.refresh_monitoring();
                }
                if ui.button("Validate").clicked() {
                    self.message = match self.config.validate() {
                        Ok(()) => self.config.summary(),
                        Err(error) => error.to_string(),
                    };
                }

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

        egui::CentralPanel::default_margins().show_inside(ui, |ui| {
            self.show_totals(ui);
            ui.add_space(12.0);
            self.show_interfaces(ui);
            ui.add_space(16.0);
            self.show_applications(ui);
        });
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
                .num_columns(8)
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
                        "Type",
                        SortColumn::Kind,
                        &mut self.sort_column,
                        &mut self.sort_descending,
                    );
                    sort_header(
                        ui,
                        "Down",
                        SortColumn::Download,
                        &mut self.sort_column,
                        &mut self.sort_descending,
                    );
                    sort_header(
                        ui,
                        "Up",
                        SortColumn::Upload,
                        &mut self.sort_column,
                        &mut self.sort_descending,
                    );
                    sort_header(
                        ui,
                        "Current",
                        SortColumn::Current,
                        &mut self.sort_column,
                        &mut self.sort_descending,
                    );
                    sort_header(
                        ui,
                        "Total",
                        SortColumn::Total,
                        &mut self.sort_column,
                        &mut self.sort_descending,
                    );
                    sort_header(
                        ui,
                        "Sockets",
                        SortColumn::Sockets,
                        &mut self.sort_column,
                        &mut self.sort_descending,
                    );
                    ui.strong("PIDs");
                    ui.end_row();

                    for application in &applications {
                        ui.label(&application.name);
                        ui.monospace(application.program_kind.to_string());
                        ui.monospace(format_application_rate(
                            application.download_bps,
                            self.snapshot.packet_metering_available,
                        ));
                        ui.monospace(format_application_rate(
                            application.upload_bps,
                            self.snapshot.packet_metering_available,
                        ));
                        ui.add(usage_bar(
                            progress_fraction(application_activity_value(application), max_current),
                            &format_application_usage(
                                application,
                                self.snapshot.packet_metering_available,
                            ),
                        ));
                        ui.add(usage_bar(
                            progress_fraction(application_total_bytes(application), max_total),
                            &format_application_total(
                                application,
                                self.snapshot.packet_metering_available,
                            ),
                        ));
                        ui.monospace(application.active_sockets.to_string());
                        ui.monospace(format_pids(&application.pids));
                        ui.end_row();
                    }
                });
        });
    }

    fn filtered_applications(&self) -> Vec<&ApplicationNetworkUsage> {
        let query = self.search.trim().to_ascii_lowercase();
        let mut applications = self
            .snapshot
            .applications
            .iter()
            .filter(|application| self.kind_visible(application.program_kind))
            .filter(|application| application_matches_query(application, &query))
            .collect::<Vec<_>>();

        applications.sort_by(|left, right| compare_applications(left, right, self.sort_column));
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
enum SortColumn {
    Name,
    Kind,
    Download,
    Upload,
    Current,
    Total,
    Sockets,
}

pub fn run() -> Result<(), AppError> {
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        viewport: egui::ViewportBuilder::default().with_inner_size([1280.0, 820.0]),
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

fn compare_option_u64(left: Option<u64>, right: Option<u64>) -> Ordering {
    left.unwrap_or(0).cmp(&right.unwrap_or(0))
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
    #[cfg(target_os = "windows")]
    {
        return std::env::current_exe().map_or_else(
            |_| {
                "powershell -NoProfile -Command Start-Process -Verb RunAs -FilePath packet-gate-rs -ArgumentList ui"
                    .to_owned()
            },
            |path| {
                format!(
                    "powershell -NoProfile -Command Start-Process -Verb RunAs -FilePath '{}' -ArgumentList ui",
                    escape_powershell_single_quoted(&path.display().to_string())
                )
            },
        );
    }

    #[cfg(not(target_os = "windows"))]
    {
        std::env::current_exe().map_or_else(
            |_| "sudo packet-gate-rs ui".to_owned(),
            |path| format!("sudo {} ui", path.display()),
        )
    }
}

#[cfg(target_os = "windows")]
fn escape_powershell_single_quoted(value: &str) -> String {
    value.replace('\'', "''")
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::core::{ApplicationNetworkUsage, InterfaceCounters, ProgramKind};

    use super::{
        application_activity_value, calculate_application_rates, calculate_interface_rates,
        format_application_total, format_application_usage, format_bytes, format_rate,
        merge_application_history, privilege_label,
    };

    #[test]
    fn formats_rates_with_units() {
        assert_eq!(format_rate(512), "512 B/s");
        assert_eq!(format_rate(2048), "2.0 KB/s");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.00 MB");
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
    fn application_current_needs_privileged_metering_without_rates() {
        let application = ApplicationNetworkUsage {
            name: "waterfox-g".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![1234],
            app_path: None,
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
    fn calculates_application_rates_from_totals() {
        let previous = vec![ApplicationNetworkUsage {
            name: "waterfox-g".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![1234],
            app_path: None,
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
    fn keeps_application_total_after_sockets_disappear() {
        let previous = vec![ApplicationNetworkUsage {
            name: "stream-player".to_owned(),
            program_kind: ProgramKind::User,
            pids: vec![4242],
            app_path: None,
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
}
