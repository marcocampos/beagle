#[cfg(feature = "screenshot-demo")]
mod demo;
mod elevate;
mod icon;
mod modals;
mod prefs;
mod tabs;
mod worker;

use beagle_core::{
    BlockDevice, CURRENT_VERSION, CancelToken, CatalogEntry, DeviceEvent, FileChecksums, FlashMode,
    FlashStage, ImageInfo, IsoArch, IsoDownloader, IsoFilesystem, PartitionScheme, ProgressEvent,
    TargetSystem, UpdateCheckResult, update_check_disabled_by_env,
};
use eframe::egui::{self, Color32, RichText};
use elevate::{
    ChecksumUpdate, CliInstallStatus, GuiJob, JobUpdate, detect_cli_install_status,
    format_bytes_human, is_root, spawn_install_cli_job, spawn_job,
};
use prefs::GuiPrefs;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use worker::{
    BackgroundMsg, check_updates_async, inspect_image_async, refresh_devices_async,
    start_device_watcher,
};

fn parse_initial_image_arg() -> Option<PathBuf> {
    std::env::args_os()
        .skip(1)
        .find(|arg| !arg.to_string_lossy().starts_with('-'))
        .map(PathBuf::from)
        .filter(|p| p.is_file())
}

fn main() -> eframe::Result<()> {
    let initial_image = parse_initial_image_arg();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Beagle — Bootable USB Creator")
            .with_icon(icon::app_icon())
            .with_inner_size([540.0, 760.0])
            .with_min_inner_size([480.0, 620.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "Beagle",
        options,
        Box::new(move |cc| Ok(Box::new(BeagleApp::new(&cc.egui_ctx, initial_image)))),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Flash,
    MultiBoot,
    Download,
    Check,
    FreeDos,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartitionChoice {
    Auto,
    Gpt,
    Mbr,
}

impl PartitionChoice {
    fn to_option(self) -> Option<PartitionScheme> {
        match self {
            Self::Auto => None,
            Self::Gpt => Some(PartitionScheme::Gpt),
            Self::Mbr => Some(PartitionScheme::Mbr),
        }
    }
}

struct PendingConfirmation {
    title: String,
    summary_lines: Vec<String>,
    job: GuiJob,
}

struct ActiveRun {
    cancel: CancelToken,
    rx: Receiver<JobUpdate>,
}

struct ChecksumModalState {
    path: PathBuf,
    cancel: CancelToken,
    rx: Option<Receiver<ChecksumUpdate>>,
    progress: f32,
    result: Option<FileChecksums>,
    error: Option<String>,
    compare_input: String,
    copied_label: Option<String>,
}

struct BeagleApp {
    dark_mode: bool,
    tab: ActiveTab,
    cli_status: CliInstallStatus,

    // Device state (populated & live-updated via hotplug watcher)
    all_devices: Vec<BlockDevice>,
    selected_device_id: Option<String>,
    show_all_disks: bool,
    allow_unsafe: bool,
    device_error: Option<String>,
    watcher_cancel: CancelToken,
    bg_tx: Sender<BackgroundMsg>,
    bg_rx: Receiver<BackgroundMsg>,

    // Flash tab state
    image_path: Option<PathBuf>,
    image_info: Option<ImageInfo>,
    image_inspecting: bool,
    image_error: Option<String>,
    flash_mode: FlashMode,
    partition_choice: PartitionChoice,
    target_system: TargetSystem,
    iso_fs: IsoFilesystem,
    volume_label: String,
    verify: bool,
    eject: bool,
    // Windows 11 Unattended & Bypasses
    win_bypass_hw: bool,
    win_bypass_msa: bool,
    win_disable_privacy: bool,
    win_disable_bitlocker: bool,
    win_local_user: String,
    win_edition_index: Option<u32>,
    win_driver_dirs: Vec<PathBuf>,
    // Live Linux Persistence
    enable_persistence: bool,
    persist_use_all_free: bool,
    persist_mib: u64,
    persist_label: String,

    // Check tab state
    check_full: bool,
    check_passes: u8,

    // FreeDOS tab state
    freedos_label: String,
    freedos_dir: Option<PathBuf>,
    freedos_extra_paths: Vec<PathBuf>,
    freedos_verify: bool,
    freedos_eject: bool,

    // Multi-Boot tab state
    mb_label: String,
    mb_initial_isos: Vec<PathBuf>,
    mb_verify: bool,
    mb_eject: bool,

    // Official ISO Downloader tab state
    catalog: Vec<CatalogEntry>,
    selected_catalog_idx: usize,
    dl_arch: IsoArch,
    dl_language: String,
    dl_output_dir: PathBuf,
    dl_resume: bool,
    dl_verify: bool,
    dl_overwrite: bool,
    dl_auto_switch_flash: bool,
    last_downloaded_iso: Option<PathBuf>,

    // Confirmation modal & active worker
    pending_confirm: Option<PendingConfirmation>,
    active_run: Option<ActiveRun>,
    checksum_modal: Option<ChecksumModalState>,

    // Application update check state
    check_updates_on_startup: bool,
    dismissed_update_version: Option<String>,
    update_checking: bool,
    update_info: Option<UpdateCheckResult>,
    update_error: Option<String>,
    update_modal_open: bool,
    #[cfg(feature = "screenshot-demo")]
    screenshot_runner: Option<demo::ScreenshotRunner>,

    // Shared progress & status state
    status_stage: String,
    progress_fraction: Option<f32>,
    progress_detail: String,
    progress_file: String,
    banner_result: Option<(bool, String, String)>, // (ok, summary, detail)
    log_lines: Vec<String>,
    show_log: bool,
}

impl BeagleApp {
    fn new(ctx: &egui::Context, initial_image: Option<PathBuf>) -> Self {
        let prefs = GuiPrefs::load();
        let watcher_cancel = CancelToken::new();
        let (bg_tx, bg_rx) = start_device_watcher(watcher_cancel.clone(), ctx.clone());

        let mut app = Self {
            dark_mode: prefs.dark_mode,
            tab: ActiveTab::Flash,
            cli_status: detect_cli_install_status(),
            all_devices: Vec::new(),
            selected_device_id: None,
            show_all_disks: prefs.show_all_disks,
            allow_unsafe: false,
            device_error: None,
            watcher_cancel,
            bg_tx,
            bg_rx,

            image_path: None,
            image_info: None,
            image_inspecting: false,
            image_error: None,
            flash_mode: FlashMode::Auto,
            partition_choice: PartitionChoice::Auto,
            target_system: TargetSystem::Auto,
            iso_fs: IsoFilesystem::Auto,
            volume_label: String::new(),
            verify: prefs.verify,
            eject: prefs.eject,
            win_bypass_hw: false,
            win_bypass_msa: false,
            win_disable_privacy: false,
            win_disable_bitlocker: false,
            win_local_user: String::new(),
            win_edition_index: None,
            win_driver_dirs: Vec::new(),
            enable_persistence: false,
            persist_use_all_free: false,
            persist_mib: 4096,
            persist_label: String::new(),

            check_full: false,
            check_passes: 1,

            freedos_label: "BEAGLE_DOS".into(),
            freedos_dir: None,
            freedos_extra_paths: Vec::new(),
            freedos_verify: true,
            freedos_eject: false,

            mb_label: "BEAGLE_MB".into(),
            mb_initial_isos: Vec::new(),
            mb_verify: true,
            mb_eject: false,

            catalog: IsoDownloader::catalog(),
            selected_catalog_idx: 0,
            dl_arch: prefs.dl_arch,
            dl_language: prefs.dl_language,
            dl_output_dir: prefs.dl_output_dir,
            dl_resume: prefs.dl_resume,
            dl_verify: prefs.dl_verify,
            dl_overwrite: false,
            dl_auto_switch_flash: prefs.dl_auto_switch_flash,
            last_downloaded_iso: None,

            pending_confirm: None,
            active_run: None,
            checksum_modal: None,

            check_updates_on_startup: prefs.check_updates_on_startup,
            dismissed_update_version: prefs.dismissed_update_version,
            update_checking: false,
            update_info: None,
            update_error: None,
            update_modal_open: false,
            #[cfg(feature = "screenshot-demo")]
            screenshot_runner: demo::ScreenshotRunner::from_env(),

            status_stage: "Ready".into(),
            progress_fraction: None,
            progress_detail: String::new(),
            progress_file: String::new(),
            banner_result: None,
            log_lines: vec!["Beagle GUI ready — insert a USB drive or select an image.".into()],
            show_log: false,
        };

        #[cfg(feature = "screenshot-demo")]
        let in_demo = app.screenshot_runner.is_some();
        #[cfg(not(feature = "screenshot-demo"))]
        let in_demo = false;

        #[cfg(feature = "screenshot-demo")]
        if in_demo {
            app.init_demo_state();
        }

        if !in_demo && app.check_updates_on_startup && !update_check_disabled_by_env() {
            app.update_checking = true;
            check_updates_async(false, app.bg_tx.clone(), ctx.clone());
        }

        if !in_demo && let Some(path) = initial_image {
            app.set_image_path(path, ctx);
        }
        app
    }

    pub(crate) fn trigger_manual_update_check(&mut self, ctx: &egui::Context) {
        if self.update_checking {
            return;
        }
        self.update_checking = true;
        self.update_error = None;
        self.push_log("Checking GitHub Releases for Beagle updates...");
        check_updates_async(true, self.bg_tx.clone(), ctx.clone());
    }

    fn save_prefs(&self) {
        #[cfg(feature = "screenshot-demo")]
        if self.screenshot_runner.is_some() {
            return;
        }
        GuiPrefs {
            dark_mode: self.dark_mode,
            show_all_disks: self.show_all_disks,
            verify: self.verify,
            eject: self.eject,
            dl_arch: self.dl_arch,
            dl_language: self.dl_language.clone(),
            dl_output_dir: self.dl_output_dir.clone(),
            dl_resume: self.dl_resume,
            dl_verify: self.dl_verify,
            dl_auto_switch_flash: self.dl_auto_switch_flash,
            check_updates_on_startup: self.check_updates_on_startup,
            dismissed_update_version: self.dismissed_update_version.clone(),
        }
        .save();
    }

    fn visible_devices(&self) -> Vec<&BlockDevice> {
        self.all_devices
            .iter()
            .filter(|d| self.show_all_disks || d.is_safe_removable())
            .collect()
    }

    fn selected_device(&self) -> Option<&BlockDevice> {
        let id = self.selected_device_id.as_deref()?;
        self.visible_devices().into_iter().find(|d| d.id == id)
    }

    fn sync_selected_device(&mut self) {
        let visible_ids: Vec<String> = self
            .visible_devices()
            .into_iter()
            .map(|d| d.id.clone())
            .collect();
        if let Some(ref sel) = self.selected_device_id
            && visible_ids.iter().any(|id| id == sel)
        {
            return;
        }
        self.selected_device_id = visible_ids.into_iter().next();
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        self.log_lines.push(msg.into());
        if self.log_lines.len() > 250 {
            self.log_lines.drain(..50);
        }
    }

    fn set_image_path(&mut self, path: PathBuf, ctx: &egui::Context) {
        self.image_path = Some(path.clone());
        self.image_info = None;
        self.image_error = None;
        self.image_inspecting = true;
        self.banner_result = None;
        self.push_log(format!("Inspecting image: {}", path.display()));
        inspect_image_async(path, self.bg_tx.clone(), ctx.clone());
    }

    fn poll_background(&mut self) {
        #[cfg(feature = "screenshot-demo")]
        if self.screenshot_runner.is_some() {
            while self.bg_rx.try_recv().is_ok() {}
            return;
        }
        let mut msgs = Vec::new();
        while let Ok(m) = self.bg_rx.try_recv() {
            msgs.push(m);
        }
        for msg in msgs {
            match msg {
                BackgroundMsg::DeviceListSnapshot(Ok(devs)) => {
                    self.all_devices = devs;
                    self.device_error = None;
                    self.sync_selected_device();
                }
                BackgroundMsg::DeviceListSnapshot(Err(err)) => {
                    self.device_error = Some(err.clone());
                    self.push_log(format!("Device discovery error: {err}"));
                }
                BackgroundMsg::Hotplug(DeviceEvent::Added { device }) => {
                    self.push_log(format!(
                        "Device connected: {} ({}, {})",
                        device.device_path.display(),
                        device.name,
                        format_bytes_human(device.size_bytes)
                    ));
                    self.all_devices.retain(|d| d.id != device.id);
                    self.all_devices.push(device);
                    self.all_devices.sort_by(|a, b| a.id.cmp(&b.id));
                    self.sync_selected_device();
                }
                BackgroundMsg::Hotplug(DeviceEvent::Removed { id, device_path }) => {
                    self.push_log(format!("Device removed: {}", device_path.display()));
                    self.all_devices.retain(|d| d.id != id);
                    self.sync_selected_device();
                }
                BackgroundMsg::ImageInspected { path, result } => {
                    if self.image_path.as_ref() != Some(&path) {
                        continue;
                    }
                    self.image_inspecting = false;
                    match result {
                        Ok(info) => {
                            if let Some(ref lbl) = info.volume_label {
                                self.volume_label = lbl.clone();
                            }
                            self.push_log(format!(
                                "Detected {:?} ({}, recommended: {:?})",
                                info.kind,
                                format_bytes_human(info.file_size),
                                info.recommended_mode
                            ));
                            self.image_info = Some(info);
                            self.image_error = None;
                        }
                        Err(err) => {
                            self.image_info = None;
                            self.image_error = Some(err.clone());
                            self.push_log(format!("Image inspection failed: {err}"));
                        }
                    }
                }
                BackgroundMsg::UpdateChecked { manual, result } => {
                    self.update_checking = false;
                    match result {
                        Ok(info) => {
                            if info.update_available {
                                self.push_log(format!(
                                    "Update available: Beagle v{} (current: v{})",
                                    info.latest_version, info.current_version
                                ));
                            } else if manual {
                                self.push_log(format!(
                                    "Beagle v{} is up to date.",
                                    info.current_version
                                ));
                            }
                            self.update_error = None;
                            self.update_info = Some(info);
                        }
                        Err(err) => {
                            if manual {
                                self.update_error = Some(err.clone());
                                self.push_log(format!("Update check failed: {err}"));
                            }
                        }
                    }
                }
            }
        }
    }

    fn poll_active_job(&mut self, ctx: &egui::Context) {
        let mut updates = Vec::new();
        let mut finished = false;
        if let Some(ref run) = self.active_run {
            while let Ok(u) = run.rx.try_recv() {
                if matches!(
                    u,
                    JobUpdate::Finished { .. }
                        | JobUpdate::Downloaded { .. }
                        | JobUpdate::Failed(_)
                ) {
                    finished = true;
                }
                updates.push(u);
            }
        }

        for upd in updates {
            match upd {
                JobUpdate::Progress(ev) => match ev {
                    ProgressEvent::StageChanged { stage, message } => {
                        self.status_stage = format!("{stage:?}: {message}");
                        if stage == FlashStage::Completed {
                            self.progress_fraction = Some(1.0);
                        }
                        self.push_log(message);
                    }
                    ProgressEvent::BytesProgress {
                        stage,
                        bytes_done,
                        bytes_total,
                        bytes_per_sec,
                    } => {
                        self.status_stage = match stage {
                            FlashStage::Downloading => "Downloading ISO...".into(),
                            FlashStage::Writing => "Writing image...".into(),
                            FlashStage::Extracting => "Extracting files...".into(),
                            FlashStage::SplittingWim => "Splitting WIM for FAT32...".into(),
                            FlashStage::Verifying => "Verifying SHA-256...".into(),
                            other => format!("{other:?}..."),
                        };
                        self.progress_fraction = bytes_total
                            .filter(|&t| t > 0)
                            .map(|t| (bytes_done as f32 / t as f32).clamp(0.0, 1.0));
                        let speed_mib = bytes_per_sec / (1024.0 * 1024.0);
                        self.progress_detail = match bytes_total {
                            Some(t) => format!(
                                "{} / {} ({:.1} MiB/s)",
                                format_bytes_human(bytes_done),
                                format_bytes_human(t),
                                speed_mib
                            ),
                            None => format!(
                                "{} ({:.1} MiB/s)",
                                format_bytes_human(bytes_done),
                                speed_mib
                            ),
                        };
                    }
                    ProgressEvent::FileProgress {
                        path,
                        files_done,
                        files_total,
                    } => {
                        self.progress_file = format!("[{files_done}/{files_total}] {path}");
                    }
                    ProgressEvent::Warning { message } => {
                        self.push_log(format!("WARNING: {message}"));
                    }
                    _ => {}
                },
                JobUpdate::Finished {
                    summary,
                    detail,
                    passed,
                } => {
                    self.status_stage = if passed {
                        "Completed".into()
                    } else {
                        "Completed with issues".into()
                    };
                    self.progress_fraction = Some(1.0);
                    self.progress_file.clear();
                    self.push_log(format!("DONE: {summary} ({detail})"));
                    self.banner_result = Some((passed, summary, detail));
                    refresh_devices_async(self.bg_tx.clone(), ctx.clone());
                }
                JobUpdate::Downloaded {
                    path,
                    summary,
                    detail,
                } => {
                    self.status_stage = "Download completed".into();
                    self.progress_fraction = Some(1.0);
                    self.progress_file.clear();
                    self.push_log(format!("DOWNLOADED: {} ({detail})", path.display()));
                    self.last_downloaded_iso = Some(path.clone());
                    self.set_image_path(path, ctx);
                    if self.dl_auto_switch_flash {
                        self.tab = ActiveTab::Flash;
                    }
                    self.banner_result = Some((true, summary, detail));
                }
                JobUpdate::Failed(err) => {
                    self.status_stage = "Failed".into();
                    self.progress_fraction = None;
                    self.progress_file.clear();
                    self.push_log(format!("ERROR: {err}"));
                    self.banner_result = Some((false, "Operation failed".into(), err));
                }
            }
        }

        if finished {
            self.active_run = None;
            self.cli_status = detect_cli_install_status();
        }
    }

    fn start_confirmed_job(&mut self, job: GuiJob, ctx: &egui::Context) {
        let cancel = CancelToken::new();
        let (tx, rx) = mpsc::channel();
        self.banner_result = None;
        self.status_stage = if is_root() {
            "Starting...".into()
        } else {
            "Requesting administrator privileges...".into()
        };
        self.progress_fraction = Some(0.0);
        self.progress_detail.clear();
        self.progress_file.clear();

        spawn_job(job, cancel.clone(), tx, ctx.clone());
        self.active_run = Some(ActiveRun { cancel, rx });
    }

    fn render_device_picker(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, enabled: bool) {
        egui::Frame::group(ui.style())
            .corner_radius(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Device").strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(enabled, egui::Button::new("Refresh"))
                            .clicked()
                        {
                            refresh_devices_async(self.bg_tx.clone(), ctx.clone());
                        }
                        if ui
                            .add_enabled(enabled, egui::Checkbox::new(&mut self.show_all_disks, "Show all disks"))
                            .changed()
                        {
                            self.sync_selected_device();
                        }
                    });
                });

                ui.add_space(4.0);

                let visible: Vec<(String, String)> = self
                    .visible_devices()
                    .into_iter()
                    .map(|dev| {
                        (
                            dev.id.clone(),
                            format!(
                                "{} — {} ({}, {})",
                                dev.device_path.display(),
                                dev.name,
                                format_bytes_human(dev.size_bytes),
                                dev.bus_type
                            ),
                        )
                    })
                    .collect();
                let selected_label = self
                    .selected_device()
                    .map(|d| {
                        let tag = if d.is_system {
                            " [SYSTEM]"
                        } else if d.is_read_only {
                            " [RO]"
                        } else if d.is_virtual {
                            " [VIRTUAL]"
                        } else {
                            ""
                        };
                        format!(
                            "{} — {} ({}, {}){}",
                            d.device_path.display(),
                            d.name,
                            format_bytes_human(d.size_bytes),
                            d.bus_type,
                            tag
                        )
                    })
                    .unwrap_or_else(|| "No removable USB drives detected".into());

                ui.add_enabled_ui(enabled, |ui| {
                    egui::ComboBox::from_id_salt("beagle_device_combo")
                        .width(ui.available_width())
                        .selected_text(selected_label)
                        .show_ui(ui, |ui| {
                            if visible.is_empty() {
                                ui.label("Plug in a USB drive (auto-detected live)");
                            }
                            for (dev_id, label) in &visible {
                                ui.selectable_value(
                                    &mut self.selected_device_id,
                                    Some(dev_id.clone()),
                                    label,
                                );
                            }
                        });
                });

                if let Some(dev) = self.selected_device()
                    && !dev.is_safe_removable()
                {
                    ui.add_space(4.0);
                    ui.colored_label(
                        Color32::from_rgb(245, 166, 35),
                        "WARNING: Non-removable/system disk selected. Protected unless 'Allow unsafe' is enabled.",
                    );
                    ui.add_enabled(
                        enabled,
                        egui::Checkbox::new(
                            &mut self.allow_unsafe,
                            "Allow unsafe non-removable target (DANGEROUS)",
                        ),
                    );
                }

                if let Some(ref err) = self.device_error {
                    ui.colored_label(Color32::from_rgb(235, 87, 87), err);
                }
            });
    }
}

impl Drop for BeagleApp {
    fn drop(&mut self) {
        self.save_prefs();
        self.watcher_cancel.cancel();
        if let Some(ref run) = self.active_run {
            run.cancel.cancel();
        }
        if let Some(ref modal) = self.checksum_modal {
            modal.cancel.cancel();
        }
    }
}

impl eframe::App for BeagleApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.set_visuals(if self.dark_mode {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        });

        #[cfg(feature = "screenshot-demo")]
        self.step_screenshot_runner(ctx);

        self.poll_background();
        self.poll_active_job(ctx);

        // Handle OS drag-and-drop of ISO/IMG files onto the window
        if self.active_run.is_none() {
            let dropped: Vec<PathBuf> = ctx.input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .filter_map(|f| f.path.clone())
                    .collect()
            });
            if let Some(first) = dropped.into_iter().next() {
                self.tab = ActiveTab::Flash;
                self.set_image_path(first, ctx);
            }
        }

        let is_running = self.active_run.is_some();

        // Top Header + Mode Tabs
        egui::TopBottomPanel::top("beagle_header")
            .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(10.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Beagle").strong().size(20.0));
                    ui.weak("Bootable USB Creator");
                    let has_update = self
                        .update_info
                        .as_ref()
                        .is_some_and(|u| u.update_available);
                    let ver_label = if self.update_checking {
                        format!("v{CURRENT_VERSION} …")
                    } else if let Some(ref info) = self.update_info
                        && info.update_available
                    {
                        format!("Update: v{}", info.latest_version)
                    } else {
                        format!("v{CURRENT_VERSION}")
                    };
                    let ver_text = if has_update {
                        RichText::new(ver_label)
                            .small()
                            .strong()
                            .color(Color32::from_rgb(86, 204, 157))
                    } else {
                        RichText::new(ver_label).small()
                    };
                    if ui
                        .add(egui::Button::new(ver_text).small())
                        .on_hover_text("Check for Beagle updates")
                        .clicked()
                    {
                        self.update_modal_open = true;
                        if self.update_info.is_none() || self.update_error.is_some() {
                            self.trigger_manual_update_check(ctx);
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let theme_lbl = if self.dark_mode { "Light" } else { "Dark" };
                        if ui.small_button(theme_lbl).clicked() {
                            self.dark_mode = !self.dark_mode;
                        }
                        match self.cli_status.clone() {
                            CliInstallStatus::Installable {
                                cli_bin,
                                target_link,
                            } => {
                                let btn = ui
                                    .add_enabled(
                                        !is_running,
                                        egui::Button::new("Install CLI").small(),
                                    )
                                    .on_hover_text(format!(
                                        "Install 'beagle' command to {}",
                                        target_link.display()
                                    ));
                                if btn.clicked() {
                                    let cancel = CancelToken::new();
                                    let (tx, rx) = mpsc::channel();
                                    self.banner_result = None;
                                    self.status_stage =
                                        format!("Installing CLI to {}...", target_link.display());
                                    self.progress_fraction = None;
                                    self.progress_detail.clear();
                                    self.progress_file.clear();
                                    spawn_install_cli_job(cli_bin, target_link, tx, ctx.clone());
                                    self.active_run = Some(ActiveRun { cancel, rx });
                                }
                            }
                            CliInstallStatus::Installed { link_path } => {
                                ui.label(
                                    RichText::new("CLI OK")
                                        .small()
                                        .color(Color32::from_rgb(86, 204, 157)),
                                )
                                .on_hover_text(format!(
                                    "CLI available on PATH: {}",
                                    link_path.display()
                                ));
                            }
                            CliInstallStatus::Unavailable => {}
                        }
                        let priv_badge = if is_root() {
                            RichText::new("ROOT")
                                .small()
                                .color(Color32::from_rgb(86, 204, 157))
                        } else {
                            RichText::new("ELEVATE ON START")
                                .small()
                                .color(Color32::from_rgb(130, 170, 255))
                        };
                        ui.label(priv_badge);
                    });
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add_enabled_ui(!is_running, |ui| {
                        ui.selectable_value(&mut self.tab, ActiveTab::Flash, "Flash ISO");
                        ui.selectable_value(&mut self.tab, ActiveTab::MultiBoot, "Multi-Boot");
                        ui.selectable_value(&mut self.tab, ActiveTab::Download, "Download");
                        ui.selectable_value(&mut self.tab, ActiveTab::Check, "Disk Check");
                        ui.selectable_value(&mut self.tab, ActiveTab::FreeDos, "FreeDOS");
                    });
                });

                // Non-intrusive update banner when a newer non-skipped release is available
                if let Some(info) = self.update_info.clone()
                    && info.update_available
                    && self.dismissed_update_version.as_deref()
                        != Some(info.latest_version.as_str())
                {
                    ui.add_space(6.0);
                    egui::Frame::group(ui.style())
                        .corner_radius(5.0)
                        .inner_margin(egui::Margin::symmetric(8, 5))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.colored_label(
                                    Color32::from_rgb(86, 204, 157),
                                    RichText::new(format!(
                                        "Update available: Beagle v{} (current: v{})",
                                        info.latest_version, info.current_version
                                    ))
                                    .strong()
                                    .size(12.0),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Skip").clicked() {
                                            self.dismissed_update_version =
                                                Some(info.latest_version.clone());
                                            self.save_prefs();
                                        }
                                        if ui.small_button("Open Release").clicked() {
                                            ctx.open_url(egui::OpenUrl::new_tab(&info.release_url));
                                        }
                                        if ui.small_button("Details / Download").clicked() {
                                            self.update_modal_open = true;
                                        }
                                    },
                                );
                            });
                        });
                }
            });

        // Bottom Shared Status / Progress / Log Panel
        egui::TopBottomPanel::bottom("beagle_status")
            .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(10.0))
            .show(ctx, |ui| {
                let mut dismiss_banner = false;
                if let Some((ok, ref summary, ref detail)) = self.banner_result {
                    let color = if ok {
                        Color32::from_rgb(72, 199, 142)
                    } else {
                        Color32::from_rgb(241, 70, 104)
                    };
                    ui.horizontal(|ui| {
                        ui.colored_label(color, RichText::new(summary).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Dismiss").clicked() {
                                dismiss_banner = true;
                            }
                        });
                    });
                    if !detail.is_empty() {
                        ui.label(RichText::new(detail).size(12.0));
                    }
                    ui.add_space(4.0);
                }
                if dismiss_banner {
                    self.banner_result = None;
                }

                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.status_stage).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(ref run) = self.active_run
                            && ui.button("Cancel").clicked()
                        {
                            run.cancel.cancel();
                        }
                        if ui
                            .small_button(if self.show_log { "Hide Log" } else { "Log" })
                            .clicked()
                        {
                            self.show_log = !self.show_log;
                        }
                    });
                });

                let frac = self.progress_fraction.unwrap_or(0.0);
                let mut bar = egui::ProgressBar::new(frac).animate(is_running);
                if !self.progress_detail.is_empty() {
                    bar = bar.text(&self.progress_detail);
                } else if self.progress_fraction.is_some() {
                    bar = bar.show_percentage();
                }
                ui.add(bar);

                if !self.progress_file.is_empty() {
                    ui.label(RichText::new(&self.progress_file).monospace().size(11.0));
                }

                if self.show_log {
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .max_height(110.0)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in &self.log_lines {
                                ui.label(RichText::new(line).monospace().size(11.0));
                            }
                        });
                }
            });

        // Center Scrollable Body (with pinned Flash action bar so START FLASH never scrolls off-screen)
        egui::CentralPanel::default().show(ctx, |ui| {
            if self.tab == ActiveTab::Flash {
                egui::TopBottomPanel::bottom("beagle_flash_cta")
                    .show_separator_line(true)
                    .frame(egui::Frame::NONE.inner_margin(egui::Margin {
                        left: 0,
                        right: 0,
                        top: 8,
                        bottom: 2,
                    }))
                    .show_inside(ui, |ui| {
                        self.render_flash_start_button(ui, !is_running);
                    });
            }

            egui::ScrollArea::vertical()
                .auto_shrink(false)
                .show(ui, |ui| {
                    if self.tab != ActiveTab::Download {
                        self.render_device_picker(ui, ctx, !is_running);
                        ui.add_space(6.0);
                    }
                    match self.tab {
                        ActiveTab::Flash => self.render_flash_tab(ui, ctx, !is_running),
                        ActiveTab::MultiBoot => self.render_multiboot_tab(ui, ctx, !is_running),
                        ActiveTab::Download => self.render_download_tab(ui, ctx, !is_running),
                        ActiveTab::Check => self.render_check_tab(ui, !is_running),
                        ActiveTab::FreeDos => self.render_freedos_tab(ui, !is_running),
                    }
                });
        });

        self.render_confirmation_modal(ctx);
        self.render_checksum_modal(ctx);
        self.render_update_modal(ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::elevate::{GuiJob, applescript_escape, build_cli_args, shell_quote_posix};
    use beagle_core::{
        DiskCheckMode, DiskCheckOptions, FlashMode, FlashOptions, FreeDosOptions, IsoFilesystem,
        PartitionScheme, TargetSystem, WindowsUnattendOptions,
    };
    use std::path::PathBuf;

    #[test]
    fn shell_and_applescript_quoting_handle_special_chars() {
        assert_eq!(shell_quote_posix("/tmp/my file.iso"), "'/tmp/my file.iso'");
        assert_eq!(shell_quote_posix("bob's.iso"), "'bob'\\''s.iso'");
        assert_eq!(
            applescript_escape(r#"echo "hi" && \test"#),
            r#"echo \"hi\" && \\test"#
        );
    }

    #[test]
    fn build_cli_args_maps_flash_check_and_freedos_jobs() {
        let flash_job = GuiJob::Flash {
            image: PathBuf::from("/isos/Win11 25H2.iso"),
            target: "/dev/disk4".into(),
            options: FlashOptions {
                mode: FlashMode::Iso,
                partition_scheme: Some(PartitionScheme::Gpt),
                target_system: TargetSystem::Uefi,
                iso_filesystem: IsoFilesystem::Exfat,
                volume_label: Some("WIN11".into()),
                verify: true,
                eject: true,
                windows_unattend: WindowsUnattendOptions {
                    bypass_hardware_checks: true,
                    bypass_msa: true,
                    local_account: Some("marco".into()),
                    disable_privacy_questions: true,
                    disable_bitlocker: true,
                    image_index: Some(6),
                },
                win_driver_dirs: vec![PathBuf::from("/drivers/nvme")],
                persist_mib: Some(4096),
                persist_label: Some("writable".into()),
                ..Default::default()
            },
        };
        let args = build_cli_args(&flash_job);
        assert!(args.contains(&"--json".to_string()));
        assert!(args.contains(&"--fs".to_string()));
        assert!(args.contains(&"exfat".to_string()));
        assert!(args.contains(&"--win-bypass-hw".to_string()));
        assert!(args.contains(&"--win-local-user".to_string()));
        assert!(args.contains(&"marco".to_string()));
        assert!(args.contains(&"--win-edition-index".to_string()));
        assert!(args.contains(&"6".to_string()));
        assert!(args.contains(&"--win-driver".to_string()));
        assert!(args.contains(&"/drivers/nvme".to_string()));
        assert!(args.contains(&"--persist-mib".to_string()));
        assert!(args.contains(&"4096".to_string()));
        assert_eq!(args.last().unwrap(), "/dev/disk4");

        let check_job = GuiJob::Check {
            target: "/dev/sdb".into(),
            options: DiskCheckOptions {
                mode: DiskCheckMode::FullBadBlocks { passes: 2 },
                ..Default::default()
            },
        };
        let cargs = build_cli_args(&check_job);
        assert_eq!(
            cargs,
            vec![
                "--json", "check", "--yes", "--mode", "full", "--passes", "2", "/dev/sdb"
            ]
        );

        let dos_job = GuiJob::FreeDos {
            target: "/dev/disk5".into(),
            options: FreeDosOptions {
                volume_label: "BIOS_UPD".into(),
                extra_paths: vec![PathBuf::from("/tmp/BIOS.ROM")],
                ..Default::default()
            },
        };
        let dargs = build_cli_args(&dos_job);
        assert!(dargs.contains(&"freedos".to_string()));
        assert!(dargs.contains(&"--copy".to_string()));
        assert!(dargs.contains(&"/tmp/BIOS.ROM".to_string()));

        let dl_flash_job = GuiJob::DownloadAndFlash {
            query: beagle_core::DownloadQuery {
                distro: beagle_core::DistroId::Ubuntu,
                variant: Some("desktop".into()),
                version: Some("24.04".into()),
                arch: beagle_core::IsoArch::X86_64,
                language: None,
            },
            dl_dir: PathBuf::from("/tmp/dl"),
            target: "/dev/disk4".into(),
            options: FlashOptions::default(),
        };
        let dl_args = build_cli_args(&dl_flash_job);
        assert!(dl_args.contains(&"flash".to_string()));
        assert!(dl_args.contains(&"download:ubuntu".to_string()));
        assert!(dl_args.contains(&"--dl-variant".to_string()));
        assert_eq!(dl_args.last().unwrap(), "/dev/disk4");
    }

    #[test]
    fn embedded_icon_and_prefs_round_trip() {
        let icon = super::icon::app_icon();
        assert_eq!(icon.width, 64);
        assert_eq!(icon.height, 64);
        assert_eq!(icon.rgba.len(), 64 * 64 * 4);
        assert!(icon.rgba.iter().skip(3).step_by(4).any(|&a| a == 255));

        let prefs = super::prefs::GuiPrefs {
            dark_mode: false,
            dl_auto_switch_flash: false,
            ..Default::default()
        };
        let json = serde_json::to_string(&prefs).unwrap();
        let decoded: super::prefs::GuiPrefs = serde_json::from_str(&json).unwrap();
        assert!(!decoded.dark_mode);
        assert!(!decoded.dl_auto_switch_flash);

        // Verify direct CLI symlink installation into a temporary directory
        let tmp = std::env::temp_dir().join(format!("beagle-cli-link-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let fake_cli = tmp.join("beagle-bin");
        std::fs::write(&fake_cli, b"#!/bin/sh\n").unwrap();
        let link = tmp.join("bin").join("beagle");
        super::elevate::install_cli_link_direct(&fake_cli, &link).unwrap();
        assert!(link.exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
