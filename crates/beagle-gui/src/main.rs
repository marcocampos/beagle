mod elevate;
mod icon;
mod prefs;
mod worker;

use beagle_core::{
    BlockDevice, CancelToken, CatalogEntry, DeviceEvent, DeviceSafetyPolicy, DiskCheckMode,
    DiskCheckOptions, DistroId, DownloadOptions, DownloadQuery, FileChecksums, FlashMode,
    FlashOptions, FlashStage, FreeDosOptions, ImageInfo, ImageKind, IsoArch, IsoDownloader,
    IsoFilesystem, MultiBootInitOptions, PartitionScheme, ProgressEvent, TargetSystem,
    WindowsUnattendOptions, parse_checksum_file,
};
use eframe::egui::{self, Color32, RichText, Vec2};
use elevate::{
    ChecksumUpdate, CliInstallStatus, GuiJob, JobUpdate, detect_cli_install_status,
    format_bytes_human, is_root, spawn_checksum_job, spawn_download_job, spawn_install_cli_job,
    spawn_job,
};
use prefs::GuiPrefs;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use worker::{BackgroundMsg, inspect_image_async, refresh_devices_async, start_device_watcher};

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

            status_stage: "Ready".into(),
            progress_fraction: None,
            progress_detail: String::new(),
            progress_file: String::new(),
            banner_result: None,
            log_lines: vec!["Beagle GUI ready — insert a USB drive or select an image.".into()],
            show_log: false,
        };

        if let Some(path) = initial_image {
            app.set_image_path(path, ctx);
        }
        app
    }

    fn save_prefs(&self) {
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
                        "⚠ Non-removable/system disk selected. Protected unless 'Allow unsafe' is enabled.",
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

    fn render_flash_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, enabled: bool) {
        // Boot selection / Image card
        egui::Frame::group(ui.style())
            .corner_radius(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Boot Selection (Image)").strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(enabled, egui::Button::new("Select..."))
                            .clicked()
                            && let Some(path) = rfd::FileDialog::new()
                                .add_filter(
                                    "Disk & ISO Images",
                                    &["iso", "img", "raw", "gz", "xz", "zst"],
                                )
                                .pick_file()
                        {
                            self.set_image_path(path, ctx);
                        }
                        if ui
                            .add_enabled(enabled, egui::Button::new("Download..."))
                            .on_hover_text("Download an official Ubuntu, Debian, Fedora, Alpine, Arch, FreeDOS, or Windows ISO")
                            .clicked()
                        {
                            self.tab = ActiveTab::Download;
                        }
                        if ui
                            .add_enabled(enabled && self.image_path.is_some(), egui::Button::new("#"))
                            .on_hover_text("Compute MD5, SHA-1, SHA-256, and SHA-512 checksums")
                            .clicked()
                            && let Some(path) = self.image_path.clone()
                        {
                            self.open_checksum_modal(path, ctx);
                        }
                    });
                });

                ui.add_space(4.0);
                if let Some(ref path) = self.image_path {
                    ui.label(
                        RichText::new(path.display().to_string())
                            .monospace()
                            .size(12.0),
                    );
                } else {
                    ui.weak("Click 'Select...' or drag & drop an .iso, .img, .gz, .xz, or .zst file here.");
                }

                if self.image_inspecting {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Inspecting image headers...");
                    });
                } else if let Some(ref err) = self.image_error {
                    ui.colored_label(Color32::from_rgb(235, 87, 87), err);
                } else if let Some(ref info) = self.image_info {
                    ui.add_space(4.0);
                    let kind_str = match info.kind {
                        ImageKind::WindowsIso => "Windows ISO",
                        ImageKind::WindowsXpIso => "Windows XP/2003 ISO",
                        ImageKind::HybridIso => "Hybrid Linux ISO",
                        ImageKind::StandardIso => "Standard ISO",
                        ImageKind::RawDisk => "Raw Disk Image",
                        ImageKind::Unknown => "Raw Binary Image",
                    };
                    let mut badges = vec![
                        kind_str.to_string(),
                        format_bytes_human(info.file_size),
                        format!("Recommended: {:?}", info.recommended_mode),
                    ];
                    if info.has_large_wim {
                        badges.push("WIM > 4 GiB".into());
                    }
                    ui.colored_label(Color32::from_rgb(86, 204, 157), badges.join("  •  "));
                }
            });

        ui.add_space(6.0);

        // Format & Boot Options card
        egui::Frame::group(ui.style())
            .corner_radius(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.label(RichText::new("Partition & Format Options").strong());
                ui.add_space(4.0);

                ui.add_enabled_ui(enabled, |ui| {
                    egui::Grid::new("flash_opts_grid")
                        .num_columns(2)
                        .spacing([14.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Write mode");
                            egui::ComboBox::from_id_salt("mode_combo")
                                .width(220.0)
                                .selected_text(format!("{:?}", self.flash_mode))
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.flash_mode,
                                        FlashMode::Auto,
                                        "Auto (Recommended)",
                                    );
                                    ui.selectable_value(
                                        &mut self.flash_mode,
                                        FlashMode::Iso,
                                        "ISO Extract (FAT32 / exFAT)",
                                    );
                                    ui.selectable_value(
                                        &mut self.flash_mode,
                                        FlashMode::Raw,
                                        "Raw / DD Image",
                                    );
                                });
                            ui.end_row();

                            ui.label("Partition scheme");
                            egui::ComboBox::from_id_salt("scheme_combo")
                                .width(220.0)
                                .selected_text(match self.partition_choice {
                                    PartitionChoice::Auto => "Auto",
                                    PartitionChoice::Gpt => "GPT (UEFI)",
                                    PartitionChoice::Mbr => "MBR (BIOS / Dual)",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.partition_choice,
                                        PartitionChoice::Auto,
                                        "Auto",
                                    );
                                    ui.selectable_value(
                                        &mut self.partition_choice,
                                        PartitionChoice::Gpt,
                                        "GPT (UEFI)",
                                    );
                                    ui.selectable_value(
                                        &mut self.partition_choice,
                                        PartitionChoice::Mbr,
                                        "MBR (BIOS / Dual)",
                                    );
                                });
                            ui.end_row();

                            ui.label("Target system");
                            egui::ComboBox::from_id_salt("target_sys_combo")
                                .width(220.0)
                                .selected_text(match self.target_system {
                                    TargetSystem::Auto => "Auto",
                                    TargetSystem::Uefi => "UEFI (non-CSM)",
                                    TargetSystem::Bios => "Legacy BIOS / CSM",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.target_system,
                                        TargetSystem::Auto,
                                        "Auto",
                                    );
                                    ui.selectable_value(
                                        &mut self.target_system,
                                        TargetSystem::Uefi,
                                        "UEFI (non-CSM)",
                                    );
                                    ui.selectable_value(
                                        &mut self.target_system,
                                        TargetSystem::Bios,
                                        "Legacy BIOS / CSM",
                                    );
                                });
                            ui.end_row();

                            ui.label("Filesystem");
                            egui::ComboBox::from_id_salt("fs_combo")
                                .width(220.0)
                                .selected_text(match self.iso_fs {
                                    IsoFilesystem::Auto => "Auto (FAT32 / exFAT)",
                                    IsoFilesystem::Fat32 => "FAT32 (auto WIM split)",
                                    IsoFilesystem::Exfat => "exFAT + UEFI ESP (no 4 GiB limit)",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.iso_fs,
                                        IsoFilesystem::Auto,
                                        "Auto (FAT32 / exFAT)",
                                    );
                                    ui.selectable_value(
                                        &mut self.iso_fs,
                                        IsoFilesystem::Fat32,
                                        "FAT32 (auto WIM split)",
                                    );
                                    ui.selectable_value(
                                        &mut self.iso_fs,
                                        IsoFilesystem::Exfat,
                                        "exFAT + UEFI ESP (no 4 GiB limit)",
                                    );
                                });
                            ui.end_row();

                            ui.label("Volume label");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.volume_label)
                                    .desired_width(220.0)
                                    .hint_text("Auto from ISO"),
                            );
                            ui.end_row();
                        });

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.verify, "Verify SHA-256 after write");
                        ui.checkbox(&mut self.eject, "Eject when done");
                    });
                });
            });

        // Conditional Windows Options section (Vista / 7 / 10 / 11)
        let is_windows = matches!(
            self.image_info.as_ref().map(|i| i.kind),
            Some(ImageKind::WindowsIso)
        );
        if is_windows {
            let editions = self
                .image_info
                .as_ref()
                .map(|i| i.windows_editions.clone())
                .unwrap_or_default();
            let is_vista_or_win7 = !editions.is_empty()
                && editions.iter().all(|e| {
                    e.build
                        .as_deref()
                        .is_some_and(|b| b.starts_with("6.0.") || b.starts_with("6.1."))
                });
            ui.add_space(6.0);
            egui::Frame::group(ui.style())
                .corner_radius(6.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.add_enabled_ui(enabled, |ui| {
                        if is_vista_or_win7 {
                            ui.label(RichText::new("Windows Vista / 7 Options").strong());
                            ui.weak(
                                "Edition pre-selection & $WinPEDriver$ injection supported. \
                                 Vista RTM and 32-bit ISOs auto-select Legacy BIOS (MBR).",
                            );
                        } else {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Windows 10/11 Unattended & Bypasses").strong(),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Recommended").clicked() {
                                            self.win_bypass_hw = true;
                                            self.win_bypass_msa = true;
                                            self.win_disable_privacy = true;
                                            self.win_disable_bitlocker = true;
                                        }
                                    },
                                );
                            });
                            ui.checkbox(
                                &mut self.win_bypass_hw,
                                "Bypass TPM 2.0, Secure Boot & 4 GiB RAM checks",
                            );
                            ui.checkbox(
                                &mut self.win_bypass_msa,
                                "Bypass Microsoft Account (online) requirement",
                            );
                            ui.checkbox(
                                &mut self.win_disable_privacy,
                                "Skip OOBE privacy & telemetry questions",
                            );
                            ui.checkbox(
                                &mut self.win_disable_bitlocker,
                                "Disable automatic BitLocker encryption",
                            );
                            ui.horizontal(|ui| {
                                ui.label("Local Admin username:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.win_local_user)
                                        .desired_width(170.0)
                                        .hint_text("Optional (e.g. admin)"),
                                );
                            });
                        }

                        if !editions.is_empty() {
                            ui.add_space(4.0);
                            let selected_ed_label = match self.win_edition_index {
                                None => "Ask during Setup (default)".to_string(),
                                Some(idx) => editions
                                    .iter()
                                    .find(|e| e.index == idx)
                                    .map(|e| format!("[{}] {}", e.index, e.name))
                                    .unwrap_or_else(|| format!("Edition #{idx}")),
                            };
                            ui.horizontal(|ui| {
                                ui.label("Windows Edition:");
                                egui::ComboBox::from_id_salt("win_edition_combo")
                                    .width(240.0)
                                    .selected_text(selected_ed_label)
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(
                                            &mut self.win_edition_index,
                                            None,
                                            "Ask during Setup (default)",
                                        );
                                        for ed in &editions {
                                            ui.selectable_value(
                                                &mut self.win_edition_index,
                                                Some(ed.index),
                                                format!("[{}] {}", ed.index, ed.name),
                                            );
                                        }
                                    });
                            });
                        }

                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label("Inject drivers ($WinPEDriver$):");
                            if ui.small_button("Add Driver Folder...").clicked()
                                && let Some(dir) = rfd::FileDialog::new().pick_folder()
                                && !self.win_driver_dirs.contains(&dir)
                            {
                                self.win_driver_dirs.push(dir);
                            }
                            if !self.win_driver_dirs.is_empty()
                                && ui.small_button("Clear").clicked()
                            {
                                self.win_driver_dirs.clear();
                            }
                        });
                        for drv in &self.win_driver_dirs {
                            ui.label(
                                RichText::new(format!("  • {}", drv.display()))
                                    .monospace()
                                    .size(11.0),
                            );
                        }
                    });
                });
        }

        // Conditional Live Linux Persistence section
        let is_hybrid_linux = matches!(
            self.image_info.as_ref().map(|i| i.kind),
            Some(ImageKind::HybridIso | ImageKind::RawDisk)
        );
        if is_hybrid_linux {
            ui.add_space(6.0);
            egui::Frame::group(ui.style())
                .corner_radius(6.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.add_enabled_ui(enabled, |ui| {
                        ui.checkbox(
                            &mut self.enable_persistence,
                            RichText::new("Create Live Linux ext4 persistence partition").strong(),
                        );
                        if self.enable_persistence {
                            ui.horizontal(|ui| {
                                ui.checkbox(
                                    &mut self.persist_use_all_free,
                                    "Use all remaining space",
                                );
                                if !self.persist_use_all_free {
                                    ui.add(
                                        egui::DragValue::new(&mut self.persist_mib)
                                            .range(64..=131_072)
                                            .speed(64)
                                            .suffix(" MiB"),
                                    );
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.label("Label:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.persist_label)
                                        .desired_width(180.0)
                                        .hint_text("Auto (writable / persistence)"),
                                );
                            });
                        }
                    });
                });
        }

        ui.add_space(10.0);

        let can_start = enabled
            && self.selected_device().is_some()
            && self.image_path.is_some()
            && !self.image_inspecting;
        let start_btn = egui::Button::new(RichText::new("START FLASH").strong().size(15.0))
            .min_size(Vec2::new(ui.available_width(), 36.0));
        if ui.add_enabled(can_start, start_btn).clicked()
            && let (Some(dev), Some(image)) =
                (self.selected_device().cloned(), self.image_path.clone())
        {
            let unattend = WindowsUnattendOptions {
                bypass_hardware_checks: self.win_bypass_hw,
                bypass_msa: self.win_bypass_msa,
                local_account: (!self.win_local_user.trim().is_empty())
                    .then(|| self.win_local_user.trim().to_string()),
                disable_privacy_questions: self.win_disable_privacy,
                disable_bitlocker: self.win_disable_bitlocker,
                image_index: self.win_edition_index,
            };
            if let Err(e) = unattend.validate() {
                self.banner_result = Some((false, "Invalid Windows option".into(), e.to_string()));
                return;
            }

            let options = FlashOptions {
                mode: self.flash_mode,
                partition_scheme: self.partition_choice.to_option(),
                target_system: self.target_system,
                iso_filesystem: self.iso_fs,
                volume_label: (!self.volume_label.trim().is_empty())
                    .then(|| self.volume_label.trim().to_string()),
                verify: self.verify,
                eject: self.eject,
                safety: DeviceSafetyPolicy {
                    allow_unsafe_target: self.allow_unsafe,
                },
                windows_unattend: unattend,
                win_driver_dirs: self.win_driver_dirs.clone(),
                persist_mib: self
                    .enable_persistence
                    .then_some(if self.persist_use_all_free {
                        0
                    } else {
                        self.persist_mib
                    }),
                persist_label: (self.enable_persistence && !self.persist_label.trim().is_empty())
                    .then(|| self.persist_label.trim().to_string()),
                ..FlashOptions::default()
            };

            self.pending_confirm = Some(PendingConfirmation {
                title: "Confirm Destructive USB Flash".into(),
                summary_lines: vec![
                    format!("Image:  {}", image.display()),
                    format!(
                        "Target: {} ({}, {}, {})",
                        dev.device_path.display(),
                        dev.name,
                        format_bytes_human(dev.size_bytes),
                        dev.bus_type
                    ),
                    "ALL DATA ON THIS DEVICE WILL BE PERMANENTLY ERASED.".into(),
                ],
                job: GuiJob::Flash {
                    image,
                    target: dev.device_path.to_string_lossy().into_owned(),
                    options,
                },
            });
        }
    }

    fn render_multiboot_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, enabled: bool) {
        egui::Frame::group(ui.style())
            .corner_radius(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.label(RichText::new("Beagle Multi-Boot UEFI USB (Ventoy-style)").strong());
                ui.add_space(4.0);
                ui.weak(
                    "Formats the USB drive once (exFAT + dual-arch UEFI Menu ESP) so you can carry \
                     multiple Linux & utility ISOs on a single drive and pick which to boot.",
                );
                ui.add_space(8.0);

                ui.add_enabled_ui(enabled, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Volume label:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.mb_label)
                                .desired_width(180.0)
                                .hint_text("BEAGLE_MB"),
                        );
                    });

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Initial ISO files (/isos/):").strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !self.mb_initial_isos.is_empty()
                                && ui.small_button("Clear").clicked()
                            {
                                self.mb_initial_isos.clear();
                            }
                            if ui.small_button("Add ISO(s)...").clicked()
                                && let Some(paths) = rfd::FileDialog::new()
                                    .add_filter("ISO Images", &["iso"])
                                    .pick_files()
                            {
                                for p in paths {
                                    if !self.mb_initial_isos.contains(&p) {
                                        self.mb_initial_isos.push(p);
                                    }
                                }
                            }
                        });
                    });
                    if self.mb_initial_isos.is_empty() {
                        ui.weak("Optional — you can also drop .iso files into /isos/ later.");
                    } else {
                        for p in &self.mb_initial_isos {
                            ui.label(
                                RichText::new(format!("  • {}", p.display()))
                                    .monospace()
                                    .size(11.0),
                            );
                        }
                    }

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.mb_verify, "Verify SHA-256");
                        ui.checkbox(&mut self.mb_eject, "Eject when done");
                    });
                });
            });

        ui.add_space(8.0);
        let can_target = enabled && self.selected_device().is_some();

        let init_btn = egui::Button::new(
            RichText::new("INITIALIZE MULTI-BOOT USB")
                .strong()
                .size(14.5),
        )
        .min_size(Vec2::new(ui.available_width(), 34.0));
        if ui.add_enabled(can_target, init_btn).clicked()
            && let Some(dev) = self.selected_device().cloned()
        {
            let label = if self.mb_label.trim().is_empty() {
                "BEAGLE_MB".to_string()
            } else {
                self.mb_label.trim().to_string()
            };
            let options = MultiBootInitOptions {
                volume_label: label.clone(),
                initial_isos: self.mb_initial_isos.clone(),
                verify: self.mb_verify,
                eject: self.mb_eject,
                safety: DeviceSafetyPolicy {
                    allow_unsafe_target: self.allow_unsafe,
                },
            };
            self.pending_confirm = Some(PendingConfirmation {
                title: "Confirm Multi-Boot USB Initialization".into(),
                summary_lines: vec![
                    format!(
                        "Target: {} ({}, {})",
                        dev.device_path.display(),
                        dev.name,
                        format_bytes_human(dev.size_bytes)
                    ),
                    format!(
                        "Action: Format exFAT '{}' + UEFI Multi-Boot Menu ({} initial ISO(s))",
                        label,
                        options.initial_isos.len()
                    ),
                    "ALL EXISTING DATA ON THIS DEVICE WILL BE PERMANENTLY ERASED.".into(),
                ],
                job: GuiJob::MultiBootInit {
                    target: dev.device_path.to_string_lossy().into_owned(),
                    options,
                },
            });
        }

        ui.add_space(6.0);
        let add_btn =
            egui::Button::new(RichText::new("ADD ISO TO EXISTING MULTI-BOOT USB...").size(13.0))
                .min_size(Vec2::new(ui.available_width(), 30.0));
        if ui.add_enabled(can_target, add_btn).clicked()
            && let Some(iso) = rfd::FileDialog::new()
                .add_filter("ISO Images", &["iso"])
                .pick_file()
            && let Some(dev) = self.selected_device().cloned()
        {
            let job = GuiJob::MultiBootAdd {
                target: dev.device_path.to_string_lossy().into_owned(),
                iso,
                verify: self.mb_verify,
                allow_unsafe: self.allow_unsafe,
            };
            self.start_confirmed_job(job, ctx);
        }
    }

    fn render_download_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, enabled: bool) {
        egui::Frame::group(ui.style())
            .corner_radius(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.label(RichText::new("Official OS ISO Catalog").strong());
                ui.add_space(4.0);
                ui.weak(
                    "Resolves official upstream download links & SHA-256 checksums dynamically.",
                );
                ui.add_space(6.0);

                let selected_entry = self.catalog.get(self.selected_catalog_idx).cloned();
                let selected_name = selected_entry
                    .as_ref()
                    .map(|e| format!("{} — {} ({})", e.name, e.variant, e.version))
                    .unwrap_or_else(|| "Select an OS...".into());

                ui.add_enabled_ui(enabled, |ui| {
                    egui::Grid::new("download_opts_grid")
                        .num_columns(2)
                        .spacing([14.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Operating system");
                            egui::ComboBox::from_id_salt("dl_catalog_combo")
                                .width(290.0)
                                .selected_text(selected_name)
                                .show_ui(ui, |ui| {
                                    for (idx, item) in self.catalog.iter().enumerate() {
                                        let label = format!(
                                            "{} ({}, {})",
                                            item.name, item.variant, item.version
                                        );
                                        ui.selectable_value(
                                            &mut self.selected_catalog_idx,
                                            idx,
                                            label,
                                        );
                                    }
                                });
                            ui.end_row();

                            ui.label("Architecture");
                            egui::ComboBox::from_id_salt("dl_arch_combo")
                                .width(180.0)
                                .selected_text(match self.dl_arch {
                                    IsoArch::X86_64 => "x86_64 / amd64 (PC)",
                                    IsoArch::Aarch64 => "aarch64 / arm64",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.dl_arch,
                                        IsoArch::X86_64,
                                        "x86_64 / amd64 (PC)",
                                    );
                                    ui.selectable_value(
                                        &mut self.dl_arch,
                                        IsoArch::Aarch64,
                                        "aarch64 / arm64",
                                    );
                                });
                            ui.end_row();

                            if let Some(ref entry) = selected_entry
                                && matches!(entry.distro, DistroId::Windows11 | DistroId::Windows10)
                            {
                                ui.label("Language");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.dl_language)
                                        .desired_width(220.0)
                                        .hint_text("English (United States)"),
                                );
                                ui.end_row();
                            }

                            ui.label("Save to folder");
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(self.dl_output_dir.display().to_string())
                                        .monospace()
                                        .size(11.5),
                                );
                                if ui.small_button("Browse...").clicked()
                                    && let Some(dir) = rfd::FileDialog::new()
                                        .set_directory(&self.dl_output_dir)
                                        .pick_folder()
                                {
                                    self.dl_output_dir = dir;
                                }
                            });
                            ui.end_row();
                        });

                    if let Some(ref entry) = selected_entry {
                        ui.add_space(4.0);
                        ui.weak(&entry.description);
                    }

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.dl_resume, "Resume partial downloads");
                        ui.checkbox(&mut self.dl_verify, "Verify SHA-256");
                        ui.checkbox(&mut self.dl_overwrite, "Overwrite existing");
                    });
                    ui.checkbox(
                        &mut self.dl_auto_switch_flash,
                        "Auto-load into Flash tab when finished (1-click Download → Flash)",
                    );
                });
            });

        if let Some(ref downloaded) = self.last_downloaded_iso.clone() {
            ui.add_space(6.0);
            egui::Frame::group(ui.style())
                .corner_radius(6.0)
                .inner_margin(8.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.colored_label(
                            Color32::from_rgb(86, 204, 157),
                            format!(
                                "Ready: {}",
                                downloaded
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("image.iso")
                            ),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add_enabled(enabled, egui::Button::new("Use in Flash Tab →"))
                                .clicked()
                            {
                                self.set_image_path(downloaded.clone(), ctx);
                                self.tab = ActiveTab::Flash;
                            }
                        });
                    });
                });
        }

        ui.add_space(10.0);
        let can_start = enabled && self.catalog.get(self.selected_catalog_idx).is_some();
        let btn = egui::Button::new(RichText::new("DOWNLOAD & VERIFY ISO").strong().size(15.0))
            .min_size(Vec2::new(ui.available_width(), 36.0));
        if ui.add_enabled(can_start, btn).clicked()
            && let Some(entry) = self.catalog.get(self.selected_catalog_idx).cloned()
        {
            let query = DownloadQuery {
                distro: entry.distro,
                variant: Some(entry.variant),
                version: Some(entry.version),
                arch: self.dl_arch,
                language: if matches!(entry.distro, DistroId::Windows11 | DistroId::Windows10)
                    && !self.dl_language.trim().is_empty()
                {
                    Some(self.dl_language.trim().to_string())
                } else {
                    None
                },
            };
            let options = DownloadOptions {
                output_dir: self.dl_output_dir.clone(),
                output_path: None,
                resume: self.dl_resume,
                verify_sha256: self.dl_verify,
                overwrite: self.dl_overwrite,
            };

            let cancel = CancelToken::new();
            let (tx, rx) = mpsc::channel();
            self.banner_result = None;
            self.status_stage = "Resolving official download...".into();
            self.progress_fraction = Some(0.0);
            self.progress_detail.clear();
            self.progress_file.clear();
            spawn_download_job(query, options, cancel.clone(), tx, ctx.clone());
            self.active_run = Some(ActiveRun { cancel, rx });
        }

        if let Some(dev) = self.selected_device().cloned()
            && let Some(entry) = self.catalog.get(self.selected_catalog_idx).cloned()
        {
            ui.add_space(6.0);
            let flash_now_lbl = format!(
                "DOWNLOAD & FLASH TO {} ({})",
                dev.device_path.display(),
                format_bytes_human(dev.size_bytes)
            );
            let flash_now_btn = egui::Button::new(RichText::new(flash_now_lbl).size(13.0))
                .min_size(Vec2::new(ui.available_width(), 32.0));
            if ui.add_enabled(can_start, flash_now_btn).clicked() {
                let query = DownloadQuery {
                    distro: entry.distro,
                    variant: Some(entry.variant.clone()),
                    version: Some(entry.version.clone()),
                    arch: self.dl_arch,
                    language: if matches!(entry.distro, DistroId::Windows11 | DistroId::Windows10)
                        && !self.dl_language.trim().is_empty()
                    {
                        Some(self.dl_language.trim().to_string())
                    } else {
                        None
                    },
                };
                let flash_opts = FlashOptions {
                    verify: self.verify,
                    eject: self.eject,
                    safety: DeviceSafetyPolicy {
                        allow_unsafe_target: self.allow_unsafe,
                    },
                    ..FlashOptions::default()
                };
                self.pending_confirm = Some(PendingConfirmation {
                    title: "Confirm Download & Destructive USB Flash".into(),
                    summary_lines: vec![
                        format!(
                            "OS:     {} ({}, {})",
                            entry.name, entry.variant, self.dl_arch
                        ),
                        format!("Cache:  {}", self.dl_output_dir.display()),
                        format!(
                            "Target: {} ({}, {})",
                            dev.device_path.display(),
                            dev.name,
                            format_bytes_human(dev.size_bytes)
                        ),
                        "ALL DATA ON THIS DEVICE WILL BE PERMANENTLY ERASED AFTER DOWNLOAD.".into(),
                    ],
                    job: GuiJob::DownloadAndFlash {
                        query,
                        dl_dir: self.dl_output_dir.clone(),
                        target: dev.device_path.to_string_lossy().into_owned(),
                        options: flash_opts,
                    },
                });
            }
        }
    }

    fn render_check_tab(&mut self, ui: &mut egui::Ui, enabled: bool) {
        egui::Frame::group(ui.style())
            .corner_radius(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.label(RichText::new("USB Health & Fake-Capacity Diagnostics").strong());
                ui.add_space(4.0);
                ui.weak("Detects counterfeit (wrap-around / silent-drop) flash drives and bad NAND blocks.");
                ui.add_space(8.0);

                ui.add_enabled_ui(enabled, |ui| {
                    ui.radio_value(
                        &mut self.check_full,
                        false,
                        "Quick Fake-Capacity Probe (~1–5 s, power-of-2 & linear checkpoints)",
                    );
                    ui.radio_value(
                        &mut self.check_full,
                        true,
                        "Full Surface Bad-Block Scan (100% of reported capacity)",
                    );
                    if self.check_full {
                        ui.horizontal(|ui| {
                            ui.add_space(20.0);
                            ui.label("Passes:");
                            ui.add(egui::Slider::new(&mut self.check_passes, 1..=4));
                        });
                    }
                });
            });

        ui.add_space(10.0);
        let can_start = enabled && self.selected_device().is_some();
        let btn = egui::Button::new(RichText::new("START DISK CHECK").strong().size(15.0))
            .min_size(Vec2::new(ui.available_width(), 36.0));
        if ui.add_enabled(can_start, btn).clicked()
            && let Some(dev) = self.selected_device().cloned()
        {
            let mode = if self.check_full {
                DiskCheckMode::FullBadBlocks {
                    passes: self.check_passes,
                }
            } else {
                DiskCheckMode::QuickFakeCapacity
            };
            let options = DiskCheckOptions {
                mode,
                safety: DeviceSafetyPolicy {
                    allow_unsafe_target: self.allow_unsafe,
                },
            };
            self.pending_confirm = Some(PendingConfirmation {
                title: "Confirm Destructive Disk Check".into(),
                summary_lines: vec![
                    format!("Mode:   {mode:?}"),
                    format!(
                        "Target: {} ({}, {})",
                        dev.device_path.display(),
                        dev.name,
                        format_bytes_human(dev.size_bytes)
                    ),
                    "TEST PATTERNS WILL OVERWRITE EXISTING DATA ON THIS DRIVE.".into(),
                ],
                job: GuiJob::Check {
                    target: dev.device_path.to_string_lossy().into_owned(),
                    options,
                },
            });
        }
    }

    fn render_freedos_tab(&mut self, ui: &mut egui::Ui, enabled: bool) {
        egui::Frame::group(ui.style())
            .corner_radius(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.label(RichText::new("FreeDOS Bootable USB (Legacy BIOS)").strong());
                ui.add_space(4.0);
                ui.weak(
                    "Creates an MBR + FAT32 bootable DOS drive for BIOS/firmware flashing tools.",
                );
                ui.add_space(6.0);

                ui.add_enabled_ui(enabled, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Volume label:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.freedos_label)
                                .desired_width(180.0),
                        );
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label("System files:");
                        let src_text = self
                            .freedos_dir
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "Built-in pure-x86 DOS shell (KERNEL.SYS)".into());
                        ui.label(RichText::new(src_text).monospace().size(11.5));
                    });
                    ui.horizontal(|ui| {
                        if ui.button("Choose FreeDOS Folder...").clicked()
                            && let Some(dir) = rfd::FileDialog::new().pick_folder()
                        {
                            self.freedos_dir = Some(dir);
                        }
                        if self.freedos_dir.is_some() && ui.button("Use Built-in").clicked() {
                            self.freedos_dir = None;
                        }
                    });

                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Extra Files / Firmware Utilities").strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !self.freedos_extra_paths.is_empty()
                                && ui.small_button("Clear").clicked()
                            {
                                self.freedos_extra_paths.clear();
                            }
                            if ui.small_button("+ Folder").clicked()
                                && let Some(dir) = rfd::FileDialog::new().pick_folder()
                            {
                                self.freedos_extra_paths.push(dir);
                            }
                            if ui.small_button("+ File").clicked()
                                && let Some(files) = rfd::FileDialog::new().pick_files()
                            {
                                self.freedos_extra_paths.extend(files);
                            }
                        });
                    });
                    if self.freedos_extra_paths.is_empty() {
                        ui.weak("Optional: add motherboard BIOS flasher files to copy onto C:\\");
                    } else {
                        for p in &self.freedos_extra_paths {
                            ui.label(RichText::new(format!("• {}", p.display())).size(11.5));
                        }
                    }

                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.freedos_verify, "Verify SHA-256 after write");
                        ui.checkbox(&mut self.freedos_eject, "Eject when done");
                    });
                });
            });

        ui.add_space(10.0);
        let can_start = enabled && self.selected_device().is_some();
        let btn = egui::Button::new(RichText::new("CREATE FREEDOS USB").strong().size(15.0))
            .min_size(Vec2::new(ui.available_width(), 36.0));
        if ui.add_enabled(can_start, btn).clicked()
            && let Some(dev) = self.selected_device().cloned()
        {
            let options = FreeDosOptions {
                volume_label: if self.freedos_label.trim().is_empty() {
                    "BEAGLE_DOS".into()
                } else {
                    self.freedos_label.trim().to_string()
                },
                freedos_dir: self.freedos_dir.clone(),
                extra_paths: self.freedos_extra_paths.clone(),
                verify: self.freedos_verify,
                eject: self.freedos_eject,
                safety: DeviceSafetyPolicy {
                    allow_unsafe_target: self.allow_unsafe,
                },
            };
            self.pending_confirm = Some(PendingConfirmation {
                title: "Confirm FreeDOS USB Creation".into(),
                summary_lines: vec![
                    format!("Label:  {}", options.volume_label),
                    format!(
                        "Target: {} ({}, {})",
                        dev.device_path.display(),
                        dev.name,
                        format_bytes_human(dev.size_bytes)
                    ),
                    "ALL DATA ON THIS DEVICE WILL BE PERMANENTLY ERASED.".into(),
                ],
                job: GuiJob::FreeDos {
                    target: dev.device_path.to_string_lossy().into_owned(),
                    options,
                },
            });
        }
    }

    fn render_confirmation_modal(&mut self, ctx: &egui::Context) {
        let mut confirm_action: Option<GuiJob> = None;
        let mut close = false;

        if let Some(ref pending) = self.pending_confirm {
            egui::Window::new(&pending.title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(380.0);
                    for (idx, line) in pending.summary_lines.iter().enumerate() {
                        if idx + 1 == pending.summary_lines.len() {
                            ui.add_space(6.0);
                            ui.colored_label(
                                Color32::from_rgb(245, 101, 101),
                                RichText::new(line).strong(),
                            );
                        } else {
                            ui.label(line);
                        }
                    }
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let erase_btn = egui::Button::new(
                                RichText::new("Erase & Start")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(200, 48, 48));
                            if ui.add(erase_btn).clicked() {
                                confirm_action = Some(pending.job.clone());
                                close = true;
                            }
                        });
                    });
                });
        }

        if close {
            self.pending_confirm = None;
        }
        if let Some(job) = confirm_action {
            self.start_confirmed_job(job, ctx);
        }
    }

    fn open_checksum_modal(&mut self, path: PathBuf, ctx: &egui::Context) {
        if let Some(prev) = self.checksum_modal.take() {
            prev.cancel.cancel();
        }
        let cancel = CancelToken::new();
        let (tx, rx) = mpsc::channel();
        spawn_checksum_job(path.clone(), cancel.clone(), tx, ctx.clone());
        self.checksum_modal = Some(ChecksumModalState {
            path,
            cancel,
            rx: Some(rx),
            progress: 0.0,
            result: None,
            error: None,
            compare_input: String::new(),
            copied_label: None,
        });
    }

    fn render_checksum_modal(&mut self, ctx: &egui::Context) {
        let mut close = false;
        if let Some(ref mut modal) = self.checksum_modal {
            // Drain async hash progress/result messages
            let mut finish_rx = false;
            if let Some(ref rx) = modal.rx {
                while let Ok(upd) = rx.try_recv() {
                    match upd {
                        ChecksumUpdate::Progress(p) => modal.progress = p,
                        ChecksumUpdate::Done(cs) => {
                            modal.progress = 1.0;
                            modal.result = Some(cs);
                            finish_rx = true;
                        }
                        ChecksumUpdate::Failed(err) => {
                            modal.error = Some(err);
                            finish_rx = true;
                        }
                    }
                }
            }
            if finish_rx {
                modal.rx = None;
            }

            egui::Window::new("Image Checksums")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(450.0);
                    let fname = modal
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("image");
                    ui.label(RichText::new(fname).strong());
                    ui.add_space(6.0);

                    if let Some(ref err) = modal.error {
                        ui.colored_label(Color32::from_rgb(241, 70, 104), err);
                    } else if let Some(ref cs) = modal.result {
                        egui::Grid::new("checksum_modal_grid")
                            .num_columns(3)
                            .spacing([8.0, 6.0])
                            .show(ui, |ui| {
                                for (lbl, val) in [
                                    ("MD5", cs.md5.as_str()),
                                    ("SHA-1", cs.sha1.as_str()),
                                    ("SHA-256", cs.sha256.as_str()),
                                    ("SHA-512", cs.sha512.as_str()),
                                ] {
                                    ui.label(RichText::new(lbl).strong());
                                    let mut shown = val.to_string();
                                    ui.add(
                                        egui::TextEdit::singleline(&mut shown)
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(310.0)
                                            .interactive(true),
                                    );
                                    if ui.small_button("Copy").clicked() {
                                        ctx.copy_text(val.to_string());
                                        modal.copied_label = Some(format!("Copied {lbl}"));
                                    }
                                    ui.end_row();
                                }
                            });

                        if let Some(ref msg) = modal.copied_label {
                            ui.colored_label(
                                Color32::from_rgb(86, 204, 157),
                                RichText::new(msg).small(),
                            );
                        }

                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Verify against expected hash:").strong());
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Load SHA256SUMS...").clicked()
                                        && let Some(sums_path) = rfd::FileDialog::new().pick_file()
                                        && let Ok(text) = std::fs::read_to_string(&sums_path)
                                    {
                                        let entries = parse_checksum_file(&text);
                                        if let Some((_, _, hex)) =
                                            entries.into_iter().find(|(f, _, _)| {
                                                std::path::Path::new(f)
                                                    .file_name()
                                                    .and_then(|n| n.to_str())
                                                    .unwrap_or(f)
                                                    .eq_ignore_ascii_case(fname)
                                            })
                                        {
                                            modal.compare_input = hex;
                                        } else {
                                            modal.copied_label = Some(format!(
                                                "'{fname}' not found in {}",
                                                sums_path.display()
                                            ));
                                        }
                                    }
                                },
                            );
                        });
                        ui.add(
                            egui::TextEdit::singleline(&mut modal.compare_input)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(ui.available_width())
                                .hint_text("Paste MD5, SHA-1, SHA-256, or SHA-512 hash here..."),
                        );
                        if !modal.compare_input.trim().is_empty() {
                            match cs.compare_pasted(&modal.compare_input) {
                                Some((algo, true)) => {
                                    ui.colored_label(
                                        Color32::from_rgb(72, 199, 142),
                                        RichText::new(format!("✓ MATCH ({algo})")).strong(),
                                    );
                                }
                                Some((algo, false)) => {
                                    ui.colored_label(
                                        Color32::from_rgb(241, 70, 104),
                                        RichText::new(format!("✗ MISMATCH ({algo})")).strong(),
                                    );
                                }
                                None => {
                                    ui.weak("Enter a valid 32/40/64/128-character hex digest.");
                                }
                            }
                        }
                    } else {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Computing MD5, SHA-1, SHA-256, and SHA-512...");
                        });
                        ui.add(
                            egui::ProgressBar::new(modal.progress)
                                .show_percentage()
                                .animate(true),
                        );
                    }

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let lbl = if modal.rx.is_some() {
                                "Cancel"
                            } else {
                                "Close"
                            };
                            if ui.button(lbl).clicked() {
                                modal.cancel.cancel();
                                close = true;
                            }
                        });
                    });
                });
        }
        if close {
            self.checksum_modal = None;
        }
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
                                    RichText::new("CLI ✓")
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
            });

        // Bottom Shared Status / Progress / Log Panel
        egui::TopBottomPanel::bottom("beagle_status")
            .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(10.0))
            .show(ctx, |ui| {
                if let Some((ok, ref summary, ref detail)) = self.banner_result {
                    let color = if ok {
                        Color32::from_rgb(72, 199, 142)
                    } else {
                        Color32::from_rgb(241, 70, 104)
                    };
                    ui.colored_label(color, RichText::new(summary).strong());
                    if !detail.is_empty() {
                        ui.label(RichText::new(detail).size(12.0));
                    }
                    ui.add_space(4.0);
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

        // Center Scrollable Body
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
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
