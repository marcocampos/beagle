use crate::elevate::{GuiJob, format_bytes_human, spawn_download_job};
use crate::{ActiveRun, ActiveTab, BeagleApp, PartitionChoice, PendingConfirmation};
use beagle_core::{
    CancelToken, DeviceSafetyPolicy, DiskCheckMode, DiskCheckOptions, DistroId, DownloadOptions,
    DownloadQuery, FlashMode, FlashOptions, FreeDosOptions, ImageKind, IsoArch, IsoFilesystem,
    MultiBootInitOptions, TargetSystem, WindowsUnattendOptions,
};
use eframe::egui::{self, Color32, RichText, Vec2};
use std::sync::mpsc;

impl BeagleApp {
    pub(crate) fn render_flash_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        enabled: bool,
    ) {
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
    }

    pub(crate) fn render_flash_start_button(&mut self, ui: &mut egui::Ui, enabled: bool) {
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

    pub(crate) fn render_multiboot_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        enabled: bool,
    ) {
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

    pub(crate) fn render_download_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        enabled: bool,
    ) {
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
                        "Auto-load into Flash tab when finished (1-click Download -> Flash)",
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
                                .add_enabled(enabled, egui::Button::new("Use in Flash Tab ->"))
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
        let selected_entry = self.catalog.get(self.selected_catalog_idx).cloned();
        let is_windows_browser_only = selected_entry
            .as_ref()
            .is_some_and(|e| matches!(e.distro, DistroId::Windows11 | DistroId::Windows10));

        if is_windows_browser_only && let Some(entry) = selected_entry {
            let ms_url = match entry.distro {
                DistroId::Windows10 => {
                    "https://www.microsoft.com/en-us/software-download/windows10ISO"
                }
                _ => "https://www.microsoft.com/en-us/software-download/windows11",
            };
            egui::Frame::group(ui.style())
                .corner_radius(6.0)
                .inner_margin(8.0)
                .show(ui, |ui| {
                    ui.colored_label(
                        Color32::from_rgb(245, 194, 17),
                        RichText::new("Browser Download Required by Microsoft").strong(),
                    );
                    ui.label(
                        RichText::new(
                            "Microsoft enforces browser verification (Sentinel) for official Windows ISO downloads. \
                             Download the ISO in your browser, then select it below to flash with Beagle.",
                        )
                        .size(12.0),
                    );
                });
            ui.add_space(8.0);
            let open_btn = egui::Button::new(
                RichText::new(format!(
                    "OPEN MICROSOFT {} DOWNLOAD PAGE",
                    entry.distro.display_name().to_ascii_uppercase()
                ))
                .strong()
                .size(14.5),
            )
            .min_size(Vec2::new(ui.available_width(), 36.0));
            if ui.add(open_btn).clicked() {
                ctx.open_url(egui::OpenUrl::new_tab(ms_url));
            }
            ui.add_space(6.0);
            let pick_btn =
                egui::Button::new(RichText::new("SELECT DOWNLOADED ISO -> FLASH TAB").size(13.0))
                    .min_size(Vec2::new(ui.available_width(), 32.0));
            if ui.add_enabled(enabled, pick_btn).clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("Windows ISO Images", &["iso"])
                    .pick_file()
            {
                self.set_image_path(path, ctx);
                self.tab = ActiveTab::Flash;
            }
            return;
        }

        let can_start = enabled && selected_entry.is_some();
        let btn = egui::Button::new(RichText::new("DOWNLOAD & VERIFY ISO").strong().size(15.0))
            .min_size(Vec2::new(ui.available_width(), 36.0));
        if ui.add_enabled(can_start, btn).clicked()
            && let Some(entry) = selected_entry.clone()
        {
            let query = DownloadQuery {
                distro: entry.distro,
                variant: Some(entry.variant),
                version: Some(entry.version),
                arch: self.dl_arch,
                language: None,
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
            && let Some(entry) = selected_entry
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
                    language: None,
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

    pub(crate) fn render_check_tab(&mut self, ui: &mut egui::Ui, enabled: bool) {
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

    pub(crate) fn render_freedos_tab(&mut self, ui: &mut egui::Ui, enabled: bool) {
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
}
