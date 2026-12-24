use crate::elevate::{ChecksumUpdate, GuiJob, spawn_checksum_job};
use crate::{BeagleApp, ChecksumModalState};
use beagle_core::{CancelToken, parse_checksum_file};
use eframe::egui::{self, Color32, RichText};
use std::path::PathBuf;
use std::sync::mpsc;

impl BeagleApp {
    pub(crate) fn render_confirmation_modal(&mut self, ctx: &egui::Context) {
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

    pub(crate) fn open_checksum_modal(&mut self, path: PathBuf, ctx: &egui::Context) {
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

    pub(crate) fn render_checksum_modal(&mut self, ctx: &egui::Context) {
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
