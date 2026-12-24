//! Feature-gated deterministic screenshot capture harness for README documentation.
//!
//! Run with:
//! `BEAGLE_SCREENSHOT_DIR=/tmp/beagle-shots cargo run -p beagle-gui --features screenshot-demo`

use crate::{ActiveTab, BeagleApp, ChecksumModalState, PartitionChoice};
use beagle_core::image::RecommendedFlashMode;
use beagle_core::{
    BlockDevice, BusType, CancelToken, CompressionFormat, FileChecksums, FlashMode, ImageInfo,
    ImageKind, IsoFilesystem, TargetSystem, WimEditionInfo,
};
use eframe::egui;
use std::fs;
use std::path::PathBuf;

pub(crate) struct ScreenshotRunner {
    out_dir: PathBuf,
    scene_idx: usize,
    settle_frames: u8,
    requested: bool,
}

const SCENES: &[&str] = &[
    "flash-dark",
    "multiboot-dark",
    "download-dark",
    "checksum-light",
];

impl ScreenshotRunner {
    pub(crate) fn from_env() -> Option<Self> {
        let dir = std::env::var_os("BEAGLE_SCREENSHOT_DIR")?;
        let out_dir = PathBuf::from(dir);
        let _ = fs::create_dir_all(&out_dir);
        Some(Self {
            out_dir,
            scene_idx: 0,
            settle_frames: 0,
            requested: false,
        })
    }
}

impl BeagleApp {
    pub(crate) fn init_demo_state(&mut self) {
        let usb = BlockDevice {
            id: "disk4".into(),
            device_path: PathBuf::from("/dev/disk4"),
            raw_path: PathBuf::from("/dev/rdisk4"),
            name: "Samsung Flash Drive FIT".into(),
            size_bytes: 128 * 1024 * 1024 * 1024,
            sector_size: 512,
            bus_type: BusType::Usb,
            is_removable: true,
            is_system: false,
            is_read_only: false,
            is_virtual: false,
            mount_points: vec![PathBuf::from("/Volumes/CCCOMA_X64FRE")],
        };
        self.all_devices = vec![usb];
        self.selected_device_id = Some("disk4".into());
        self.device_error = None;
        self.update_checking = false;
        self.update_info = None;
        self.update_error = None;
        self.update_modal_open = false;

        let win_iso = PathBuf::from("/Users/user/Downloads/Windows_11_25H2_English_x64.iso");
        self.image_path = Some(win_iso.clone());
        self.image_inspecting = false;
        self.image_error = None;
        self.volume_label = "CCCOMA_X64FRE_EN-US_DV9".into();
        self.flash_mode = FlashMode::Auto;
        self.partition_choice = PartitionChoice::Gpt;
        self.target_system = TargetSystem::Uefi;
        self.iso_fs = IsoFilesystem::Exfat;
        self.win_bypass_hw = true;
        self.win_bypass_msa = true;
        self.win_disable_privacy = true;
        self.win_disable_bitlocker = true;
        self.win_local_user = "admin".into();
        self.win_edition_index = Some(6);
        self.image_info = Some(ImageInfo {
            path: win_iso,
            file_size: 7_726_022_656,
            uncompressed_size: Some(7_726_022_656),
            compression: CompressionFormat::None,
            kind: ImageKind::WindowsIso,
            volume_label: Some("CCCOMA_X64FRE_EN-US_DV9".into()),
            has_mbr: false,
            has_gpt: false,
            has_iso9660: false,
            has_udf: true,
            has_large_wim: true,
            install_wim_size: Some(6_868_632_137),
            windows_editions: vec![
                WimEditionInfo {
                    index: 1,
                    name: "Windows 11 Home".into(),
                    display_name: Some("Windows 11 Home".into()),
                    edition_id: Some("Core".into()),
                    architecture: Some("x64".into()),
                    build: Some("10.0.26200".into()),
                    total_bytes: Some(16_500_000_000),
                },
                WimEditionInfo {
                    index: 6,
                    name: "Windows 11 Pro".into(),
                    display_name: Some("Windows 11 Pro".into()),
                    edition_id: Some("Professional".into()),
                    architecture: Some("x64".into()),
                    build: Some("10.0.26200".into()),
                    total_bytes: Some(16_800_000_000),
                },
            ],
            recommended_mode: RecommendedFlashMode::WindowsUefi,
        });

        self.dl_output_dir = PathBuf::from("/Users/user/Downloads");
        self.mb_label = "BEAGLE_MB".into();
        self.mb_initial_isos = vec![
            PathBuf::from("/Users/user/Downloads/ubuntu-24.04.5-desktop-amd64.iso"),
            PathBuf::from("/Users/user/Downloads/debian-live-13-amd64-xfce.iso"),
            PathBuf::from("/Users/user/Downloads/Windows_11_25H2_English_x64.iso"),
        ];
    }

    fn apply_demo_scene(&mut self, scene: &str) {
        self.checksum_modal = None;
        self.pending_confirm = None;
        self.update_modal_open = false;
        self.banner_result = None;
        match scene {
            "flash-dark" => {
                self.dark_mode = true;
                self.tab = ActiveTab::Flash;
            }
            "multiboot-dark" => {
                self.dark_mode = true;
                self.tab = ActiveTab::MultiBoot;
            }
            "download-dark" => {
                self.dark_mode = true;
                self.tab = ActiveTab::Download;
                self.selected_catalog_idx = 0;
            }
            "checksum-light" => {
                self.dark_mode = false;
                self.tab = ActiveTab::Flash;
                let sha256 =
                    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".to_string();
                self.checksum_modal = Some(ChecksumModalState {
                    path: PathBuf::from("/Users/user/Downloads/Windows_11_25H2_English_x64.iso"),
                    cancel: CancelToken::new(),
                    rx: None,
                    progress: 1.0,
                    result: Some(FileChecksums {
                        path: PathBuf::from(
                            "/Users/user/Downloads/Windows_11_25H2_English_x64.iso",
                        ),
                        file_size: 7_726_022_656,
                        md5: "d41d8cd98f00b204e9800998ecf8427e".into(),
                        sha1: "da39a3ee5e6b4b0d3255bfef95601890afd80709".into(),
                        sha256: sha256.clone(),
                        sha512: "ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff".into(),
                        elapsed_ms: 1480,
                    }),
                    error: None,
                    compare_input: sha256,
                    copied_label: None,
                });
            }
            _ => {}
        }
    }

    pub(crate) fn step_screenshot_runner(&mut self, ctx: &egui::Context) {
        let Some(mut runner) = self.screenshot_runner.take() else {
            return;
        };

        // Always keep demo devices pinned so real hotplug events cannot disturb the capture.
        if self.all_devices.is_empty() {
            self.init_demo_state();
        }

        if runner.scene_idx >= SCENES.len() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        let scene_name = SCENES[runner.scene_idx];

        // Check if a screenshot arrived from the previous frame
        let captured = ctx.input(|i| {
            i.events.iter().find_map(|ev| match ev {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });

        if let Some(img) = captured {
            let [w, h] = img.size;
            let raw_path = runner.out_dir.join(format!("{scene_name}.rgba"));
            let meta_path = runner.out_dir.join(format!("{scene_name}.meta"));
            let bytes: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
            let _ = fs::write(&raw_path, &bytes);
            let _ = fs::write(&meta_path, format!("{w} {h}\n"));

            runner.scene_idx += 1;
            runner.settle_frames = 0;
            runner.requested = false;
            if runner.scene_idx >= SCENES.len() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
            self.apply_demo_scene(SCENES[runner.scene_idx]);
        } else {
            if runner.settle_frames == 0 {
                self.apply_demo_scene(scene_name);
            }
            runner.settle_frames = runner.settle_frames.saturating_add(1);
            if runner.settle_frames >= 6 && !runner.requested {
                runner.requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
            }
        }

        ctx.request_repaint();
        self.screenshot_runner = Some(runner);
    }
}
