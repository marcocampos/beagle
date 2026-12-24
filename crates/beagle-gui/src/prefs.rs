//! Persistent JSON preferences for `beagle-gui`.

use beagle_core::{IsoArch, default_downloads_dir};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GuiPrefs {
    pub dark_mode: bool,
    pub show_all_disks: bool,
    pub verify: bool,
    pub eject: bool,
    pub dl_arch: IsoArch,
    pub dl_language: String,
    pub dl_output_dir: PathBuf,
    pub dl_resume: bool,
    pub dl_verify: bool,
    pub dl_auto_switch_flash: bool,
    pub check_updates_on_startup: bool,
    pub dismissed_update_version: Option<String>,
}

impl Default for GuiPrefs {
    fn default() -> Self {
        Self {
            dark_mode: true,
            show_all_disks: false,
            verify: true,
            eject: false,
            dl_arch: IsoArch::X86_64,
            dl_language: "English (United States)".into(),
            dl_output_dir: default_downloads_dir(),
            dl_resume: true,
            dl_verify: true,
            dl_auto_switch_flash: true,
            check_updates_on_startup: true,
            dismissed_update_version: None,
        }
    }
}

/// Platform-idiomatic config file path matching Homebrew Cask `zap` and XDG standards.
pub fn prefs_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("beagle-gui")
                .join("prefs.json"),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return Some(PathBuf::from(xdg).join("beagle").join("gui.json"));
        }
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join(".config")
                .join("beagle")
                .join("gui.json"),
        )
    }
}

impl GuiPrefs {
    pub fn load() -> Self {
        let Some(path) = prefs_path() else {
            return Self::default();
        };
        let Ok(raw) = fs::read_to_string(&path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(path) = prefs_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = fs::write(&path, json);
        }
    }
}
