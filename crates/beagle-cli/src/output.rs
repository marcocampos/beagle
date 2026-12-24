use beagle_core::{BeagleError, CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use indicatif::{ProgressBar, ProgressStyle};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

pub(crate) struct CancelWatcherGuard(Option<Arc<AtomicBool>>);

impl Drop for CancelWatcherGuard {
    fn drop(&mut self) {
        if let Some(stop) = &self.0 {
            stop.store(true, Ordering::Release);
        }
    }
}

pub(crate) fn spawn_cancel_file_watcher(
    path: Option<PathBuf>,
    cancel: &CancelToken,
) -> CancelWatcherGuard {
    let Some(cancel_path) = path else {
        return CancelWatcherGuard(None);
    };
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let token_bg = cancel.clone();
    std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            if cancel_path.exists() {
                token_bg.cancel();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    CancelWatcherGuard(Some(stop))
}

pub(crate) fn print_json<T: serde::Serialize>(value: &T) -> beagle_core::Result<()> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| BeagleError::PlatformError(format!("JSON serialization failed: {e}")))?;
    println!("{text}");
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CliProgressMode {
    Flash,
    Check,
    Download,
    MultiBootInit,
    MultiBootAdd,
    Hash,
    StageOnly,
}

/// Unified terminal/JSON progress reporter replacing per-command `ProgressBar` boilerplate.
pub(crate) struct CliProgressReporter {
    json: bool,
    mode: CliProgressMode,
    bar: Mutex<Option<ProgressBar>>,
}

impl CliProgressReporter {
    pub(crate) fn new(json: bool, mode: CliProgressMode) -> Self {
        Self {
            json,
            mode,
            bar: Mutex::new(None),
        }
    }

    pub(crate) fn finish(&self) {
        let taken = self.bar.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(pb) = taken {
            pb.finish_and_clear();
        }
    }

    fn prefix_for(&self, stage: FlashStage) -> &'static str {
        match self.mode {
            CliProgressMode::Flash => match stage {
                FlashStage::Downloading => "Download",
                FlashStage::Writing => "Writing",
                FlashStage::Verifying => "Verifying",
                FlashStage::Extracting => "Extracting",
                FlashStage::SplittingWim => "Split WIM",
                _ => "Working",
            },
            CliProgressMode::Check => match stage {
                FlashStage::Writing => "Writing",
                FlashStage::Verifying => "Verifying",
                _ => "Checking",
            },
            CliProgressMode::Download => match stage {
                FlashStage::Downloading => "Downloading",
                FlashStage::Verifying => "Verifying",
                _ => "Working",
            },
            CliProgressMode::MultiBootInit => match stage {
                FlashStage::Writing => "Copying",
                FlashStage::Verifying => "Verifying",
                _ => "Working",
            },
            CliProgressMode::MultiBootAdd => match stage {
                FlashStage::Writing => "Appending",
                FlashStage::Verifying => "Verifying",
                _ => "Working",
            },
            CliProgressMode::Hash => "Hashing",
            CliProgressMode::StageOnly => "Working",
        }
    }

    fn bar_template(&self, has_total: bool) -> &'static str {
        match (self.mode, has_total) {
            (CliProgressMode::Flash, true) => {
                "{prefix:>10} [{bar:35.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}"
            }
            (CliProgressMode::Flash, false) => {
                "{prefix:>10} {spinner} {bytes} ({bytes_per_sec}) {msg}"
            }
            (CliProgressMode::Check, _) => {
                "{prefix:>10.cyan.bold} [{bar:35.green/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})"
            }
            (CliProgressMode::Download, true) => {
                "{prefix:>11} [{bar:35.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})"
            }
            (CliProgressMode::Download, false) => {
                "{prefix:>11} {spinner} {bytes} ({bytes_per_sec})"
            }
            (CliProgressMode::Hash, _) => {
                "   Hashing [{bar:35.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec})"
            }
            _ => {
                "{prefix:>10} [{bar:35.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})"
            }
        }
    }
}

impl Drop for CliProgressReporter {
    fn drop(&mut self) {
        self.finish();
    }
}

impl ProgressReporter for CliProgressReporter {
    fn on_event(&self, event: ProgressEvent) {
        if self.json {
            if self.mode != CliProgressMode::Hash
                && let Ok(line) = serde_json::to_string(&event)
            {
                println!("{line}");
            }
            return;
        }

        let mut guard = self.bar.lock().unwrap_or_else(|e| e.into_inner());
        match event {
            ProgressEvent::StageChanged { stage, message } => {
                if self.mode == CliProgressMode::Hash {
                    return;
                }
                if let Some(pb) = guard.take() {
                    pb.finish_and_clear();
                }
                if stage == FlashStage::Completed {
                    println!("✓ {message}");
                } else {
                    println!("→ {message}");
                }
            }
            ProgressEvent::BytesProgress {
                stage,
                bytes_done,
                bytes_total,
                ..
            } => {
                if self.mode == CliProgressMode::StageOnly {
                    return;
                }
                let pb = guard.get_or_insert_with(|| {
                    let bar = bytes_total.map_or_else(ProgressBar::new_spinner, ProgressBar::new);
                    let style =
                        ProgressStyle::with_template(self.bar_template(bytes_total.is_some()))
                            .unwrap_or_else(|_| ProgressStyle::default_bar())
                            .progress_chars("=> ");
                    bar.set_style(style);
                    bar
                });
                if self.mode != CliProgressMode::Hash {
                    pb.set_prefix(self.prefix_for(stage));
                }
                if let Some(total) = bytes_total {
                    pb.set_length(total);
                }
                pb.set_position(bytes_done);
            }
            ProgressEvent::FileProgress {
                path,
                files_done,
                files_total,
            } => {
                if self.mode == CliProgressMode::Flash
                    && let Some(pb) = guard.as_ref()
                {
                    pb.set_message(format!("[{files_done}/{files_total}] {path}"));
                }
            }
            ProgressEvent::Warning { message } => {
                if self.mode == CliProgressMode::Hash {
                    return;
                }
                if let Some(pb) = guard.as_ref() {
                    pb.println(format!("⚠ {message}"));
                } else {
                    eprintln!("⚠ {message}");
                }
            }
            _ => {}
        }
    }
}
