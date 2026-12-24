use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// High-level phase of a flash workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FlashStage {
    Inspecting,
    Downloading,
    Unmounting,
    Partitioning,
    Formatting,
    Writing,
    Extracting,
    SplittingWim,
    InstallingBootloader,
    Flushing,
    Verifying,
    Ejecting,
    Completed,
}

/// Structured progress event emitted by `beagle-core`.
///
/// Designed to be serialized directly across JSON CLI output, Tauri IPC, or C-FFI callbacks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ProgressEvent {
    StageChanged {
        stage: FlashStage,
        message: String,
    },
    BytesProgress {
        stage: FlashStage,
        bytes_done: u64,
        bytes_total: Option<u64>,
        bytes_per_sec: f64,
    },
    FileProgress {
        path: String,
        files_done: usize,
        files_total: usize,
    },
    Warning {
        message: String,
    },
}

/// Sink for receiving progress events from `beagle-core`.
pub trait ProgressReporter: Send + Sync {
    fn on_event(&self, event: ProgressEvent);
}

/// No-op progress reporter for silent/library callers.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopProgress;

impl ProgressReporter for NoopProgress {
    fn on_event(&self, _event: ProgressEvent) {}
}

/// Closure-backed progress reporter for ergonomic Rust callers.
pub struct FnProgress<F>(pub F)
where
    F: Fn(ProgressEvent) + Send + Sync;

impl<F> ProgressReporter for FnProgress<F>
where
    F: Fn(ProgressEvent) + Send + Sync,
{
    fn on_event(&self, event: ProgressEvent) {
        (self.0)(event);
    }
}

/// Cooperative cancellation token shared between a caller (CLI/GUI) and a running operation.
///
/// # Examples
/// ```
/// use beagle_core::CancelToken;
///
/// let token = CancelToken::new();
/// assert!(!token.is_cancelled());
/// assert!(token.check().is_ok());
///
/// token.cancel();
/// assert!(token.is_cancelled());
/// assert!(token.check().is_err());
/// ```
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn check(&self) -> crate::Result<()> {
        if self.is_cancelled() {
            Err(crate::BeagleError::Cancelled)
        } else {
            Ok(())
        }
    }
}
