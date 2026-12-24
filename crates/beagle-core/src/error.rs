use std::path::PathBuf;
use thiserror::Error;

/// Unified result alias used throughout `beagle-core`.
pub type Result<T> = std::result::Result<T, BeagleError>;

/// Structured, GUI-friendly error type returned by `beagle-core`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BeagleError {
    #[error("operation cancelled by user")]
    Cancelled,

    #[error("permission denied accessing '{path}': root privileges are typically required")]
    PermissionDenied { path: PathBuf },

    #[error("target device not found: '{target}'")]
    DeviceNotFound { target: String },

    #[error("unsafe target device '{device}': {reason}")]
    UnsafeTarget { device: String, reason: String },

    #[error(
        "image ({image_bytes} bytes) is larger than target device '{device}' ({device_bytes} bytes)"
    )]
    ImageTooLarge {
        device: String,
        image_bytes: u64,
        device_bytes: u64,
    },

    #[error("failed to unmount device '{device}': {message}")]
    UnmountFailed { device: String, message: String },

    #[error("failed to eject device '{device}': {message}")]
    EjectFailed { device: String, message: String },

    #[error("unsupported or invalid image '{path}': {reason}")]
    InvalidImage { path: PathBuf, reason: String },

    #[error("read-back verification failed: expected SHA-256 {expected}, got {actual}")]
    VerificationFailed { expected: String, actual: String },

    #[error("partitioning error: {0}")]
    PartitionError(String),

    #[error("filesystem error: {0}")]
    FilesystemError(String),

    #[error("ISO/UDF archive error: {0}")]
    ArchiveError(String),

    #[error("WIM processing error: {0}")]
    WimError(String),

    #[error("platform error: {0}")]
    PlatformError(String),

    #[error("download error: {0}")]
    DownloadError(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl BeagleError {
    /// Returns a machine-readable error code suitable for JSON APIs or FFI bindings.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::PermissionDenied { .. } => "PERMISSION_DENIED",
            Self::DeviceNotFound { .. } => "DEVICE_NOT_FOUND",
            Self::UnsafeTarget { .. } => "UNSAFE_TARGET",
            Self::ImageTooLarge { .. } => "IMAGE_TOO_LARGE",
            Self::UnmountFailed { .. } => "UNMOUNT_FAILED",
            Self::EjectFailed { .. } => "EJECT_FAILED",
            Self::InvalidImage { .. } => "INVALID_IMAGE",
            Self::VerificationFailed { .. } => "VERIFICATION_FAILED",
            Self::PartitionError(_) => "PARTITION_ERROR",
            Self::FilesystemError(_) => "FILESYSTEM_ERROR",
            Self::ArchiveError(_) => "ARCHIVE_ERROR",
            Self::WimError(_) => "WIM_ERROR",
            Self::PlatformError(_) => "PLATFORM_ERROR",
            Self::DownloadError(_) => "DOWNLOAD_ERROR",
            Self::Io(_) => "IO_ERROR",
        }
    }
}
