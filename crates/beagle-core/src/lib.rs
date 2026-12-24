//! Cross-platform, GUI-agnostic Rust engine for creating bootable USB drives on macOS and Linux.
//!
//! # Quick Example (Virtual Target)
//! ```
//! use beagle_core::{
//!     CancelToken, FlashEngine, FlashOptions, MockDevice, NoopProgress,
//!     device::MockBackend,
//! };
//!
//! let tmp = tempfile::TempDir::new().unwrap();
//! let img_path = tmp.path().join("demo.img");
//! std::fs::write(&img_path, vec![0xA5u8; 4096]).unwrap();
//!
//! let mock = MockDevice::create("usb0", tmp.path().join("usb0.bin"), 1024 * 1024).unwrap();
//! let backend = MockBackend::new(vec![mock]);
//! let engine = FlashEngine::new(&backend);
//!
//! let report = engine
//!     .flash(&img_path, "usb0", &FlashOptions::default(), &NoopProgress, &CancelToken::new())
//!     .unwrap();
//! assert_eq!(report.bytes_written, 4096);
//! assert!(report.verified);
//! ```

pub mod checksum;
pub mod device;
pub mod diagnostics;
pub mod download;
pub mod error;
pub mod fd_broker;
pub mod flash;
pub mod freedos;
pub mod image;
pub(crate) mod io_util;
pub mod linux_boot;
pub mod multiboot;
pub mod partition;
pub mod progress;
pub mod update;
pub mod windows;

pub use checksum::{
    ChecksumAlgorithm, ChecksumVerification, FileChecksums, compute_file_checksums,
    normalize_checksum_input, parse_checksum_file, verify_against_checksum_file,
    verify_file_checksum,
};
pub use device::{
    BlockDevice, BusType, DeviceBackend, DeviceEvent, DeviceFilter, DeviceSafetyPolicy, MockDevice,
    default_backend, default_interactive_backend,
};
pub use diagnostics::{
    BadBlockKind, BadBlockRecord, DiskCheckMode, DiskCheckOptions, DiskCheckReport, DiskChecker,
};
pub use download::{
    CatalogEntry, DistroId, DownloadOptions, DownloadQuery, DownloadReport, IsoArch, IsoDownloader,
    ResolvedRelease, default_downloads_dir,
};
pub use error::{BeagleError, Result};
#[cfg(unix)]
pub use fd_broker::FdBrokerServer;
pub use fd_broker::set_fd_broker_socket;
pub use flash::{FlashEngine, FlashMode, FlashOptions, FlashReport, TargetSystem};
pub use freedos::{FreeDosOptions, FreeDosReport, create_freedos_usb};
pub use image::{CompressionFormat, ImageInfo, ImageKind, inspect_image};
pub use multiboot::{
    MultiBootInitOptions, MultiBootIsoEntry, MultiBootReport, MultiBootStatus, add_multiboot_iso,
    init_multiboot_usb, list_multiboot_usb,
};
pub use partition::{
    BiosBootTarget, DualPartitionLayout, IsoFilesystem, PartitionScheme, PartitionSpec,
};
pub use progress::{
    CancelToken, FlashStage, FnProgress, NoopProgress, ProgressEvent, ProgressReporter,
};
pub use update::{
    CURRENT_VERSION, GITHUB_LATEST_RELEASE_URL, GITHUB_RELEASES_PAGE_URL, ReleaseAsset, SemVer,
    UpdateCheckResult, check_for_updates, check_for_updates_from_url, parse_github_release_json,
    select_recommended_asset, update_check_disabled_by_env,
};
pub use windows::{WimEditionInfo, WindowsUnattendOptions, inspect_wim_editions};
