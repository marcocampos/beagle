pub mod checksum;
pub mod device;
pub mod diagnostics;
pub mod download;
pub mod error;
pub mod flash;
pub mod freedos;
pub mod image;
pub(crate) mod io_util;
pub mod linux_boot;
pub mod multiboot;
pub mod partition;
pub mod progress;
pub mod windows;

pub use checksum::{
    ChecksumAlgorithm, ChecksumVerification, FileChecksums, compute_file_checksums,
    normalize_checksum_input, parse_checksum_file, verify_against_checksum_file,
    verify_file_checksum,
};
pub use device::{
    BlockDevice, BusType, DeviceBackend, DeviceEvent, DeviceFilter, DeviceSafetyPolicy,
    MockDevice, default_backend,
};
pub use diagnostics::{
    BadBlockKind, BadBlockRecord, DiskCheckMode, DiskCheckOptions, DiskCheckReport, DiskChecker,
};
pub use download::{
    CatalogEntry, DistroId, DownloadOptions, DownloadQuery, DownloadReport, IsoArch,
    IsoDownloader, ResolvedRelease, default_downloads_dir,
};
pub use error::{BeagleError, Result};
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
pub use progress::{CancelToken, FlashStage, FnProgress, NoopProgress, ProgressEvent, ProgressReporter};
pub use windows::{WimEditionInfo, WindowsUnattendOptions, inspect_wim_editions};
