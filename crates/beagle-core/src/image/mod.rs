pub mod archive;
pub mod inspect;
pub mod stream;

pub use archive::{ArchiveEntry, ArchiveEntryKind, IsoArchive};
pub use inspect::{
    CompressionFormat, ImageInfo, ImageKind, RecommendedFlashMode, detect_compression,
    inspect_image,
};
pub use stream::open_image_stream;
