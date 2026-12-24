use crate::fd_broker::open_read;
use crate::image::CompressionFormat;
use crate::{BeagleError, Result};
use flate2::read::MultiGzDecoder;
use std::io::{BufReader, Read};
use std::path::Path;
use xz2::read::XzDecoder;

/// Opens an image file as a transparently decompressed byte stream.
pub fn open_image_stream(
    path: &Path,
    compression: CompressionFormat,
) -> Result<Box<dyn Read + Send>> {
    let file = open_read(path).map_err(|e| BeagleError::InvalidImage {
        path: path.to_path_buf(),
        reason: format!("cannot open image: {e}"),
    })?;
    let reader = BufReader::with_capacity(256 * 1024, file);

    match compression {
        CompressionFormat::None => Ok(Box::new(reader)),
        CompressionFormat::Gzip => Ok(Box::new(MultiGzDecoder::new(reader))),
        CompressionFormat::Xz => Ok(Box::new(XzDecoder::new_multi_decoder(reader))),
        CompressionFormat::Zstd => {
            let decoder = zstd::stream::read::Decoder::new(reader).map_err(|e| {
                BeagleError::InvalidImage {
                    path: path.to_path_buf(),
                    reason: format!("invalid zstd stream: {e}"),
                }
            })?;
            Ok(Box::new(decoder))
        }
    }
}
