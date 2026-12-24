//! Shared low-level I/O helpers used across raw flashing, verification, and aligned partition I/O.

use std::io::{self, Read};

/// Rounds `len` up to the next multiple of `alignment` (which must be non-zero).
#[inline]
pub(crate) const fn align_up(len: usize, alignment: usize) -> usize {
    let rem = len % alignment;
    if rem == 0 {
        len
    } else {
        len + (alignment - rem)
    }
}

/// Reads from `reader` until `buf` is completely filled or EOF is reached, retrying on `EINTR`.
pub(crate) fn read_exact_or_eof(reader: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}
