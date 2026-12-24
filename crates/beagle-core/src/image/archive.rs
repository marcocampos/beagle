use crate::fd_broker::open_read;
use crate::{BeagleError, Result};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

const SECTOR_SIZE: u64 = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveEntryKind {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub path: String,
    pub kind: ArchiveEntryKind,
    pub size: u64,
}

#[derive(Debug, Clone)]
enum FileExtent {
    /// Recorded bytes located at an absolute byte offset in the ISO image file.
    FileRegion { offset: u64, len: u64 },
    /// Sparse / unrecorded zeros of `len` bytes.
    Zeros { len: u64 },
    /// Inline bytes stored directly inside a UDF File Entry.
    Inline(Vec<u8>),
}

#[derive(Debug, Clone)]
struct InternalEntry {
    entry: ArchiveEntry,
    extents: Vec<FileExtent>,
}

/// Pure-Rust ISO9660 (including Joliet) and UDF 1.02 archive reader.
///
/// Designed for zero-copy streaming extraction of large files (e.g. 6 GiB Windows `install.wim`)
/// without loading file payloads into memory.
pub struct IsoArchive {
    file: Arc<File>,
    is_udf: bool,
    volume_label: Option<String>,
    entries: Vec<InternalEntry>,
    index: HashMap<String, usize>,
}

impl IsoArchive {
    /// Opens an uncompressed ISO9660 or UDF image, preferring UDF when present (standard for Windows 10/11 ISOs).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let mut file = open_read(path).map_err(|e| {
            BeagleError::ArchiveError(format!("cannot open ISO '{}': {e}", path.display()))
        })?;

        // Try UDF first (Windows 10/11 ISOs put the real files in UDF and only a README stub in ISO9660).
        if let Ok((volume_label, entries, index)) = parse_udf(&mut file) {
            return Ok(Self {
                file: Arc::new(file),
                is_udf: true,
                volume_label,
                entries,
                index,
            });
        }

        // Fall back to ISO9660 (preferring Joliet if present).
        let (volume_label, entries, index) = parse_iso9660(&mut file)?;
        Ok(Self {
            file: Arc::new(file),
            is_udf: false,
            volume_label,
            entries,
            index,
        })
    }

    pub fn is_udf(&self) -> bool {
        self.is_udf
    }

    pub fn volume_label(&self) -> Option<&str> {
        self.volume_label.as_deref()
    }

    pub fn list_entries(&self) -> Result<Vec<ArchiveEntry>> {
        Ok(self.entries.iter().map(|e| e.entry.clone()).collect())
    }

    /// Opens a seekable streaming reader over a file inside the ISO archive (case-insensitive lookup).
    pub fn open_entry_reader(&self, entry_path: &str) -> Result<ExtentReader> {
        let key = normalize_key(entry_path);
        let idx = *self.index.get(&key).ok_or_else(|| {
            BeagleError::ArchiveError(format!("entry not found in ISO: '{entry_path}'"))
        })?;
        let item = &self.entries[idx];
        if item.entry.kind != ArchiveEntryKind::File {
            return Err(BeagleError::ArchiveError(format!(
                "entry '{entry_path}' is a directory, not a file"
            )));
        }
        Ok(ExtentReader::new(
            Arc::clone(&self.file),
            item.extents.clone(),
            item.entry.size,
        ))
    }

    /// Streams a file from the ISO into `writer`, returning bytes copied.
    pub fn extract_file<W: Write>(&self, entry_path: &str, writer: &mut W) -> Result<u64> {
        let mut reader = self.open_entry_reader(entry_path)?;
        let copied = io::copy(&mut reader, writer)?;
        Ok(copied)
    }
}

fn normalize_key(path: &str) -> String {
    path.trim_start_matches('/').to_ascii_lowercase()
}

/// Seekable reader over one or more extents inside an ISO/UDF image file.
pub struct ExtentReader {
    file: Arc<File>,
    extents: Vec<FileExtent>,
    total_size: u64,
    pos: u64,
}

impl ExtentReader {
    fn new(file: Arc<File>, extents: Vec<FileExtent>, total_size: u64) -> Self {
        Self {
            file,
            extents,
            total_size,
            pos: 0,
        }
    }

    pub fn len(&self) -> u64 {
        self.total_size
    }

    pub fn is_empty(&self) -> bool {
        self.total_size == 0
    }
}

impl Read for ExtentReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.total_size || buf.is_empty() {
            return Ok(0);
        }

        let mut logical_off = 0u64;
        for ext in &self.extents {
            let ext_len = match ext {
                FileExtent::FileRegion { len, .. } => *len,
                FileExtent::Zeros { len } => *len,
                FileExtent::Inline(data) => data.len() as u64,
            };
            let ext_end = logical_off + ext_len;
            if self.pos < ext_end {
                let in_ext = self.pos - logical_off;
                let avail_in_ext = (ext_end - self.pos).min(self.total_size - self.pos);
                let to_read = (avail_in_ext as usize).min(buf.len());
                if to_read == 0 {
                    return Ok(0);
                }

                let n = match ext {
                    FileExtent::FileRegion { offset, .. } => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::FileExt;
                            self.file.read_at(&mut buf[..to_read], offset + in_ext)?
                        }
                        #[cfg(not(unix))]
                        {
                            let mut f = &*self.file;
                            f.seek(SeekFrom::Start(offset + in_ext))?;
                            f.read(&mut buf[..to_read])?
                        }
                    }
                    FileExtent::Zeros { .. } => {
                        buf[..to_read].fill(0);
                        to_read
                    }
                    FileExtent::Inline(data) => {
                        let start = in_ext as usize;
                        buf[..to_read].copy_from_slice(&data[start..start + to_read]);
                        to_read
                    }
                };
                self.pos += n as u64;
                return Ok(n);
            }
            logical_off = ext_end;
        }

        Ok(0)
    }
}

impl Seek for ExtentReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next: i128 = match style {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.total_size as i128 + d as i128,
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before start of archive entry",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

// ============================================================================
// UDF 1.02 (ECMA-167) Parser
// ============================================================================

fn read_le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

fn read_sector(file: &mut File, lba: u64, block_size: u64) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; block_size as usize];
    file.seek(SeekFrom::Start(lba * block_size))?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn decode_osta_cs0(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    match bytes[0] {
        8 => bytes[1..].iter().map(|&c| c as char).collect(),
        16 => {
            let units: Vec<u16> = bytes[1..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(bytes).to_string(),
    }
}

fn decode_osta_dstring(field: &[u8]) -> String {
    if field.is_empty() {
        return String::new();
    }
    let len = field[field.len() - 1] as usize;
    if len == 0 || len >= field.len() {
        return String::new();
    }
    decode_osta_cs0(&field[..len]).trim().to_string()
}

struct UdfContext<'a> {
    file: &'a mut File,
    block_size: u64,
    partitions: HashMap<u16, u64>, // partition_number -> start_sector
    entries: Vec<InternalEntry>,
}

type ParsedArchive = (Option<String>, Vec<InternalEntry>, HashMap<String, usize>);

fn parse_udf(file: &mut File) -> Result<ParsedArchive> {
    let file_len = file.metadata()?.len();
    let total_sectors = file_len / SECTOR_SIZE;
    if total_sectors < 257 {
        return Err(BeagleError::ArchiveError("file too small for UDF".into()));
    }

    // Locate Anchor Volume Descriptor Pointer (tag 2) at sector 256, or last sector.
    let avdp_candidates = [256u64, total_sectors.saturating_sub(1)];
    let mut avdp = None;
    for &sec in &avdp_candidates {
        if let Ok(buf) = read_sector(file, sec, SECTOR_SIZE)
            && read_le_u16(&buf, 0) == 2
        {
            avdp = Some(buf);
            break;
        }
    }
    let avdp = avdp.ok_or_else(|| BeagleError::ArchiveError("no UDF AVDP found".into()))?;

    let mvds_len = read_le_u32(&avdp, 16) as u64;
    let mvds_loc = read_le_u32(&avdp, 20) as u64;
    let mvds_sectors = mvds_len / SECTOR_SIZE;

    let mut partitions: HashMap<u16, u64> = HashMap::new();
    let mut block_size: u64 = SECTOR_SIZE;
    let mut volume_label: Option<String> = None;
    let mut fsd_loc: Option<(u32, u16)> = None;

    for i in 0..mvds_sectors {
        let sec = read_sector(file, mvds_loc + i, SECTOR_SIZE)?;
        let tag = read_le_u16(&sec, 0);
        match tag {
            5 => {
                // Partition Descriptor
                let part_num = read_le_u16(&sec, 22);
                let part_start = read_le_u32(&sec, 188) as u64;
                partitions.insert(part_num, part_start);
            }
            6 => {
                // Logical Volume Descriptor
                let lbl = decode_osta_dstring(&sec[84..212]);
                if !lbl.is_empty() {
                    volume_label = Some(lbl);
                }
                let bs = read_le_u32(&sec, 212) as u64;
                if bs >= 512 && bs.is_power_of_two() {
                    block_size = bs;
                }
                // FSD long_ad at offset 248..264
                let fsd_lbn = read_le_u32(&sec, 252);
                let fsd_part = read_le_u16(&sec, 256);
                fsd_loc = Some((fsd_lbn, fsd_part));
            }
            8 => break, // Terminating Descriptor
            _ => {}
        }
    }

    let (fsd_lbn, fsd_part) = fsd_loc
        .ok_or_else(|| BeagleError::ArchiveError("UDF LVD missing File Set Descriptor".into()))?;
    let fsd_part_start = *partitions
        .get(&fsd_part)
        .or_else(|| partitions.values().next())
        .ok_or_else(|| BeagleError::ArchiveError("UDF missing Partition Descriptor".into()))?;

    let fsd = read_sector(file, fsd_part_start + fsd_lbn as u64, block_size)?;
    if read_le_u16(&fsd, 0) != 256 {
        return Err(BeagleError::ArchiveError(
            "expected UDF File Set Descriptor (tag 256)".into(),
        ));
    }

    // Root directory ICB long_ad at offset 400..416
    let root_lbn = read_le_u32(&fsd, 404);
    let root_part = read_le_u16(&fsd, 408);

    let mut ctx = UdfContext {
        file,
        block_size,
        partitions,
        entries: Vec::new(),
    };

    udf_walk_dir(&mut ctx, root_lbn, root_part, "", 0)?;

    let mut index = HashMap::with_capacity(ctx.entries.len());
    for (i, item) in ctx.entries.iter().enumerate() {
        index.insert(normalize_key(&item.entry.path), i);
    }

    Ok((volume_label, ctx.entries, index))
}

fn udf_part_start(ctx: &UdfContext<'_>, part_ref: u16) -> Result<u64> {
    ctx.partitions
        .get(&part_ref)
        .or_else(|| ctx.partitions.values().next())
        .copied()
        .ok_or_else(|| BeagleError::ArchiveError(format!("unknown UDF partition ref {part_ref}")))
}

fn udf_read_fe_extents(
    ctx: &mut UdfContext<'_>,
    lbn: u32,
    part_ref: u16,
) -> Result<(u8, u64, Vec<FileExtent>)> {
    let part_start = udf_part_start(ctx, part_ref)?;
    let sec = read_sector(ctx.file, part_start + lbn as u64, ctx.block_size)?;
    let tag = read_le_u16(&sec, 0);

    let (l_ea, l_ad, ad_base) = match tag {
        261 => {
            // File Entry
            let l_ea = read_le_u32(&sec, 168) as usize;
            let l_ad = read_le_u32(&sec, 172) as usize;
            (l_ea, l_ad, 176usize)
        }
        266 => {
            // Extended File Entry
            let l_ea = read_le_u32(&sec, 208) as usize;
            let l_ad = read_le_u32(&sec, 212) as usize;
            (l_ea, l_ad, 216usize)
        }
        other => {
            return Err(BeagleError::ArchiveError(format!(
                "unexpected UDF file entry tag {other} at lbn {lbn}"
            )));
        }
    };

    let file_type = sec[27]; // icb_tag.file_type (4 = dir, 5 = file)
    let icb_flags = read_le_u16(&sec, 34);
    let ad_type = icb_flags & 0x07;
    let info_len = read_le_u64(&sec, 56);

    let ad_start = ad_base + l_ea;
    let ad_end = (ad_start + l_ad).min(sec.len());
    let ad_bytes = &sec[ad_start..ad_end];

    let mut extents = Vec::new();
    match ad_type {
        3 => {
            // Inline data inside allocation descriptors
            let take = (info_len as usize).min(ad_bytes.len());
            extents.push(FileExtent::Inline(ad_bytes[..take].to_vec()));
        }
        0 => {
            // Short Allocation Descriptors (8 bytes each)
            parse_short_ads(ctx, ad_bytes, part_ref, &mut extents, 0)?;
        }
        1 => {
            // Long Allocation Descriptors (16 bytes each)
            parse_long_ads(ctx, ad_bytes, &mut extents, 0)?;
        }
        other => {
            return Err(BeagleError::ArchiveError(format!(
                "unsupported UDF allocation descriptor type {other}"
            )));
        }
    }

    Ok((file_type, info_len, extents))
}

fn parse_short_ads(
    ctx: &mut UdfContext<'_>,
    mut ad_bytes: &[u8],
    part_ref: u16,
    out: &mut Vec<FileExtent>,
    depth: usize,
) -> Result<()> {
    if depth > 32 {
        return Err(BeagleError::ArchiveError("UDF AD chain too deep".into()));
    }
    let part_start = udf_part_start(ctx, part_ref)?;
    while ad_bytes.len() >= 8 {
        let raw_len = read_le_u32(ad_bytes, 0);
        let pos = read_le_u32(ad_bytes, 4);
        ad_bytes = &ad_bytes[8..];

        let ext_type = raw_len >> 30;
        let len = (raw_len & 0x3FFF_FFFF) as u64;
        if len == 0 {
            continue;
        }
        match ext_type {
            0 => out.push(FileExtent::FileRegion {
                offset: (part_start + pos as u64) * ctx.block_size,
                len,
            }),
            1 | 2 => out.push(FileExtent::Zeros { len }),
            3 => {
                // Continuation Allocation Extent Descriptor (tag 258)
                let aed = read_sector(ctx.file, part_start + pos as u64, ctx.block_size)?;
                if read_le_u16(&aed, 0) == 258 {
                    let sub_len = read_le_u32(&aed, 20) as usize;
                    let sub_end = (24 + sub_len).min(aed.len());
                    parse_short_ads(ctx, &aed[24..sub_end], part_ref, out, depth + 1)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_long_ads(
    ctx: &mut UdfContext<'_>,
    mut ad_bytes: &[u8],
    out: &mut Vec<FileExtent>,
    depth: usize,
) -> Result<()> {
    if depth > 32 {
        return Err(BeagleError::ArchiveError("UDF AD chain too deep".into()));
    }
    while ad_bytes.len() >= 16 {
        let raw_len = read_le_u32(ad_bytes, 0);
        let lbn = read_le_u32(ad_bytes, 4);
        let part_ref = read_le_u16(ad_bytes, 8);
        ad_bytes = &ad_bytes[16..];

        let ext_type = raw_len >> 30;
        let len = (raw_len & 0x3FFF_FFFF) as u64;
        if len == 0 {
            continue;
        }
        let part_start = udf_part_start(ctx, part_ref)?;
        match ext_type {
            0 => out.push(FileExtent::FileRegion {
                offset: (part_start + lbn as u64) * ctx.block_size,
                len,
            }),
            1 | 2 => out.push(FileExtent::Zeros { len }),
            3 => {
                let aed = read_sector(ctx.file, part_start + lbn as u64, ctx.block_size)?;
                if read_le_u16(&aed, 0) == 258 {
                    let sub_len = read_le_u32(&aed, 20) as usize;
                    let sub_end = (24 + sub_len).min(aed.len());
                    parse_long_ads(ctx, &aed[24..sub_end], out, depth + 1)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_extents_to_vec(
    file: &mut File,
    extents: &[FileExtent],
    total_size: u64,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(total_size as usize);
    let mut remaining = total_size as usize;
    for ext in extents {
        if remaining == 0 {
            break;
        }
        match ext {
            FileExtent::FileRegion { offset, len } => {
                let take = (*len as usize).min(remaining);
                let start = out.len();
                out.resize(start + take, 0);
                file.seek(SeekFrom::Start(*offset))?;
                file.read_exact(&mut out[start..start + take])?;
                remaining -= take;
            }
            FileExtent::Zeros { len } => {
                let take = (*len as usize).min(remaining);
                out.resize(out.len() + take, 0);
                remaining -= take;
            }
            FileExtent::Inline(data) => {
                let take = data.len().min(remaining);
                out.extend_from_slice(&data[..take]);
                remaining -= take;
            }
        }
    }
    Ok(out)
}

fn udf_walk_dir(
    ctx: &mut UdfContext<'_>,
    dir_lbn: u32,
    dir_part: u16,
    prefix: &str,
    depth: usize,
) -> Result<()> {
    if depth > 64 {
        return Err(BeagleError::ArchiveError(
            "UDF directory nesting too deep".into(),
        ));
    }

    let (_ft, dir_size, dir_extents) = udf_read_fe_extents(ctx, dir_lbn, dir_part)?;
    let dir_bytes = read_extents_to_vec(ctx.file, &dir_extents, dir_size)?;

    let mut pos = 0usize;
    while pos + 38 <= dir_bytes.len() {
        let tag = read_le_u16(&dir_bytes, pos);
        if tag != 257 {
            break;
        }
        let chars = dir_bytes[pos + 18];
        let l_fi = dir_bytes[pos + 19] as usize;
        let child_lbn = read_le_u32(&dir_bytes, pos + 24);
        let child_part = read_le_u16(&dir_bytes, pos + 28);
        let l_iu = read_le_u16(&dir_bytes, pos + 36) as usize;

        let name_start = pos + 38 + l_iu;
        let name_end = name_start + l_fi;
        if name_end > dir_bytes.len() {
            break;
        }

        let rec_len = (38 + l_iu + l_fi + 3) & !3;
        pos += rec_len;

        let is_deleted = (chars & 0x04) != 0;
        let is_parent = (chars & 0x08) != 0;
        let is_dir = (chars & 0x02) != 0;
        if is_deleted || is_parent || l_fi == 0 {
            continue;
        }

        let name = decode_osta_cs0(&dir_bytes[name_start..name_end]);
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }

        let full_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };

        if is_dir {
            ctx.entries.push(InternalEntry {
                entry: ArchiveEntry {
                    path: full_path.clone(),
                    kind: ArchiveEntryKind::Directory,
                    size: 0,
                },
                extents: Vec::new(),
            });
            udf_walk_dir(ctx, child_lbn, child_part, &full_path, depth + 1)?;
        } else {
            let (_child_ft, file_size, file_extents) =
                udf_read_fe_extents(ctx, child_lbn, child_part)?;
            ctx.entries.push(InternalEntry {
                entry: ArchiveEntry {
                    path: full_path,
                    kind: ArchiveEntryKind::File,
                    size: file_size,
                },
                extents: file_extents,
            });
        }
    }

    Ok(())
}

// ============================================================================
// ISO9660 + Joliet Parser
// ============================================================================

fn parse_iso9660(file: &mut File) -> Result<ParsedArchive> {
    let mut pvd: Option<Vec<u8>> = None;
    let mut joliet_svd: Option<Vec<u8>> = None;

    for sec_idx in 16u64..64 {
        let Ok(sec) = read_sector(file, sec_idx, SECTOR_SIZE) else {
            break;
        };
        if &sec[1..6] != b"CD001" {
            break;
        }
        match sec[0] {
            1 => {
                if pvd.is_none() {
                    pvd = Some(sec);
                }
            }
            2 => {
                // Check Joliet escape sequences at bytes 88..91
                let esc = &sec[88..91];
                if esc == b"%/@" || esc == b"%/C" || esc == b"%/E" {
                    joliet_svd = Some(sec);
                }
            }
            255 => break,
            _ => {}
        }
    }

    let is_joliet = joliet_svd.is_some();
    let vd = joliet_svd
        .or(pvd)
        .ok_or_else(|| BeagleError::ArchiveError("no ISO9660 volume descriptor found".into()))?;

    let volume_label = if is_joliet {
        let units: Vec<u16> = vd[40..72]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        let s = String::from_utf16_lossy(&units)
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string();
        if s.is_empty() { None } else { Some(s) }
    } else {
        let s = String::from_utf8_lossy(&vd[40..72])
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string();
        if s.is_empty() { None } else { Some(s) }
    };

    let root_rec = &vd[156..190];
    let root_lba = read_le_u32(root_rec, 2) as u64;
    let root_len = read_le_u32(root_rec, 10) as u64;

    let mut entries = Vec::new();
    iso9660_walk_dir(file, root_lba, root_len, "", is_joliet, &mut entries, 0)?;

    let mut index = HashMap::with_capacity(entries.len());
    for (i, item) in entries.iter().enumerate() {
        index.insert(normalize_key(&item.entry.path), i);
    }

    Ok((volume_label, entries, index))
}

fn decode_iso9660_name(raw: &[u8], is_joliet: bool) -> String {
    let mut name = if is_joliet {
        let units: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(raw).to_string()
    };

    // Strip ISO9660 ";1" version suffix
    if let Some(semi) = name.rfind(';') {
        name.truncate(semi);
    }
    // Strip trailing dot on extensionless ISO9660 names
    if name.ends_with('.') && name.len() > 1 {
        name.pop();
    }
    name
}

fn iso9660_walk_dir(
    file: &mut File,
    dir_lba: u64,
    dir_len: u64,
    prefix: &str,
    is_joliet: bool,
    entries: &mut Vec<InternalEntry>,
    depth: usize,
) -> Result<()> {
    if depth > 64 {
        return Err(BeagleError::ArchiveError(
            "ISO9660 directory nesting too deep".into(),
        ));
    }

    let mut dir_buf = vec![0u8; dir_len as usize];
    file.seek(SeekFrom::Start(dir_lba * SECTOR_SIZE))?;
    file.read_exact(&mut dir_buf)?;

    let mut pos = 0usize;
    let mut multi_extent_name: Option<String> = None;
    let mut multi_extents: Vec<FileExtent> = Vec::new();
    let mut multi_size: u64 = 0;

    while pos < dir_buf.len() {
        let rec_len = dir_buf[pos] as usize;
        if rec_len == 0 {
            // Advance to next 2048-byte sector boundary
            let next_sec = ((pos / SECTOR_SIZE as usize) + 1) * SECTOR_SIZE as usize;
            if next_sec >= dir_buf.len() {
                break;
            }
            pos = next_sec;
            continue;
        }
        if pos + rec_len > dir_buf.len() || rec_len < 34 {
            break;
        }

        let rec = &dir_buf[pos..pos + rec_len];
        pos += rec_len;

        let ext_lba = read_le_u32(rec, 2) as u64;
        let data_len = read_le_u32(rec, 10) as u64;
        let flags = rec[25];
        let id_len = rec[32] as usize;
        if 33 + id_len > rec.len() {
            continue;
        }
        let raw_id = &rec[33..33 + id_len];

        // Skip "." (0x00) and ".." (0x01)
        if id_len == 1 && (raw_id[0] == 0x00 || raw_id[0] == 0x01) {
            continue;
        }

        let name = decode_iso9660_name(raw_id, is_joliet);
        if name.is_empty() {
            continue;
        }

        let full_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };

        let is_dir = (flags & 0x02) != 0;
        let is_multi_extent = (flags & 0x80) != 0;

        if is_dir {
            entries.push(InternalEntry {
                entry: ArchiveEntry {
                    path: full_path.clone(),
                    kind: ArchiveEntryKind::Directory,
                    size: 0,
                },
                extents: Vec::new(),
            });
            iso9660_walk_dir(
                file,
                ext_lba,
                data_len,
                &full_path,
                is_joliet,
                entries,
                depth + 1,
            )?;
        } else if is_multi_extent {
            multi_extent_name = Some(full_path);
            multi_extents.push(FileExtent::FileRegion {
                offset: ext_lba * SECTOR_SIZE,
                len: data_len,
            });
            multi_size += data_len;
        } else if multi_extent_name.as_deref() == Some(full_path.as_str()) {
            multi_extents.push(FileExtent::FileRegion {
                offset: ext_lba * SECTOR_SIZE,
                len: data_len,
            });
            multi_size += data_len;
            entries.push(InternalEntry {
                entry: ArchiveEntry {
                    path: multi_extent_name.take().unwrap_or(full_path),
                    kind: ArchiveEntryKind::File,
                    size: multi_size,
                },
                extents: std::mem::take(&mut multi_extents),
            });
            multi_size = 0;
        } else {
            entries.push(InternalEntry {
                entry: ArchiveEntry {
                    path: full_path,
                    kind: ArchiveEntryKind::File,
                    size: data_len,
                },
                extents: vec![FileExtent::FileRegion {
                    offset: ext_lba * SECTOR_SIZE,
                    len: data_len,
                }],
            });
        }
    }

    Ok(())
}
