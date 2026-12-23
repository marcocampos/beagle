use crate::flash::verify::format_sha256_hex;
use crate::progress::CancelToken;
use crate::{BeagleError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};

pub const WIM_MAGIC: &[u8; 8] = b"MSWIM\0\0\0";
pub const WIM_HEADER_SIZE: u32 = 208;
pub const RESHDR_DISK_SHORT_SIZE: usize = 24;
pub const RESHDR_DISK_SIZE: usize = 50;

pub const FLAG_HEADER_SPANNED: u32 = 0x0000_0008;

pub const RESHDR_FLAG_FREE: u8 = 0x01;
pub const RESHDR_FLAG_METADATA: u8 = 0x02;
pub const RESHDR_FLAG_SOLID: u8 = 0x10;

/// 24-byte `RESHDR_DISK_SHORT` descriptor used in the WIM header and lookup table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResHdrShort {
    pub size_in_wim: u64,
    pub flags: u8,
    pub offset: u64,
    pub original_size: u64,
}

impl ResHdrShort {
    pub fn parse(buf: &[u8]) -> Self {
        let size_and_flags = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let flags = (size_and_flags >> 56) as u8;
        let size_in_wim = size_and_flags & 0x00FF_FFFF_FFFF_FFFF;
        let offset = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let original_size = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        Self {
            size_in_wim,
            flags,
            offset,
            original_size,
        }
    }

    pub fn write_to(&self, buf: &mut [u8]) {
        let size_and_flags =
            (self.size_in_wim & 0x00FF_FFFF_FFFF_FFFF) | ((self.flags as u64) << 56);
        buf[0..8].copy_from_slice(&size_and_flags.to_le_bytes());
        buf[8..16].copy_from_slice(&self.offset.to_le_bytes());
        buf[16..24].copy_from_slice(&self.original_size.to_le_bytes());
    }
}

/// 50-byte `RESHDR_DISK` entry in the WIM lookup/offset table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WimLookupEntry {
    pub hdr: ResHdrShort,
    pub part_number: u16,
    pub ref_count: u32,
    pub hash: [u8; 20],
}

impl WimLookupEntry {
    pub fn parse(buf: &[u8]) -> Self {
        let hdr = ResHdrShort::parse(&buf[0..24]);
        let part_number = u16::from_le_bytes(buf[24..26].try_into().unwrap());
        let ref_count = u32::from_le_bytes(buf[26..30].try_into().unwrap());
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&buf[30..50]);
        Self {
            hdr,
            part_number,
            ref_count,
            hash,
        }
    }

    pub fn write_to(&self, buf: &mut [u8]) {
        self.hdr.write_to(&mut buf[0..24]);
        buf[24..26].copy_from_slice(&self.part_number.to_le_bytes());
        buf[26..30].copy_from_slice(&self.ref_count.to_le_bytes());
        buf[30..50].copy_from_slice(&self.hash);
    }
}

/// 208-byte Microsoft WIM file header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimHeader {
    pub cb_size: u32,
    pub version: u32,
    pub flags: u32,
    pub compression_size: u32,
    pub guid: [u8; 16],
    pub part_number: u16,
    pub total_parts: u16,
    pub image_count: u32,
    pub offset_table: ResHdrShort,
    pub xml_data: ResHdrShort,
    pub boot_metadata: ResHdrShort,
    pub boot_index: u32,
    pub integrity: ResHdrShort,
}

impl WimHeader {
    pub fn parse(buf: &[u8; 208]) -> Result<Self> {
        if &buf[0..8] != WIM_MAGIC {
            return Err(BeagleError::WimError(
                "invalid WIM header magic (expected MSWIM)".into(),
            ));
        }
        let cb_size = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        if cb_size < WIM_HEADER_SIZE {
            return Err(BeagleError::WimError(format!(
                "unsupported WIM header size: {cb_size}"
            )));
        }
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&buf[24..40]);

        Ok(Self {
            cb_size,
            version: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            flags: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            compression_size: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
            guid,
            part_number: u16::from_le_bytes(buf[40..42].try_into().unwrap()),
            total_parts: u16::from_le_bytes(buf[42..44].try_into().unwrap()),
            image_count: u32::from_le_bytes(buf[44..48].try_into().unwrap()),
            offset_table: ResHdrShort::parse(&buf[48..72]),
            xml_data: ResHdrShort::parse(&buf[72..96]),
            boot_metadata: ResHdrShort::parse(&buf[96..120]),
            boot_index: u32::from_le_bytes(buf[120..124].try_into().unwrap()),
            integrity: ResHdrShort::parse(&buf[124..148]),
        })
    }

    pub fn serialize(&self) -> [u8; 208] {
        let mut buf = [0u8; 208];
        buf[0..8].copy_from_slice(WIM_MAGIC);
        buf[8..12].copy_from_slice(&WIM_HEADER_SIZE.to_le_bytes());
        buf[12..16].copy_from_slice(&self.version.to_le_bytes());
        buf[16..20].copy_from_slice(&self.flags.to_le_bytes());
        buf[20..24].copy_from_slice(&self.compression_size.to_le_bytes());
        buf[24..40].copy_from_slice(&self.guid);
        buf[40..42].copy_from_slice(&self.part_number.to_le_bytes());
        buf[42..44].copy_from_slice(&self.total_parts.to_le_bytes());
        buf[44..48].copy_from_slice(&self.image_count.to_le_bytes());
        self.offset_table.write_to(&mut buf[48..72]);
        self.xml_data.write_to(&mut buf[72..96]);
        self.boot_metadata.write_to(&mut buf[96..120]);
        buf[120..124].copy_from_slice(&self.boot_index.to_le_bytes());
        self.integrity.write_to(&mut buf[124..148]);
        buf
    }
}

/// Integrity metadata for a single generated `.swm` split part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwmPartDigest {
    pub filename: String,
    pub total_bytes: u64,
    pub header: [u8; 208],
    pub body_sha256: String,
}

/// Summary of a completed WIM split operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimSplitResult {
    pub part_names: Vec<String>,
    pub part_digests: Vec<SwmPartDigest>,
    pub total_bytes_written: u64,
}

/// Returns the Windows Setup `.swm` filename for 1-based `part_number`:
/// `install.swm`, `install2.swm`, `install3.swm`, ...
pub fn swm_part_filename(base_stem: &str, part_number: usize) -> String {
    if part_number == 1 {
        format!("{base_stem}.swm")
    } else {
        format!("{base_stem}{part_number}.swm")
    }
}

/// Splits a WIM stream (`Read + Seek`) into valid spanned `.swm` files without recompressing.
///
/// `create_part` is called once per part with `(part_number_1based, filename)` and returns
/// a `Write + Seek` handle (for example, directly onto the target FAT32 USB volume).
/// `on_bytes` is called incrementally with newly written bytes for live progress reporting.
pub fn split_wim<R, W, FCreate, FProgress>(
    source: &mut R,
    base_stem: &str,
    max_part_bytes: u64,
    cancel: &CancelToken,
    mut create_part: FCreate,
    mut on_bytes: FProgress,
) -> Result<WimSplitResult>
where
    R: Read + Seek,
    W: Write + Seek,
    FCreate: FnMut(usize, &str) -> Result<W>,
    FProgress: FnMut(u64),
{
    cancel.check()?;

    // 1. Parse source WIM header
    source.seek(SeekFrom::Start(0))?;
    let mut hdr_buf = [0u8; 208];
    source.read_exact(&mut hdr_buf)?;
    let src_hdr = WimHeader::parse(&hdr_buf)?;

    if src_hdr.total_parts > 1 {
        return Err(BeagleError::WimError(
            "source WIM is already a spanned .swm archive".into(),
        ));
    }

    // 2. Read Lookup / Offset Table
    let table_len = src_hdr.offset_table.size_in_wim as usize;
    if !table_len.is_multiple_of(RESHDR_DISK_SIZE) {
        return Err(BeagleError::WimError(format!(
            "corrupt WIM lookup table length ({table_len} not divisible by {RESHDR_DISK_SIZE})"
        )));
    }
    let mut table_buf = vec![0u8; table_len];
    source.seek(SeekFrom::Start(src_hdr.offset_table.offset))?;
    source.read_exact(&mut table_buf)?;

    let mut metadata_entries = Vec::new();
    let mut data_entries = Vec::new();

    for chunk in table_buf.as_chunks::<RESHDR_DISK_SIZE>().0 {
        let entry = WimLookupEntry::parse(chunk);
        if (entry.hdr.flags & RESHDR_FLAG_FREE) != 0 {
            continue;
        }
        if (entry.hdr.flags & RESHDR_FLAG_METADATA) != 0 {
            metadata_entries.push(entry);
        } else {
            data_entries.push(entry);
        }
    }

    // Sort resources by source file offset so reading the 6+ GiB WIM is strictly sequential
    // instead of hundreds of thousands of random seeks (WIM lookup tables are ordered by hash).
    metadata_entries.sort_unstable_by_key(|e| e.hdr.offset);
    data_entries.sort_unstable_by_key(|e| e.hdr.offset);

    // 3. Read raw XML metadata (included in every .swm part)
    let xml_len = src_hdr.xml_data.size_in_wim as usize;
    let mut xml_buf = vec![0u8; xml_len];
    if xml_len > 0 {
        source.seek(SeekFrom::Start(src_hdr.xml_data.offset))?;
        source.read_exact(&mut xml_buf)?;
    }

    let fixed_overhead = WIM_HEADER_SIZE as u64 + xml_len as u64;
    if max_part_bytes <= fixed_overhead + RESHDR_DISK_SIZE as u64 {
        return Err(BeagleError::WimError(
            "max_part_bytes too small to hold WIM header and XML metadata".into(),
        ));
    }

    // 4. Plan part assignments (Part 1 MUST hold all metadata resources)
    let mut parts: Vec<Vec<WimLookupEntry>> = Vec::new();
    let mut cur_part: Vec<WimLookupEntry> = Vec::new();
    let mut cur_size: u64 = fixed_overhead;

    for meta in metadata_entries {
        let entry_cost = meta.hdr.size_in_wim + RESHDR_DISK_SIZE as u64;
        cur_size += entry_cost;
        cur_part.push(meta);
    }

    if cur_size > max_part_bytes {
        return Err(BeagleError::WimError(format!(
            "WIM metadata resources alone ({cur_size} bytes) exceed max part size ({max_part_bytes} bytes)"
        )));
    }

    for entry in data_entries {
        let entry_cost = entry.hdr.size_in_wim + RESHDR_DISK_SIZE as u64;
        if fixed_overhead + entry_cost > max_part_bytes {
            let solid_hint = if (entry.hdr.flags & RESHDR_FLAG_SOLID) != 0 {
                " (solid LZMS resource — cannot be split without recompression)"
            } else {
                ""
            };
            return Err(BeagleError::WimError(format!(
                "single WIM resource ({} bytes) exceeds max part size ({max_part_bytes} bytes){solid_hint}",
                entry.hdr.size_in_wim
            )));
        }

        if cur_size + entry_cost > max_part_bytes && !cur_part.is_empty() {
            parts.push(cur_part);
            cur_part = Vec::new();
            cur_size = fixed_overhead;
        }
        cur_size += entry_cost;
        cur_part.push(entry);
    }
    if !cur_part.is_empty() || parts.is_empty() {
        parts.push(cur_part);
    }

    let total_parts = parts.len();
    if total_parts > u16::MAX as usize {
        return Err(BeagleError::WimError("too many WIM split parts".into()));
    }

    // 5. Stream each part out using a 4 MiB BufWriter to coalesce small WIM resources & lookup entries
    let mut copy_buf = vec![0u8; 4 * 1024 * 1024]; // 4 MiB copy buffer
    let mut part_names = Vec::with_capacity(total_parts);
    let mut part_digests = Vec::with_capacity(total_parts);
    let mut total_bytes_written: u64 = 0;

    for (idx, entries) in parts.into_iter().enumerate() {
        cancel.check()?;

        let part_num = idx + 1;
        let filename = swm_part_filename(base_stem, part_num);
        let raw_out = create_part(part_num, &filename)?;
        let mut out = BufWriter::with_capacity(4 * 1024 * 1024, raw_out);
        let mut body_hasher = Sha256::new();

        // Write placeholder 208-byte header
        out.seek(SeekFrom::Start(0))?;
        out.write_all(&[0u8; 208])?;
        let mut cur_offset = WIM_HEADER_SIZE as u64;
        total_bytes_written += WIM_HEADER_SIZE as u64;
        on_bytes(WIM_HEADER_SIZE as u64);

        let mut updated_entries = Vec::with_capacity(entries.len());
        let mut new_boot_metadata = ResHdrShort::default();
        let mut cur_src_pos: Option<u64> = None;

        for entry in entries {
            cancel.check()?;
            let src_offset = entry.hdr.offset;
            let src_len = entry.hdr.size_in_wim;
            let new_offset = cur_offset;

            if part_num == 1
                && src_hdr.boot_index != 0
                && src_hdr.boot_metadata.size_in_wim > 0
                && src_offset == src_hdr.boot_metadata.offset
            {
                new_boot_metadata = ResHdrShort {
                    size_in_wim: src_len,
                    flags: entry.hdr.flags,
                    offset: new_offset,
                    original_size: entry.hdr.original_size,
                };
            }

            // Copy resource payload verbatim from source WIM (skip redundant seeks when contiguous)
            if cur_src_pos != Some(src_offset) {
                source.seek(SeekFrom::Start(src_offset))?;
            }
            let mut remaining = src_len;
            while remaining > 0 {
                cancel.check()?;
                let want = (remaining as usize).min(copy_buf.len());
                source.read_exact(&mut copy_buf[..want])?;
                body_hasher.update(&copy_buf[..want]);
                out.write_all(&copy_buf[..want])?;
                remaining -= want as u64;
                cur_offset += want as u64;
                total_bytes_written += want as u64;
                on_bytes(want as u64);
            }
            cur_src_pos = Some(src_offset + src_len);

            let mut updated = entry;
            updated.hdr.offset = new_offset;
            updated.part_number = part_num as u16;
            updated_entries.push(updated);
        }

        // Write this part's Lookup Table (buffered in 4 MiB chunks)
        let lookup_offset = cur_offset;
        let lookup_bytes_len = (updated_entries.len() * RESHDR_DISK_SIZE) as u64;
        let mut entry_raw = [0u8; RESHDR_DISK_SIZE];
        for entry in &updated_entries {
            entry.write_to(&mut entry_raw);
            body_hasher.update(entry_raw);
            out.write_all(&entry_raw)?;
        }
        cur_offset += lookup_bytes_len;
        total_bytes_written += lookup_bytes_len;
        on_bytes(lookup_bytes_len);

        // Write XML data
        let xml_offset = cur_offset;
        if !xml_buf.is_empty() {
            body_hasher.update(&xml_buf);
            out.write_all(&xml_buf)?;
            cur_offset += xml_buf.len() as u64;
            total_bytes_written += xml_buf.len() as u64;
            on_bytes(xml_buf.len() as u64);
        }

        // Finalize 208-byte header at offset 0 (BufWriter::seek flushes buffered tail first)
        let part_hdr = WimHeader {
            cb_size: WIM_HEADER_SIZE,
            version: src_hdr.version,
            flags: src_hdr.flags | FLAG_HEADER_SPANNED,
            compression_size: src_hdr.compression_size,
            guid: src_hdr.guid,
            part_number: part_num as u16,
            total_parts: total_parts as u16,
            image_count: src_hdr.image_count,
            offset_table: ResHdrShort {
                size_in_wim: lookup_bytes_len,
                flags: 0,
                offset: lookup_offset,
                original_size: lookup_bytes_len,
            },
            xml_data: ResHdrShort {
                size_in_wim: xml_buf.len() as u64,
                flags: src_hdr.xml_data.flags,
                offset: xml_offset,
                original_size: src_hdr.xml_data.original_size,
            },
            boot_metadata: if part_num == 1 {
                new_boot_metadata
            } else {
                ResHdrShort::default()
            },
            boot_index: if part_num == 1 {
                src_hdr.boot_index
            } else {
                0
            },
            integrity: ResHdrShort::default(),
        };

        let header_bytes = part_hdr.serialize();
        out.seek(SeekFrom::Start(0))?;
        out.write_all(&header_bytes)?;
        out.flush()?;

        part_digests.push(SwmPartDigest {
            filename: filename.clone(),
            total_bytes: cur_offset,
            header: header_bytes,
            body_sha256: format_sha256_hex(&body_hasher.finalize()),
        });
        part_names.push(filename);
    }

    Ok(WimSplitResult {
        part_names,
        part_digests,
        total_bytes_written,
    })
}

/// Metadata describing a single Windows edition inside `install.wim` or `install.esd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WimEditionInfo {
    pub index: u32,
    pub name: String,
    pub display_name: Option<String>,
    pub edition_id: Option<String>,
    pub architecture: Option<String>,
    pub build: Option<String>,
    pub total_bytes: Option<u64>,
}

/// Reads the trailing UTF-16LE XML manifest directly from a WIM or ESD stream and returns
/// all contained Windows editions (Home, Pro, Enterprise, etc.) without extracting any files.
pub fn inspect_wim_editions<R: Read + Seek>(source: &mut R) -> Result<Vec<WimEditionInfo>> {
    source.seek(SeekFrom::Start(0))?;
    let mut hdr_buf = [0u8; 208];
    source.read_exact(&mut hdr_buf)?;
    let hdr = WimHeader::parse(&hdr_buf)?;

    let xml_len = hdr.xml_data.size_in_wim;
    if xml_len == 0 || xml_len > 4 * 1024 * 1024 {
        return Ok(Vec::new());
    }

    let mut raw = vec![0u8; xml_len as usize];
    source.seek(SeekFrom::Start(hdr.xml_data.offset))?;
    source.read_exact(&mut raw)?;

    let xml = decode_wim_xml(&raw);
    Ok(parse_wim_xml_editions(&xml))
}

fn decode_wim_xml(raw: &[u8]) -> String {
    // WIM XML is normally UTF-16LE with BOM (0xFF 0xFE), though synthetic test WIMs may be UTF-8.
    let looks_utf16le = (raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE)
        || (raw.len() >= 4 && raw[1] == 0 && raw[3] == 0);
    if looks_utf16le {
        let start = if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
            2
        } else {
            0
        };
        let u16s: Vec<u16> = raw[start..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

/// Parses `<IMAGE INDEX="...">` blocks from a WIM/ESD XML manifest.
pub fn parse_wim_xml_editions(xml: &str) -> Vec<WimEditionInfo> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<IMAGE ") {
        let after_start = &rest[start..];
        let Some(tag_end) = after_start.find('>') else {
            break;
        };
        let header_tag = &after_start[..tag_end];
        let Some(block_end) = after_start.find("</IMAGE>") else {
            break;
        };
        let block = &after_start[tag_end + 1..block_end];
        rest = &after_start[block_end + "</IMAGE>".len()..];

        let index = extract_xml_attr(header_tag, "INDEX")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or((out.len() + 1) as u32);
        let name = extract_xml_tag(block, "NAME")
            .or_else(|| extract_xml_tag(block, "DISPLAYNAME"))
            .unwrap_or_else(|| format!("Image {index}"));
        let display_name = extract_xml_tag(block, "DISPLAYNAME");
        let edition_id = extract_xml_tag(block, "EDITIONID");
        let architecture = extract_xml_tag(block, "ARCH").map(|code| match code.trim() {
            "0" => "x86".into(),
            "9" => "amd64".into(),
            "12" => "arm64".into(),
            other => other.to_string(),
        });
        let build = match (
            extract_xml_tag(block, "MAJOR"),
            extract_xml_tag(block, "MINOR"),
            extract_xml_tag(block, "BUILD"),
        ) {
            (Some(maj), Some(min), Some(bld)) => {
                if let Some(sp) = extract_xml_tag(block, "SPBUILD") {
                    Some(format!("{maj}.{min}.{bld}.{sp}"))
                } else {
                    Some(format!("{maj}.{min}.{bld}"))
                }
            }
            _ => None,
        };
        let total_bytes = extract_xml_tag(block, "TOTALBYTES").and_then(|s| s.parse::<u64>().ok());

        out.push(WimEditionInfo {
            index,
            name,
            display_name,
            edition_id,
            architecture,
            build,
            total_bytes,
        });
    }
    out
}

fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let pos = tag.find(&needle)?;
    let after = &tag[pos + needle.len()..];
    let end = after.find('"')?;
    Some(&after[..end])
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    let val = block[start..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(unescape_xml(val))
    }
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}
