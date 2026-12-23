//! Pure-Rust `#![no_std]` UEFI Multi-Boot Menu & Virtual ISO / El Torito EFI Chainloader.
//!
//! Scans the sibling exFAT data partition (`\isos\`, `\`, and `\boot\`) for `.iso` files and
//! extracted UEFI boot entries, presents a keyboard-interactive UEFI menu, mounts a virtual
//! `EFI_BLOCK_IO_PROTOCOL` for the selected ISO + its El Torito / Hybrid EFI System Partition,
//! and chainloads `\EFI\BOOT\BOOTX64.EFI` (or `BOOTAA64.EFI` on ARM64).

use super::{
    BLOCK_IO_PROTOCOL_GUID, BlockIoMedia, BlockIoProtocol, BootServices, Boolean,
    DEVICE_PATH_PROTOCOL_GUID, DevicePathProtocol, EFI_BUFFER_TOO_SMALL, EFI_DEVICE_ERROR,
    EFI_FILE_DIRECTORY, EFI_FILE_MODE_READ, EFI_INVALID_PARAMETER, EFI_LOAD_ERROR,
    EFI_NATIVE_INTERFACE, EFI_NOT_FOUND, EFI_OUT_OF_RESOURCES, EFI_SUCCESS, EFI_WRITE_PROTECTED,
    EfiFileInfoHeader, FileProtocol, Guid, Handle, InputKey, SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
    SimpleFileSystemProtocol, SimpleTextOutputProtocol, Status, SystemTable, alloc_zeroed,
    build_file_device_path, free_mem, log_ascii,
};
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::slice;

const MAX_ENTRIES: usize = 32;
const MAX_RAM_ESP_BYTES: usize = 64 * 1024 * 1024; // 64 MiB safety cap for RAM-backed El Torito ESP

// Unique Vendor Media Device Path GUIDs for Beagle's virtual ISO & virtual ESP block handles
const BEAGLE_VIRTUAL_ISO_GUID: Guid = Guid {
    data1: 0xB3A6_1E01,
    data2: 0x4953,
    data3: 0x4F01,
    data4: [0x9A, 0x11, 0xBE, 0xA6, 0x1E, 0x00, 0x00, 0x01],
};
const BEAGLE_VIRTUAL_ESP_GUID: Guid = Guid {
    data1: 0xB3A6_1E02,
    data2: 0x4553,
    data3: 0x5002,
    data4: [0x9A, 0x11, 0xBE, 0xA6, 0x1E, 0x00, 0x00, 0x02],
};

// GPT EFI System Partition GUID bytes (mixed-endian)
const GPT_ESP_GUID_BYTES: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    IsoFile,
    ExtractedEfi,
}

#[derive(Clone, Copy)]
struct MenuEntry {
    kind: EntryKind,
    label: [u8; 96],
    label_len: usize,
    path: [u16; 160],
    size_bytes: u64,
}

impl MenuEntry {
    const fn empty() -> Self {
        Self {
            kind: EntryKind::IsoFile,
            label: [0; 96],
            label_len: 0,
            path: [0; 160],
            size_bytes: 0,
        }
    }
}

#[repr(C)]
struct VendorMediaDevicePath {
    dp_type: u8,
    sub_type: u8,
    length: [u8; 2],
    vendor_guid: Guid,
    end_type: u8,
    end_sub_type: u8,
    end_length: [u8; 2],
}

impl VendorMediaDevicePath {
    fn new(guid: Guid) -> Self {
        Self {
            dp_type: 0x04,  // MEDIA_DEVICE_PATH
            sub_type: 0x03, // MEDIA_VENDOR_DP
            length: [20, 0],
            vendor_guid: guid,
            end_type: 0x7F,
            end_sub_type: 0xFF,
            end_length: [4, 0],
        }
    }
}

/// RAM-backed 512-byte-sector `EFI_BLOCK_IO_PROTOCOL` exposing an ISO's El Torito / Hybrid ESP
/// so UEFI's native `FatDxe` mounts it via `ConnectController`.
#[repr(C)]
struct RamBlockDev {
    bio: BlockIoProtocol,
    media: BlockIoMedia,
    dp: VendorMediaDevicePath,
    data_ptr: *mut u8,
    data_len: usize,
}

extern "efiapi" fn ram_bio_reset(_this: *mut BlockIoProtocol, _ext: Boolean) -> Status {
    EFI_SUCCESS
}

extern "efiapi" fn ram_bio_read_blocks(
    this: *mut BlockIoProtocol,
    media_id: u32,
    lba: u64,
    buffer_size: usize,
    buffer: *mut c_void,
) -> Status {
    if this.is_null() || buffer.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    let dev = unsafe { &*(this as *const RamBlockDev) };
    if media_id != dev.media.media_id {
        return EFI_INVALID_PARAMETER;
    }
    if buffer_size == 0 {
        return EFI_SUCCESS;
    }
    let bsz = dev.media.block_size as usize;
    if !buffer_size.is_multiple_of(bsz) {
        return EFI_INVALID_PARAMETER;
    }
    let byte_off = match (lba as usize).checked_mul(bsz) {
        Some(v) => v,
        None => return EFI_INVALID_PARAMETER,
    };
    let end = match byte_off.checked_add(buffer_size) {
        Some(v) if v <= dev.data_len => v,
        _ => return EFI_INVALID_PARAMETER,
    };
    unsafe {
        ptr::copy_nonoverlapping(dev.data_ptr.add(byte_off), buffer as *mut u8, end - byte_off);
    }
    EFI_SUCCESS
}

extern "efiapi" fn bio_write_ro(
    _this: *mut BlockIoProtocol,
    _media_id: u32,
    _lba: u64,
    _buffer_size: usize,
    _buffer: *const c_void,
) -> Status {
    EFI_WRITE_PROTECTED
}

extern "efiapi" fn bio_flush_noop(_this: *mut BlockIoProtocol) -> Status {
    EFI_SUCCESS
}

/// Streaming file-backed 2048-byte-sector `EFI_BLOCK_IO_PROTOCOL` exposing the full `.iso` file
/// on exFAT as a read-only UEFI virtual CD/disk without copying gigabytes into RAM.
#[repr(C)]
struct IsoFileBlockDev {
    bio: BlockIoProtocol,
    media: BlockIoMedia,
    dp: VendorMediaDevicePath,
    iso_file: *mut FileProtocol,
    file_size: u64,
}

extern "efiapi" fn iso_bio_read_blocks(
    this: *mut BlockIoProtocol,
    media_id: u32,
    lba: u64,
    buffer_size: usize,
    buffer: *mut c_void,
) -> Status {
    if this.is_null() || buffer.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    let dev = unsafe { &*(this as *const IsoFileBlockDev) };
    if media_id != dev.media.media_id {
        return EFI_INVALID_PARAMETER;
    }
    if buffer_size == 0 {
        return EFI_SUCCESS;
    }
    let bsz = dev.media.block_size as u64;
    if !(buffer_size as u64).is_multiple_of(bsz) {
        return EFI_INVALID_PARAMETER;
    }
    let byte_off = match lba.checked_mul(bsz) {
        Some(v) => v,
        None => return EFI_INVALID_PARAMETER,
    };
    if byte_off >= dev.file_size {
        return EFI_INVALID_PARAMETER;
    }
    unsafe {
        let st = ((*dev.iso_file).set_position)(dev.iso_file, byte_off);
        if st != EFI_SUCCESS {
            return EFI_DEVICE_ERROR;
        }
        let mut to_read = buffer_size.min((dev.file_size - byte_off) as usize);
        let st = ((*dev.iso_file).read)(dev.iso_file, &mut to_read, buffer);
        if st != EFI_SUCCESS {
            return EFI_DEVICE_ERROR;
        }
        if to_read < buffer_size {
            ptr::write_bytes((buffer as *mut u8).add(to_read), 0, buffer_size - to_read);
        }
    }
    EFI_SUCCESS
}

pub(crate) unsafe fn run_multiboot_menu(
    image_handle: Handle,
    system_table: *mut SystemTable,
    bs: *mut BootServices,
    target_handle: Handle,
    target_dp: *const DevicePathProtocol,
    boot_path: &[u16],
    boot_path_ascii: &str,
) -> Status {
    let con_out = unsafe { (*system_table).con_out };
    let con_in = unsafe { (*system_table).con_in };

    let mut sfs_ptr: *mut c_void = ptr::null_mut();
    let st = unsafe {
        ((*bs).handle_protocol)(
            target_handle,
            &SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
            &mut sfs_ptr,
        )
    };
    if st != EFI_SUCCESS || sfs_ptr.is_null() {
        unsafe { log_ascii(con_out, "[beagle-mb] Failed to open exFAT SimpleFileSystem\r\n") };
        return st;
    }
    let sfs = sfs_ptr as *mut SimpleFileSystemProtocol;

    let mut root: *mut FileProtocol = ptr::null_mut();
    let st = unsafe { ((*sfs).open_volume)(sfs, &mut root) };
    if st != EFI_SUCCESS || root.is_null() {
        unsafe { log_ascii(con_out, "[beagle-mb] Failed to open exFAT root directory\r\n") };
        return st;
    }

    let mut entries = [MenuEntry::empty(); MAX_ENTRIES];
    let mut count = unsafe { discover_entries(bs, root, boot_path, &mut entries) };

    if count == 0 {
        unsafe {
            log_ascii(
                con_out,
                "[beagle-mb] No bootable .iso files found in \\isos\\ or \\ (and no \\boot\\ entries).\r\n",
            );
            log_ascii(
                con_out,
                "[beagle-mb] Copy ISO files into the 'isos' folder on the BEAGLE_MB exFAT volume.\r\n",
            );
            ((*bs).stall)(3_000_000);
        }
        return EFI_NOT_FOUND;
    }

    let mut selected: usize = 0;
    let mut auto_boot_ticks: i32 = 30; // 3.0 seconds (30 * 100ms); cancelled on Up/Down press

    loop {
        unsafe { render_menu(con_out, &entries[..count], selected, auto_boot_ticks) };

        // Wait for keypress (or tick countdown)
        let mut chosen_boot: Option<usize> = None;
        loop {
            let mut key = InputKey::default();
            let kst = if !con_in.is_null() {
                unsafe { ((*con_in).read_key_stroke)(con_in, &mut key) }
            } else {
                EFI_NOT_FOUND
            };

            if kst == EFI_SUCCESS {
                auto_boot_ticks = -1; // User interacted: disable auto-boot timer
                if key.scan_code == 0x01 {
                    // Up arrow
                    selected = if selected == 0 { count - 1 } else { selected - 1 };
                    break;
                } else if key.scan_code == 0x02 {
                    // Down arrow
                    selected = (selected + 1) % count;
                    break;
                } else if key.scan_code == 0x17 {
                    // Esc: return to UEFI firmware
                    unsafe { log_ascii(con_out, "\r\n[beagle-mb] Exiting to UEFI firmware...\r\n") };
                    return EFI_SUCCESS;
                } else if key.unicode_char == 0x0D || key.unicode_char == 0x0A {
                    // Enter
                    chosen_boot = Some(selected);
                    break;
                } else if key.unicode_char >= b'1' as u16 && key.unicode_char <= b'9' as u16 {
                    let idx = (key.unicode_char - b'1' as u16) as usize;
                    if idx < count {
                        chosen_boot = Some(idx);
                        break;
                    }
                } else if key.unicode_char == b'r' as u16 || key.unicode_char == b'R' as u16 {
                    count = unsafe { discover_entries(bs, root, boot_path, &mut entries) };
                    if count == 0 {
                        return EFI_NOT_FOUND;
                    }
                    if selected >= count {
                        selected = 0;
                    }
                    break;
                }
            } else {
                unsafe { ((*bs).stall)(100_000) }; // 100 ms
                if auto_boot_ticks > 0 {
                    auto_boot_ticks -= 1;
                    if auto_boot_ticks == 0 {
                        chosen_boot = Some(selected);
                        break;
                    }
                }
            }
        }

        if let Some(idx) = chosen_boot {
            let entry = entries[idx];
            let bst = unsafe {
                boot_entry(
                    image_handle,
                    bs,
                    con_out,
                    root,
                    target_dp,
                    &entry,
                    boot_path,
                    boot_path_ascii,
                )
            };
            if bst == EFI_SUCCESS {
                return EFI_SUCCESS;
            }
            unsafe {
                log_ascii(con_out, "[beagle-mb] Boot failed; returning to menu in 2s...\r\n");
                ((*bs).stall)(2_000_000);
            }
            auto_boot_ticks = -1;
        }
    }
}

unsafe fn render_menu(
    con_out: *mut SimpleTextOutputProtocol,
    entries: &[MenuEntry],
    selected: usize,
    auto_boot_ticks: i32,
) {
    if !con_out.is_null() {
        let _ = unsafe { ((*con_out).clear_screen)(con_out) };
        let _ = unsafe { ((*con_out).set_attribute)(con_out, 0x0E) }; // Yellow on Black
    }
    unsafe {
        log_ascii(con_out, "============================================================\r\n");
        log_ascii(con_out, "  Beagle Multi-Boot UEFI Menu (exFAT)\r\n");
        log_ascii(con_out, "============================================================\r\n");
    }
    if !con_out.is_null() {
        let _ = unsafe { ((*con_out).set_attribute)(con_out, 0x07) };
    }

    for (i, entry) in entries.iter().enumerate() {
        if i == selected && !con_out.is_null() {
            let _ = unsafe { ((*con_out).set_attribute)(con_out, 0x70) }; // Highlighted
        }
        unsafe {
            log_ascii(con_out, if i == selected { "  > [" } else { "    [" });
            log_u64(con_out, (i + 1) as u64);
            log_ascii(con_out, "] ");
            let label = core::str::from_utf8(&entry.label[..entry.label_len]).unwrap_or("image");
            log_ascii(con_out, label);
            if entry.kind == EntryKind::IsoFile {
                log_ascii(con_out, " (");
                let mib = entry.size_bytes / (1024 * 1024);
                if mib > 0 {
                    log_u64(con_out, mib);
                    log_ascii(con_out, " MiB");
                } else {
                    log_u64(con_out, entry.size_bytes / 1024);
                    log_ascii(con_out, " KiB");
                }
                log_ascii(con_out, ")");
            } else {
                log_ascii(con_out, " [EFI]");
            }
            log_ascii(con_out, "  \r\n");
        }
        if i == selected && !con_out.is_null() {
            let _ = unsafe { ((*con_out).set_attribute)(con_out, 0x07) };
        }
    }

    unsafe {
        log_ascii(con_out, "------------------------------------------------------------\r\n");
        log_ascii(
            con_out,
            "  Up/Down: select | Enter: boot | 1-9: quick boot | R: rescan | Esc: exit\r\n",
        );
        if auto_boot_ticks > 0 {
            log_ascii(con_out, "  Auto-booting selected entry in 3s (press any arrow to cancel)...\r\n");
        }
    }
}

unsafe fn discover_entries(
    bs: *mut BootServices,
    root: *mut FileProtocol,
    boot_path: &[u16],
    out: &mut [MenuEntry; MAX_ENTRIES],
) -> usize {
    let mut count = 0usize;

    // 1. Scan `\isos` directory for `.iso` files
    let isos_dir_name: [u16; 5] = [b'i' as u16, b's' as u16, b'o' as u16, b's' as u16, 0];
    let mut isos_dir: *mut FileProtocol = ptr::null_mut();
    if unsafe {
        ((*root).open)(
            root,
            &mut isos_dir,
            isos_dir_name.as_ptr(),
            EFI_FILE_MODE_READ,
            0,
        )
    } == EFI_SUCCESS
        && !isos_dir.is_null()
    {
        count = unsafe { scan_dir_for_isos(bs, isos_dir, b"\\isos\\", out, count) };
        let _ = unsafe { ((*isos_dir).close)(isos_dir) };
    }

    // 2. Scan root `\` for top-level `.iso` files
    count = unsafe { scan_dir_for_isos(bs, root, b"\\", out, count) };

    // 3. Scan `\boot\<name>\EFI\BOOT\BOOTX64.EFI` (or BOOTAA64.EFI) for extracted OS entries
    let boot_dir_name: [u16; 5] = [b'b' as u16, b'o' as u16, b'o' as u16, b't' as u16, 0];
    let mut boot_dir: *mut FileProtocol = ptr::null_mut();
    if unsafe {
        ((*root).open)(
            root,
            &mut boot_dir,
            boot_dir_name.as_ptr(),
            EFI_FILE_MODE_READ,
            0,
        )
    } == EFI_SUCCESS
        && !boot_dir.is_null()
    {
        count = unsafe { scan_dir_for_extracted(bs, root, boot_dir, boot_path, out, count) };
        let _ = unsafe { ((*boot_dir).close)(boot_dir) };
    }

    count
}

unsafe fn scan_dir_for_isos(
    bs: *mut BootServices,
    dir: *mut FileProtocol,
    prefix: &[u8],
    out: &mut [MenuEntry; MAX_ENTRIES],
    mut count: usize,
) -> usize {
    let _ = unsafe { ((*dir).set_position)(dir, 0) };
    let buf_cap = 1024usize;
    let buf = unsafe { alloc_zeroed(bs, buf_cap) };
    if buf.is_null() {
        return count;
    }

    loop {
        if count >= MAX_ENTRIES {
            break;
        }
        let mut sz = buf_cap;
        let st = unsafe { ((*dir).read)(dir, &mut sz, buf as *mut c_void) };
        if st != EFI_SUCCESS || sz == 0 {
            break;
        }
        let hdr = unsafe { &*(buf as *const EfiFileInfoHeader) };
        if (hdr.attribute & EFI_FILE_DIRECTORY) != 0 {
            continue;
        }
        let name_ptr = unsafe { buf.add(size_of::<EfiFileInfoHeader>()) as *const u16 };
        let mut name_len = 0usize;
        while name_len < 120 && unsafe { *name_ptr.add(name_len) } != 0 {
            name_len += 1;
        }
        let name_slice = unsafe { slice::from_raw_parts(name_ptr, name_len) };
        if !ends_with_iso(name_slice) {
            continue;
        }

        let mut entry = MenuEntry::empty();
        entry.kind = EntryKind::IsoFile;
        entry.size_bytes = hdr.file_size;
        let copy_lbl = name_len.min(entry.label.len());
        for i in 0..copy_lbl {
            let ch = name_slice[i];
            entry.label[i] = if ch < 128 { ch as u8 } else { b'?' };
        }
        entry.label_len = copy_lbl;

        let mut p = 0usize;
        for &b in prefix {
            if p + 1 < entry.path.len() {
                entry.path[p] = b as u16;
                p += 1;
            }
        }
        for &u in name_slice {
            if p + 1 < entry.path.len() {
                entry.path[p] = u;
                p += 1;
            }
        }
        entry.path[p] = 0;

        out[count] = entry;
        count += 1;
    }

    unsafe { free_mem(bs, buf as *mut c_void) };
    count
}

unsafe fn scan_dir_for_extracted(
    bs: *mut BootServices,
    root: *mut FileProtocol,
    boot_dir: *mut FileProtocol,
    boot_path: &[u16],
    out: &mut [MenuEntry; MAX_ENTRIES],
    mut count: usize,
) -> usize {
    let _ = unsafe { ((*boot_dir).set_position)(boot_dir, 0) };
    let buf_cap = 1024usize;
    let buf = unsafe { alloc_zeroed(bs, buf_cap) };
    if buf.is_null() {
        return count;
    }

    loop {
        if count >= MAX_ENTRIES {
            break;
        }
        let mut sz = buf_cap;
        let st = unsafe { ((*boot_dir).read)(boot_dir, &mut sz, buf as *mut c_void) };
        if st != EFI_SUCCESS || sz == 0 {
            break;
        }
        let hdr = unsafe { &*(buf as *const EfiFileInfoHeader) };
        if (hdr.attribute & EFI_FILE_DIRECTORY) == 0 {
            continue;
        }
        let name_ptr = unsafe { buf.add(size_of::<EfiFileInfoHeader>()) as *const u16 };
        let mut name_len = 0usize;
        while name_len < 64 && unsafe { *name_ptr.add(name_len) } != 0 {
            name_len += 1;
        }
        let name_slice = unsafe { slice::from_raw_parts(name_ptr, name_len) };
        if name_len == 0
            || (name_len == 1 && name_slice[0] == b'.' as u16)
            || (name_len == 2 && name_slice[0] == b'.' as u16 && name_slice[1] == b'.' as u16)
        {
            continue;
        }

        // Build `\boot\<name>\EFI\BOOT\BOOTX64.EFI` and verify it exists
        let mut entry = MenuEntry::empty();
        entry.kind = EntryKind::ExtractedEfi;
        let copy_lbl = name_len.min(entry.label.len());
        for i in 0..copy_lbl {
            let ch = name_slice[i];
            entry.label[i] = if ch < 128 { ch as u8 } else { b'?' };
        }
        entry.label_len = copy_lbl;

        let mut p = 0usize;
        for &b in b"\\boot\\" {
            entry.path[p] = b as u16;
            p += 1;
        }
        for &u in name_slice {
            if p + 1 < entry.path.len() {
                entry.path[p] = u;
                p += 1;
            }
        }
        for &u in boot_path {
            if u == 0 {
                break;
            }
            if p + 1 < entry.path.len() {
                entry.path[p] = u;
                p += 1;
            }
        }
        entry.path[p] = 0;

        let mut probe: *mut FileProtocol = ptr::null_mut();
        if unsafe { ((*root).open)(root, &mut probe, entry.path.as_ptr(), EFI_FILE_MODE_READ, 0) }
            == EFI_SUCCESS
            && !probe.is_null()
        {
            let _ = unsafe { ((*probe).close)(probe) };
            out[count] = entry;
            count += 1;
        }
    }

    unsafe { free_mem(bs, buf as *mut c_void) };
    count
}

#[allow(clippy::too_many_arguments)]
unsafe fn boot_entry(
    image_handle: Handle,
    bs: *mut BootServices,
    con_out: *mut SimpleTextOutputProtocol,
    root: *mut FileProtocol,
    target_dp: *const DevicePathProtocol,
    entry: &MenuEntry,
    boot_path: &[u16],
    boot_path_ascii: &str,
) -> Status {
    let label = core::str::from_utf8(&entry.label[..entry.label_len]).unwrap_or("image");
    unsafe {
        log_ascii(con_out, "\r\n[beagle-mb] Booting: ");
        log_ascii(con_out, label);
        log_ascii(con_out, "\r\n");
    }

    if entry.kind == EntryKind::ExtractedEfi {
        let full_dp = unsafe { build_file_device_path(bs, target_dp, &entry.path) };
        if full_dp.is_null() {
            return EFI_OUT_OF_RESOURCES;
        }
        let mut child: Handle = ptr::null_mut();
        let st = unsafe { ((*bs).load_image)(0, image_handle, full_dp, ptr::null(), 0, &mut child) };
        unsafe { free_mem(bs, full_dp as *mut c_void) };
        if st != EFI_SUCCESS {
            return st;
        }
        return unsafe { ((*bs).start_image)(child, ptr::null_mut(), ptr::null_mut()) };
    }

    // Open the `.iso` file on exFAT
    let mut iso_file: *mut FileProtocol = ptr::null_mut();
    let st = unsafe {
        ((*root).open)(
            root,
            &mut iso_file,
            entry.path.as_ptr(),
            EFI_FILE_MODE_READ,
            0,
        )
    };
    if st != EFI_SUCCESS || iso_file.is_null() {
        unsafe { log_ascii(con_out, "[beagle-mb] Failed to open ISO file on exFAT\r\n") };
        return st;
    }

    // 1. Register streaming virtual ISO Block I/O handle (2048-byte sectors) so GRUB/OS can read ISO
    let iso_dev = unsafe { alloc_zeroed(bs, size_of::<IsoFileBlockDev>()) } as *mut IsoFileBlockDev;
    if !iso_dev.is_null() && entry.size_bytes >= 2048 {
        unsafe {
            *iso_dev = IsoFileBlockDev {
                bio: BlockIoProtocol {
                    revision: 0x0001_0000,
                    media: ptr::null(),
                    reset: ram_bio_reset,
                    read_blocks: iso_bio_read_blocks,
                    write_blocks: bio_write_ro,
                    flush_blocks: bio_flush_noop,
                },
                media: BlockIoMedia {
                    media_id: 0xB3A6_0001,
                    removable_media: 1,
                    media_present: 1,
                    logical_partition: 0,
                    read_only: 1,
                    write_caching: 0,
                    block_size: 2048,
                    io_align: 1,
                    last_block: (entry.size_bytes / 2048).saturating_sub(1),
                },
                dp: VendorMediaDevicePath::new(BEAGLE_VIRTUAL_ISO_GUID),
                iso_file,
                file_size: entry.size_bytes,
            };
            (*iso_dev).bio.media = &(*iso_dev).media;

            let mut iso_handle: Handle = ptr::null_mut();
            let _ = ((*bs).install_protocol_interface)(
                &mut iso_handle,
                &BLOCK_IO_PROTOCOL_GUID,
                EFI_NATIVE_INTERFACE,
                (&mut (*iso_dev).bio as *mut BlockIoProtocol) as *mut c_void,
            );
            let _ = ((*bs).install_protocol_interface)(
                &mut iso_handle,
                &DEVICE_PATH_PROTOCOL_GUID,
                EFI_NATIVE_INTERFACE,
                (&mut (*iso_dev).dp as *mut VendorMediaDevicePath) as *mut c_void,
            );
            let _ = ((*bs).connect_controller)(iso_handle, ptr::null(), ptr::null(), 1);
        }
    }

    // 2. Locate the embedded EFI System Partition (El Torito 0xEF or Hybrid MBR/GPT ESP) inside the ISO
    let Some((esp_offset, esp_size)) = (unsafe { locate_iso_esp(iso_file, entry.size_bytes) }) else {
        unsafe {
            log_ascii(
                con_out,
                "[beagle-mb] No UEFI El Torito / Hybrid EFI System Partition found in ISO\r\n",
            );
        }
        return EFI_NOT_FOUND;
    };

    if esp_size == 0 || esp_size as usize > MAX_RAM_ESP_BYTES {
        unsafe { log_ascii(con_out, "[beagle-mb] ISO EFI partition size out of supported range\r\n") };
        return EFI_LOAD_ERROR;
    }

    unsafe {
        log_ascii(con_out, "[beagle-mb] Found ISO EFI System Partition (");
        log_u64(con_out, esp_size / 1024);
        log_ascii(con_out, " KiB @ offset ");
        log_u64(con_out, esp_offset);
        log_ascii(con_out, ")\r\n");
    }

    // 3. Read the ISO's EFI System Partition FAT image into RAM and mount via UEFI FatDxe
    let aligned_esp = ((esp_size as usize) + 511) & !511;
    let ram_buf = unsafe { alloc_zeroed(bs, aligned_esp) };
    if ram_buf.is_null() {
        return EFI_OUT_OF_RESOURCES;
    }
    if unsafe { read_file_exact(iso_file, esp_offset, ram_buf, esp_size as usize) } != EFI_SUCCESS {
        unsafe { free_mem(bs, ram_buf as *mut c_void) };
        return EFI_DEVICE_ERROR;
    }

    let ram_dev = unsafe { alloc_zeroed(bs, size_of::<RamBlockDev>()) } as *mut RamBlockDev;
    if ram_dev.is_null() {
        unsafe { free_mem(bs, ram_buf as *mut c_void) };
        return EFI_OUT_OF_RESOURCES;
    }

    unsafe {
        *ram_dev = RamBlockDev {
            bio: BlockIoProtocol {
                revision: 0x0001_0000,
                media: ptr::null(),
                reset: ram_bio_reset,
                read_blocks: ram_bio_read_blocks,
                write_blocks: bio_write_ro,
                flush_blocks: bio_flush_noop,
            },
            media: BlockIoMedia {
                media_id: 0xB3A6_0002,
                removable_media: 1,
                media_present: 1,
                logical_partition: 1,
                read_only: 1,
                write_caching: 0,
                block_size: 512,
                io_align: 1,
                last_block: ((aligned_esp / 512) as u64).saturating_sub(1),
            },
            dp: VendorMediaDevicePath::new(BEAGLE_VIRTUAL_ESP_GUID),
            data_ptr: ram_buf,
            data_len: aligned_esp,
        };
        (*ram_dev).bio.media = &(*ram_dev).media;
    }

    let mut esp_handle: Handle = ptr::null_mut();
    let st1 = unsafe {
        ((*bs).install_protocol_interface)(
            &mut esp_handle,
            &BLOCK_IO_PROTOCOL_GUID,
            EFI_NATIVE_INTERFACE,
            (&mut (*ram_dev).bio as *mut BlockIoProtocol) as *mut c_void,
        )
    };
    let st2 = unsafe {
        ((*bs).install_protocol_interface)(
            &mut esp_handle,
            &DEVICE_PATH_PROTOCOL_GUID,
            EFI_NATIVE_INTERFACE,
            (&mut (*ram_dev).dp as *mut VendorMediaDevicePath) as *mut c_void,
        )
    };
    if st1 != EFI_SUCCESS || st2 != EFI_SUCCESS {
        return EFI_LOAD_ERROR;
    }

    // Ask UEFI firmware to bind FatDxe onto our virtual ESP Block I/O handle
    let _ = unsafe { ((*bs).connect_controller)(esp_handle, ptr::null(), ptr::null(), 1) };

    let esp_dp = unsafe { (&(*ram_dev).dp as *const VendorMediaDevicePath) as *const DevicePathProtocol };
    let full_dp = unsafe { build_file_device_path(bs, esp_dp, boot_path) };
    if full_dp.is_null() {
        return EFI_OUT_OF_RESOURCES;
    }

    unsafe {
        log_ascii(con_out, "[beagle-mb] Mounted virtual ISO ESP; chainloading ");
        log_ascii(con_out, boot_path_ascii);
        log_ascii(con_out, "\r\n");
    }

    let mut child: Handle = ptr::null_mut();
    let load_st = unsafe { ((*bs).load_image)(0, image_handle, full_dp, ptr::null(), 0, &mut child) };
    unsafe { free_mem(bs, full_dp as *mut c_void) };
    if load_st != EFI_SUCCESS {
        unsafe { log_ascii(con_out, "[beagle-mb] LoadImage failed on virtual ISO ESP\r\n") };
        return load_st;
    }

    unsafe { ((*bs).start_image)(child, ptr::null_mut(), ptr::null_mut()) }
}

/// Locates an embedded UEFI FAT System Partition inside an `.iso` file via:
/// 1. El Torito Boot Catalog (ISO LBA 17 -> Boot Catalog -> Platform ID `0xEF`)
/// 2. Hybrid MBR partition entry (`0xEF`)
/// 3. Hybrid GPT (`EFI_SYSTEM_PARTITION_GUID`)
unsafe fn locate_iso_esp(iso_file: *mut FileProtocol, iso_size: u64) -> Option<(u64, u64)> {
    // 1. Check El Torito Boot Record Volume Descriptor at ISO sector 17 (offset 34816)
    let mut sec = [0u8; 2048];
    if iso_size >= 18 * 2048
        && unsafe { read_file_exact(iso_file, 17 * 2048, sec.as_mut_ptr(), 2048) } == EFI_SUCCESS
        && sec[0] == 0
        && &sec[1..6] == b"CD001"
        && &sec[7..30] == b"EL TORITO SPECIFICATION"
    {
        let cat_lba = u32::from_le_bytes([sec[0x47], sec[0x48], sec[0x49], sec[0x4A]]) as u64;
        if cat_lba > 0 && (cat_lba + 1) * 2048 <= iso_size {
            let mut cat = [0u8; 2048];
            if unsafe { read_file_exact(iso_file, cat_lba * 2048, cat.as_mut_ptr(), 2048) }
                == EFI_SUCCESS
                && cat[0] == 0x01
                && cat[30] == 0x55
                && cat[31] == 0xAA
            {
                let mut cur_platform = cat[1];
                let mut off = 32usize;
                while off + 32 <= 2048 {
                    let e = &cat[off..off + 32];
                    if e[0] == 0x90 || e[0] == 0x91 {
                        // Section Header Entry
                        cur_platform = e[1];
                        off += 32;
                        continue;
                    }
                    if e[0] == 0x88 && cur_platform == 0xEF {
                        let sector_count_512 = u16::from_le_bytes([e[6], e[7]]) as u64;
                        let load_rba = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as u64;
                        let byte_off = load_rba * 2048;
                        if byte_off < iso_size {
                            let fat_sz = unsafe { probe_fat_image_size(iso_file, byte_off, iso_size) };
                            let size = fat_sz
                                .or_else(|| {
                                    if sector_count_512 > 1 {
                                        Some(sector_count_512 * 512)
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or((iso_size - byte_off).min(4 * 1024 * 1024));
                            return Some((byte_off, size.min(iso_size - byte_off)));
                        }
                    }
                    if e[0] == 0x00 {
                        break;
                    }
                    off += 32;
                }
            }
        }
    }

    // 2. Check Hybrid MBR at offset 0 for partition type 0xEF
    let mut mbr = [0u8; 512];
    if iso_size >= 512
        && unsafe { read_file_exact(iso_file, 0, mbr.as_mut_ptr(), 512) } == EFI_SUCCESS
        && mbr[510] == 0x55
        && mbr[511] == 0xAA
    {
        for i in 0..4 {
            let p = &mbr[446 + i * 16..446 + (i + 1) * 16];
            if p[4] == 0xEF {
                let start_lba = u32::from_le_bytes([p[8], p[9], p[10], p[11]]) as u64;
                let sectors = u32::from_le_bytes([p[12], p[13], p[14], p[15]]) as u64;
                if start_lba > 0 && sectors > 0 {
                    let byte_off = start_lba * 512;
                    let byte_len = sectors * 512;
                    if byte_off + byte_len <= iso_size {
                        return Some((byte_off, byte_len));
                    }
                }
            }
        }
    }

    // 3. Check Hybrid GPT (512-byte LBA 1 or 2048-byte LBA 1) for EFI System Partition GUID
    for sec_sz in [512u64, 2048u64] {
        if iso_size < sec_sz * 3 {
            continue;
        }
        let mut hdr = [0u8; 92];
        if unsafe { read_file_exact(iso_file, sec_sz, hdr.as_mut_ptr(), 92) } != EFI_SUCCESS
            || &hdr[0..8] != b"EFI PART"
        {
            continue;
        }
        let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
        let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()).min(32);
        let entry_sz = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as u64;
        if entry_sz < 128 {
            continue;
        }
        let mut ent = [0u8; 128];
        for i in 0..num_entries as u64 {
            let pos = entries_lba * sec_sz + i * entry_sz;
            if pos + 128 > iso_size {
                break;
            }
            if unsafe { read_file_exact(iso_file, pos, ent.as_mut_ptr(), 128) } != EFI_SUCCESS {
                break;
            }
            if ent[0..16] == GPT_ESP_GUID_BYTES {
                let first_lba = u64::from_le_bytes(ent[32..40].try_into().unwrap());
                let last_lba = u64::from_le_bytes(ent[40..48].try_into().unwrap());
                if last_lba >= first_lba {
                    let byte_off = first_lba * sec_sz;
                    let byte_len = (last_lba - first_lba + 1) * sec_sz;
                    if byte_off + byte_len <= iso_size {
                        return Some((byte_off, byte_len));
                    }
                }
            }
        }
    }

    None
}

unsafe fn probe_fat_image_size(
    iso_file: *mut FileProtocol,
    byte_off: u64,
    iso_size: u64,
) -> Option<u64> {
    if byte_off + 512 > iso_size {
        return None;
    }
    let mut bpb = [0u8; 512];
    if unsafe { read_file_exact(iso_file, byte_off, bpb.as_mut_ptr(), 512) } != EFI_SUCCESS {
        return None;
    }
    let bps = u16::from_le_bytes([bpb[11], bpb[12]]) as u64;
    if !(bps == 512 || bps == 1024 || bps == 2048 || bps == 4096) {
        return None;
    }
    let tot16 = u16::from_le_bytes([bpb[19], bpb[20]]) as u64;
    let tot32 = u32::from_le_bytes([bpb[32], bpb[33], bpb[34], bpb[35]]) as u64;
    let total_sectors = if tot16 != 0 { tot16 } else { tot32 };
    if total_sectors == 0 {
        return None;
    }
    Some(total_sectors * bps)
}

unsafe fn read_file_exact(
    file: *mut FileProtocol,
    offset: u64,
    dst: *mut u8,
    len: usize,
) -> Status {
    let st = unsafe { ((*file).set_position)(file, offset) };
    if st != EFI_SUCCESS {
        return st;
    }
    let mut done = 0usize;
    while done < len {
        let mut chunk = len - done;
        let rst = unsafe { ((*file).read)(file, &mut chunk, dst.add(done) as *mut c_void) };
        if rst != EFI_SUCCESS {
            return rst;
        }
        if chunk == 0 {
            return EFI_BUFFER_TOO_SMALL;
        }
        done += chunk;
    }
    EFI_SUCCESS
}

fn ends_with_iso(name: &[u16]) -> bool {
    if name.len() < 5 {
        return false;
    }
    let tail = &name[name.len() - 4..];
    tail[0] == b'.' as u16
        && (tail[1] == b'i' as u16 || tail[1] == b'I' as u16)
        && (tail[2] == b's' as u16 || tail[2] == b'S' as u16)
        && (tail[3] == b'o' as u16 || tail[3] == b'O' as u16)
}

unsafe fn log_u64(con_out: *mut SimpleTextOutputProtocol, mut val: u64) {
    let mut digits = [0u8; 24];
    let mut i = 0usize;
    if val == 0 {
        digits[0] = b'0';
        i = 1;
    } else {
        while val > 0 && i < digits.len() {
            digits[i] = b'0' + (val % 10) as u8;
            val /= 10;
            i += 1;
        }
        digits[..i].reverse();
    }
    if let Ok(s) = core::str::from_utf8(&digits[..i]) {
        unsafe { log_ascii(con_out, s) };
    }
}
