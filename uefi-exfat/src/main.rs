#![no_std]
#![no_main]

use core::ffi::c_void;
use core::mem::size_of;
use core::panic::PanicInfo;
use core::ptr;
use core::slice;

#[cfg(feature = "multiboot")]
mod multiboot;

// ============================================================================
// UEFI 2.10 Minimal C ABI Types & Constants (x86_64 efiapi, zero dependencies)
// ============================================================================

type Status = usize;
type Handle = *mut c_void;
type Boolean = u8;

const EFI_SUCCESS: Status = 0;
const EFI_ERR_BIT: Status = 1usize << 63;
const EFI_LOAD_ERROR: Status = EFI_ERR_BIT | 1;
const EFI_INVALID_PARAMETER: Status = EFI_ERR_BIT | 2;
const EFI_UNSUPPORTED: Status = EFI_ERR_BIT | 3;
const EFI_BUFFER_TOO_SMALL: Status = EFI_ERR_BIT | 5;
const EFI_DEVICE_ERROR: Status = EFI_ERR_BIT | 7;
const EFI_WRITE_PROTECTED: Status = EFI_ERR_BIT | 8;
const EFI_OUT_OF_RESOURCES: Status = EFI_ERR_BIT | 9;
const EFI_NOT_FOUND: Status = EFI_ERR_BIT | 14;
const EFI_WARN_DELETE_FAILURE: Status = 2;

const EFI_BOOT_SERVICES_DATA: u32 = 4;
const EFI_NATIVE_INTERFACE: u32 = 0;
const BY_PROTOCOL: u32 = 2;

const EFI_FILE_MODE_READ: u64 = 0x0000_0000_0000_0001;
const EFI_FILE_DIRECTORY: u64 = 0x0000_0000_0000_0010;
const EFI_FILE_ARCHIVE: u64 = 0x0000_0000_0000_0020;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const LOADED_IMAGE_PROTOCOL_GUID: Guid = Guid {
    data1: 0x5B1B_31A1,
    data2: 0x9562,
    data3: 0x11D2,
    data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const DEVICE_PATH_PROTOCOL_GUID: Guid = Guid {
    data1: 0x0957_6E91,
    data2: 0x6D3F,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const BLOCK_IO_PROTOCOL_GUID: Guid = Guid {
    data1: 0x964E_5B21,
    data2: 0x6459,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: Guid = Guid {
    data1: 0x964E_5B22,
    data2: 0x6459,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const EFI_FILE_INFO_ID: Guid = Guid {
    data1: 0x0957_6E92,
    data2: 0x6D3F,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const EFI_FILE_SYSTEM_INFO_ID: Guid = Guid {
    data1: 0x0957_6E93,
    data2: 0x6D3F,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const EFI_FILE_SYSTEM_VOLUME_LABEL_ID: Guid = Guid {
    data1: 0xDB47_D7D3,
    data2: 0xFE81,
    data3: 0x11D3,
    data4: [0x9A, 0x35, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
};

#[repr(C)]
struct TableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct InputKey {
    pub scan_code: u16,
    pub unicode_char: u16,
}

#[repr(C)]
pub(crate) struct SimpleTextInputProtocol {
    pub reset: extern "efiapi" fn(*mut Self, Boolean) -> Status,
    pub read_key_stroke: extern "efiapi" fn(*mut Self, *mut InputKey) -> Status,
    pub wait_for_key: *mut c_void,
}

#[repr(C)]
pub(crate) struct SimpleTextOutputProtocol {
    pub reset: extern "efiapi" fn(*mut Self, Boolean) -> Status,
    pub output_string: extern "efiapi" fn(*mut Self, *const u16) -> Status,
    pub _test_string: *const c_void,
    pub _query_mode: *const c_void,
    pub _set_mode: *const c_void,
    pub set_attribute: extern "efiapi" fn(*mut Self, usize) -> Status,
    pub clear_screen: extern "efiapi" fn(*mut Self) -> Status,
}

#[repr(C)]
pub(crate) struct SystemTable {
    hdr: TableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: Handle,
    pub con_in: *mut SimpleTextInputProtocol,
    console_out_handle: Handle,
    pub con_out: *mut SimpleTextOutputProtocol,
    standard_error_handle: Handle,
    std_err: *mut SimpleTextOutputProtocol,
    runtime_services: *mut c_void,
    pub boot_services: *mut BootServices,
}

#[repr(C)]
struct BootServices {
    hdr: TableHeader,
    // Task Priority Services (0..2)
    _raise_tpl: *const c_void,
    _restore_tpl: *const c_void,
    // Memory Services (2..7)
    _allocate_pages: *const c_void,
    _free_pages: *const c_void,
    _get_memory_map: *const c_void,
    allocate_pool: extern "efiapi" fn(u32, usize, *mut *mut c_void) -> Status,
    free_pool: extern "efiapi" fn(*mut c_void) -> Status,
    // Event & Timer Services (7..13)
    _create_event: *const c_void,
    _set_timer: *const c_void,
    _wait_for_event: *const c_void,
    _signal_event: *const c_void,
    _close_event: *const c_void,
    _check_event: *const c_void,
    // Protocol Handler Services (13..22)
    install_protocol_interface:
        extern "efiapi" fn(*mut Handle, *const Guid, u32, *mut c_void) -> Status,
    _reinstall_protocol_interface: *const c_void,
    _uninstall_protocol_interface: *const c_void,
    handle_protocol: extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    _reserved: *const c_void,
    _register_protocol_notify: *const c_void,
    _locate_handle: *const c_void,
    _locate_device_path: *const c_void,
    _install_configuration_table: *const c_void,
    // Image Services (22..27)
    load_image: extern "efiapi" fn(
        Boolean,
        Handle,
        *const DevicePathProtocol,
        *const c_void,
        usize,
        *mut Handle,
    ) -> Status,
    start_image: extern "efiapi" fn(Handle, *mut usize, *mut *mut u16) -> Status,
    _exit: *const c_void,
    _unload_image: *const c_void,
    _exit_boot_services: *const c_void,
    // Misc Services (27..30)
    _get_next_monotonic_count: *const c_void,
    pub stall: extern "efiapi" fn(usize) -> Status,
    _set_watchdog_timer: *const c_void,
    // DriverSupport Services (30..32)
    pub connect_controller: extern "efiapi" fn(
        Handle,
        *const Handle,
        *const DevicePathProtocol,
        Boolean,
    ) -> Status,
    _disconnect_controller: *const c_void,
    // Open and Close Protocol Services (32..35)
    _open_protocol: *const c_void,
    _close_protocol: *const c_void,
    _open_protocol_information: *const c_void,
    // Library Services (35..40)
    _protocols_per_handle: *const c_void,
    locate_handle_buffer:
        extern "efiapi" fn(u32, *const Guid, *const c_void, *mut usize, *mut *mut Handle) -> Status,
}

#[repr(C)]
struct LoadedImageProtocol {
    revision: u32,
    parent_handle: Handle,
    system_table: *mut SystemTable,
    device_handle: Handle,
    file_path: *const DevicePathProtocol,
}

#[repr(C)]
struct DevicePathProtocol {
    dp_type: u8,
    sub_type: u8,
    length: [u8; 2],
}

#[repr(C)]
struct BlockIoMedia {
    media_id: u32,
    removable_media: Boolean,
    media_present: Boolean,
    logical_partition: Boolean,
    read_only: Boolean,
    write_caching: Boolean,
    block_size: u32,
    io_align: u32,
    last_block: u64,
}

#[repr(C)]
pub(crate) struct BlockIoProtocol {
    pub revision: u64,
    pub media: *const BlockIoMedia,
    pub reset: extern "efiapi" fn(*mut Self, Boolean) -> Status,
    pub read_blocks: extern "efiapi" fn(*mut Self, u32, u64, usize, *mut c_void) -> Status,
    pub write_blocks: extern "efiapi" fn(*mut Self, u32, u64, usize, *const c_void) -> Status,
    pub flush_blocks: extern "efiapi" fn(*mut Self) -> Status,
}

#[repr(C)]
struct SimpleFileSystemProtocol {
    revision: u64,
    open_volume: extern "efiapi" fn(*mut Self, *mut *mut FileProtocol) -> Status,
}

#[repr(C)]
struct FileProtocol {
    revision: u64,
    open: extern "efiapi" fn(*mut Self, *mut *mut Self, *const u16, u64, u64) -> Status,
    close: extern "efiapi" fn(*mut Self) -> Status,
    delete: extern "efiapi" fn(*mut Self) -> Status,
    read: extern "efiapi" fn(*mut Self, *mut usize, *mut c_void) -> Status,
    write: extern "efiapi" fn(*mut Self, *mut usize, *const c_void) -> Status,
    get_position: extern "efiapi" fn(*mut Self, *mut u64) -> Status,
    set_position: extern "efiapi" fn(*mut Self, u64) -> Status,
    get_info: extern "efiapi" fn(*mut Self, *const Guid, *mut usize, *mut c_void) -> Status,
    set_info: extern "efiapi" fn(*mut Self, *const Guid, usize, *const c_void) -> Status,
    flush: extern "efiapi" fn(*mut Self) -> Status,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct EfiTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    pad1: u8,
    nanosecond: u32,
    time_zone: i16,
    daylight: u8,
    pad2: u8,
}

#[repr(C)]
struct EfiFileInfoHeader {
    size: u64,
    file_size: u64,
    physical_size: u64,
    create_time: EfiTime,
    last_access_time: EfiTime,
    modification_time: EfiTime,
    attribute: u64,
}

#[repr(C)]
struct EfiFileSystemInfoHeader {
    size: u64,
    read_only: Boolean,
    _pad: [u8; 7],
    volume_size: u64,
    free_space: u64,
    block_size: u32,
}

// ============================================================================
// Allocation & Logging Helpers
// ============================================================================

unsafe fn alloc_zeroed(bs: *mut BootServices, size: usize) -> *mut u8 {
    let mut ptr_out: *mut c_void = ptr::null_mut();
    let st = unsafe { ((*bs).allocate_pool)(EFI_BOOT_SERVICES_DATA, size.max(1), &mut ptr_out) };
    if st != EFI_SUCCESS || ptr_out.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        ptr::write_bytes(ptr_out as *mut u8, 0, size);
    }
    ptr_out as *mut u8
}

unsafe fn free_mem(bs: *mut BootServices, p: *mut c_void) {
    if !p.is_null() {
        let _ = unsafe { ((*bs).free_pool)(p) };
    }
}

unsafe fn log_ascii(con_out: *mut SimpleTextOutputProtocol, msg: &str) {
    if con_out.is_null() {
        return;
    }
    let mut buf = [0u16; 192];
    let mut n = 0usize;
    for b in msg.bytes() {
        if n + 2 >= buf.len() {
            break;
        }
        buf[n] = b as u16;
        n += 1;
    }
    buf[n] = 0;
    let _ = unsafe { ((*con_out).output_string)(con_out, buf.as_ptr()) };
}

// ============================================================================
// Device Path Helpers
// ============================================================================

/// Returns byte length of `dp` excluding the 4-byte End-of-Hardware-Device-Path node.
unsafe fn dp_body_len(dp: *const DevicePathProtocol) -> usize {
    let mut off = 0usize;
    let base = dp as *const u8;
    loop {
        let node = unsafe { &*(base.add(off) as *const DevicePathProtocol) };
        let node_len = u16::from_le_bytes(node.length) as usize;
        if node_len < 4 || off > 4096 {
            return off;
        }
        if node.dp_type == 0x7F && node.sub_type == 0xFF {
            return off;
        }
        off += node_len;
    }
}

/// Returns byte length of the parent disk prefix (all nodes before the final MEDIA_HARDDRIVE_DP).
unsafe fn dp_parent_disk_prefix_len(dp: *const DevicePathProtocol) -> Option<usize> {
    let mut off = 0usize;
    let base = dp as *const u8;
    let mut last_hd_off: Option<usize> = None;
    loop {
        let node = unsafe { &*(base.add(off) as *const DevicePathProtocol) };
        let node_len = u16::from_le_bytes(node.length) as usize;
        if node_len < 4 || off > 4096 {
            return None;
        }
        if node.dp_type == 0x7F && node.sub_type == 0xFF {
            return last_hd_off;
        }
        if node.dp_type == 0x04 && node.sub_type == 0x01 {
            last_hd_off = Some(off);
        }
        off += node_len;
    }
}

unsafe fn dp_same_parent_disk(a: *const DevicePathProtocol, b: *const DevicePathProtocol) -> bool {
    let (Some(la), Some(lb)) = (
        unsafe { dp_parent_disk_prefix_len(a) },
        unsafe { dp_parent_disk_prefix_len(b) },
    ) else {
        return false;
    };
    if la != lb || la == 0 {
        return false;
    }
    let sa = unsafe { slice::from_raw_parts(a as *const u8, la) };
    let sb = unsafe { slice::from_raw_parts(b as *const u8, lb) };
    sa == sb
}

/// Appends a `MEDIA_FILEPATH_DP` (`path_utf16`, NUL-terminated) and `END_ENTIRE` node to `base_dp`.
unsafe fn build_file_device_path(
    bs: *mut BootServices,
    base_dp: *const DevicePathProtocol,
    path_utf16: &[u16],
) -> *mut DevicePathProtocol {
    let base_len = unsafe { dp_body_len(base_dp) };
    let fp_node_len = 4 + path_utf16.len() * 2;
    let total = base_len + fp_node_len + 4;
    let buf = unsafe { alloc_zeroed(bs, total) };
    if buf.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        ptr::copy_nonoverlapping(base_dp as *const u8, buf, base_len);
        // MEDIA_FILEPATH_DP (type=4, subtype=4)
        let fp = buf.add(base_len);
        *fp = 0x04;
        *fp.add(1) = 0x04;
        let len_le = (fp_node_len as u16).to_le_bytes();
        *fp.add(2) = len_le[0];
        *fp.add(3) = len_le[1];
        for (i, &u) in path_utf16.iter().enumerate() {
            let le = u.to_le_bytes();
            *fp.add(4 + i * 2) = le[0];
            *fp.add(4 + i * 2 + 1) = le[1];
        }
        // END_ENTIRE_DEVICE_PATH (type=0x7F, subtype=0xFF, len=4)
        let end = buf.add(base_len + fp_node_len);
        *end = 0x7F;
        *end.add(1) = 0xFF;
        *end.add(2) = 4;
        *end.add(3) = 0;
    }
    buf as *mut DevicePathProtocol
}

// ============================================================================
// Pure-Rust Read-Only exFAT EFI_SIMPLE_FILE_SYSTEM_PROTOCOL Driver
// ============================================================================

#[repr(C)]
struct ExFatVolume {
    /// MUST be the first field so `*mut SimpleFileSystemProtocol` casts to `*mut ExFatVolume`.
    sfs: SimpleFileSystemProtocol,
    bs: *mut BootServices,
    block_io: *mut BlockIoProtocol,
    media_id: u32,
    block_size: u32,
    sector_size: u32,
    sectors_per_cluster: u32,
    cluster_size: u32,
    volume_length_sectors: u64,
    fat_offset_bytes: u64,
    heap_offset_bytes: u64,
    cluster_count: u32,
    root_first_cluster: u32,
    /// Single-sector FAT cache so sequential reads of large files (boot.wim) are O(1) per cluster.
    fat_cache_lba: u64,
    fat_cache_valid: bool,
    fat_cache_buf: *mut u8,
    /// Single-cluster scratch buffer for unaligned/directory reads.
    cluster_buf: *mut u8,
}

#[derive(Clone, Copy)]
struct ExFatNodeMeta {
    is_dir: bool,
    no_fat_chain: bool,
    first_cluster: u32,
    data_length: u64,
    name_len: usize,
    name: [u16; 256],
}

impl ExFatNodeMeta {
    fn root(first_cluster: u32) -> Self {
        let mut name = [0u16; 256];
        name[0] = b'\\' as u16;
        Self {
            is_dir: true,
            no_fat_chain: false,
            first_cluster,
            data_length: 0,
            name_len: 1,
            name,
        }
    }
}

#[repr(C)]
struct ExFatFileHandle {
    /// MUST be the first field so `*mut FileProtocol` casts to `*mut ExFatFileHandle`.
    proto: FileProtocol,
    vol: *mut ExFatVolume,
    meta: ExFatNodeMeta,
    position: u64,
    /// Cached cluster walk cursor for O(1) sequential file reading.
    cur_cluster_idx: u32,
    cur_cluster: u32,
    /// Byte offset inside directory stream when enumerating via `Read()` on a directory handle.
    dir_iter_offset: u64,
}

impl ExFatVolume {
    unsafe fn read_bytes(&mut self, byte_offset: u64, dst: &mut [u8]) -> Status {
        if dst.is_empty() {
            return EFI_SUCCESS;
        }
        let bsz = self.block_size as u64;
        let mut remaining = dst.len();
        let mut cur_off = byte_offset;
        let mut dst_pos = 0usize;

        while remaining > 0 {
            let lba = cur_off / bsz;
            let in_block = (cur_off % bsz) as usize;

            // Fast path: block-aligned multi-block direct read into caller buffer
            if in_block == 0 && remaining >= self.block_size as usize {
                let whole_blocks = remaining / self.block_size as usize;
                // Cap single BlockIo request at 1 MiB to stay friendly with USB UEFI stacks
                let max_blocks = (1024 * 1024 / self.block_size as usize).max(1);
                let take_blocks = whole_blocks.min(max_blocks);
                let take_bytes = take_blocks * self.block_size as usize;
                let st = unsafe {
                    ((*self.block_io).read_blocks)(
                        self.block_io,
                        self.media_id,
                        lba,
                        take_bytes,
                        dst.as_mut_ptr().add(dst_pos) as *mut c_void,
                    )
                };
                if st != EFI_SUCCESS {
                    return st;
                }
                cur_off += take_bytes as u64;
                dst_pos += take_bytes;
                remaining -= take_bytes;
            } else {
                // Unaligned head or tail: read 1 block into `cluster_buf`
                let st = unsafe {
                    ((*self.block_io).read_blocks)(
                        self.block_io,
                        self.media_id,
                        lba,
                        self.block_size as usize,
                        self.cluster_buf as *mut c_void,
                    )
                };
                if st != EFI_SUCCESS {
                    return st;
                }
                let avail = (self.block_size as usize) - in_block;
                let take = avail.min(remaining);
                unsafe {
                    ptr::copy_nonoverlapping(
                        self.cluster_buf.add(in_block),
                        dst.as_mut_ptr().add(dst_pos),
                        take,
                    );
                }
                cur_off += take as u64;
                dst_pos += take;
                remaining -= take;
            }
        }
        EFI_SUCCESS
    }

    unsafe fn next_cluster(&mut self, cluster: u32) -> Option<u32> {
        if cluster < 2 || cluster >= self.cluster_count + 2 {
            return None;
        }
        let fat_byte = self.fat_offset_bytes + (cluster as u64) * 4;
        let bsz = self.block_size as u64;
        let lba = fat_byte / bsz;
        let off = (fat_byte % bsz) as usize;

        if !self.fat_cache_valid || self.fat_cache_lba != lba {
            let st = unsafe {
                ((*self.block_io).read_blocks)(
                    self.block_io,
                    self.media_id,
                    lba,
                    self.block_size as usize,
                    self.fat_cache_buf as *mut c_void,
                )
            };
            if st != EFI_SUCCESS {
                return None;
            }
            self.fat_cache_lba = lba;
            self.fat_cache_valid = true;
        }

        let raw = unsafe {
            let p = self.fat_cache_buf.add(off);
            u32::from_le_bytes([*p, *p.add(1), *p.add(2), *p.add(3)])
        };
        if !(2..0xFFFF_FFF8).contains(&raw) || raw >= self.cluster_count + 2 {
            None
        } else {
            Some(raw)
        }
    }

    #[inline]
    fn cluster_byte_offset(&self, cluster: u32) -> u64 {
        self.heap_offset_bytes + (cluster as u64 - 2) * (self.cluster_size as u64)
    }

    /// Reads the `idx`-th cluster of a file/dir starting at `first_cluster` (or walks from cache).
    unsafe fn cluster_at(
        &mut self,
        first_cluster: u32,
        no_fat_chain: bool,
        cached_idx: &mut u32,
        cached_cl: &mut u32,
        target_idx: u32,
    ) -> Option<u32> {
        if first_cluster < 2 {
            return None;
        }
        if no_fat_chain {
            let c = first_cluster.checked_add(target_idx)?;
            if c < self.cluster_count + 2 {
                *cached_idx = target_idx;
                *cached_cl = c;
                return Some(c);
            }
            return None;
        }
        let (mut idx, mut cl) = if *cached_cl >= 2 && target_idx >= *cached_idx {
            (*cached_idx, *cached_cl)
        } else {
            (0, first_cluster)
        };
        while idx < target_idx {
            cl = unsafe { self.next_cluster(cl)? };
            idx += 1;
        }
        *cached_idx = idx;
        *cached_cl = cl;
        Some(cl)
    }

    /// Reads 32 bytes at directory stream byte offset `dir_off` (returns `false` at end of chain).
    unsafe fn read_dir_entry32(
        &mut self,
        dir_first_cluster: u32,
        dir_no_fat_chain: bool,
        dir_len: u64,
        dir_off: u64,
        out32: &mut [u8; 32],
    ) -> bool {
        if dir_len > 0 && dir_off + 32 > dir_len {
            return false;
        }
        let csz = self.cluster_size as u64;
        let c_idx = (dir_off / csz) as u32;
        let in_c = dir_off % csz;
        let mut dummy_idx = 0u32;
        let mut dummy_cl = dir_first_cluster;
        let Some(cl) = (unsafe {
            self.cluster_at(
                dir_first_cluster,
                dir_no_fat_chain,
                &mut dummy_idx,
                &mut dummy_cl,
                c_idx,
            )
        }) else {
            return false;
        };
        let abs = self.cluster_byte_offset(cl) + in_c;
        unsafe { self.read_bytes(abs, out32) == EFI_SUCCESS }
    }

    /// Parses the next File/Directory entry set starting at or after `*dir_off`, advancing `*dir_off`.
    unsafe fn next_dir_child(
        &mut self,
        dir_first_cluster: u32,
        dir_no_fat_chain: bool,
        dir_len: u64,
        dir_off: &mut u64,
    ) -> Option<ExFatNodeMeta> {
        let mut e = [0u8; 32];
        loop {
            if !unsafe {
                self.read_dir_entry32(dir_first_cluster, dir_no_fat_chain, dir_len, *dir_off, &mut e)
            } {
                return None;
            }
            let etype = e[0];
            if etype == 0x00 {
                return None;
            }
            if etype != 0x85 {
                *dir_off += 32;
                continue;
            }

            let secondary_count = e[1] as usize;
            let attrs = u16::from_le_bytes([e[4], e[5]]);
            let base_off = *dir_off;
            *dir_off += ((1 + secondary_count) as u64) * 32;
            if secondary_count < 2 {
                continue;
            }

            let mut stream = [0u8; 32];
            if !unsafe {
                self.read_dir_entry32(
                    dir_first_cluster,
                    dir_no_fat_chain,
                    dir_len,
                    base_off + 32,
                    &mut stream,
                )
            } || stream[0] != 0xC0
            {
                continue;
            }

            let flags = stream[1];
            let name_len = (stream[3] as usize).min(255);
            let first_cl = u32::from_le_bytes([stream[20], stream[21], stream[22], stream[23]]);
            let data_len = u64::from_le_bytes([
                stream[24], stream[25], stream[26], stream[27], stream[28], stream[29], stream[30],
                stream[31],
            ]);

            let mut name = [0u16; 256];
            let mut got = 0usize;
            for s in 1..secondary_count {
                let mut ne = [0u8; 32];
                if !unsafe {
                    self.read_dir_entry32(
                        dir_first_cluster,
                        dir_no_fat_chain,
                        dir_len,
                        base_off + ((1 + s) as u64) * 32,
                        &mut ne,
                    )
                } || ne[0] != 0xC1
                {
                    break;
                }
                for j in 0..15 {
                    if got >= name_len {
                        break;
                    }
                    name[got] = u16::from_le_bytes([ne[2 + j * 2], ne[3 + j * 2]]);
                    got += 1;
                }
            }

            return Some(ExFatNodeMeta {
                is_dir: (attrs & 0x0010) != 0,
                no_fat_chain: (flags & 0x02) != 0,
                first_cluster: first_cl,
                data_length: data_len,
                name_len: got,
                name,
            });
        }
    }

    unsafe fn find_child(
        &mut self,
        dir: &ExFatNodeMeta,
        want: &[u16],
    ) -> Option<ExFatNodeMeta> {
        let mut off = 0u64;
        while let Some(child) = unsafe {
            self.next_dir_child(dir.first_cluster, dir.no_fat_chain, dir.data_length, &mut off)
        } {
            if utf16_eq_ascii_ignore_case(&child.name[..child.name_len], want) {
                return Some(child);
            }
        }
        None
    }
}

#[inline]
fn to_ascii_upper_u16(c: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&c) {
        c - 32
    } else {
        c
    }
}

fn utf16_eq_ascii_ignore_case(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if to_ascii_upper_u16(a[i]) != to_ascii_upper_u16(b[i]) {
            return false;
        }
    }
    true
}

unsafe fn alloc_file_handle(vol: *mut ExFatVolume, meta: ExFatNodeMeta) -> *mut FileProtocol {
    let bs = unsafe { (*vol).bs };
    let mem = unsafe { alloc_zeroed(bs, size_of::<ExFatFileHandle>()) } as *mut ExFatFileHandle;
    if mem.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        (*mem).proto = FileProtocol {
            revision: 0x0001_0000,
            open: file_open,
            close: file_close,
            delete: file_delete,
            read: file_read,
            write: file_write,
            get_position: file_get_position,
            set_position: file_set_position,
            get_info: file_get_info,
            set_info: file_set_info,
            flush: file_flush,
        };
        (*mem).vol = vol;
        (*mem).meta = meta;
        (*mem).position = 0;
        (*mem).cur_cluster_idx = 0;
        (*mem).cur_cluster = meta.first_cluster;
        (*mem).dir_iter_offset = 0;
    }
    mem as *mut FileProtocol
}

extern "efiapi" fn sfs_open_volume(
    this: *mut SimpleFileSystemProtocol,
    root: *mut *mut FileProtocol,
) -> Status {
    if this.is_null() || root.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    let vol = this as *mut ExFatVolume;
    let meta = ExFatNodeMeta::root(unsafe { (*vol).root_first_cluster });
    let fh = unsafe { alloc_file_handle(vol, meta) };
    if fh.is_null() {
        return EFI_OUT_OF_RESOURCES;
    }
    unsafe {
        *root = fh;
    }
    EFI_SUCCESS
}

extern "efiapi" fn file_open(
    this: *mut FileProtocol,
    new_handle: *mut *mut FileProtocol,
    file_name: *const u16,
    open_mode: u64,
    _attributes: u64,
) -> Status {
    if this.is_null() || new_handle.is_null() || file_name.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    if (open_mode & !EFI_FILE_MODE_READ) != 0 {
        return EFI_WRITE_PROTECTED;
    }

    let fh = unsafe { &*(this as *mut ExFatFileHandle) };
    let vol = unsafe { &mut *fh.vol };

    // Read NUL-terminated UTF-16 path (up to 512 code units)
    let mut path_len = 0usize;
    while path_len < 512 && unsafe { *file_name.add(path_len) } != 0 {
        path_len += 1;
    }
    let path = unsafe { slice::from_raw_parts(file_name, path_len) };

    let mut cur = if !path.is_empty() && (path[0] == b'\\' as u16 || path[0] == b'/' as u16) {
        ExFatNodeMeta::root(vol.root_first_cluster)
    } else {
        fh.meta
    };

    let mut i = 0usize;
    while i < path.len() {
        while i < path.len() && (path[i] == b'\\' as u16 || path[i] == b'/' as u16) {
            i += 1;
        }
        if i >= path.len() {
            break;
        }
        let start = i;
        while i < path.len() && path[i] != b'\\' as u16 && path[i] != b'/' as u16 {
            i += 1;
        }
        let comp = &path[start..i];
        if comp.len() == 1 && comp[0] == b'.' as u16 {
            continue;
        }
        if !cur.is_dir {
            return EFI_NOT_FOUND;
        }
        let Some(child) = (unsafe { vol.find_child(&cur, comp) }) else {
            return EFI_NOT_FOUND;
        };
        cur = child;
    }

    let out = unsafe { alloc_file_handle(fh.vol, cur) };
    if out.is_null() {
        return EFI_OUT_OF_RESOURCES;
    }
    unsafe {
        *new_handle = out;
    }
    EFI_SUCCESS
}

extern "efiapi" fn file_close(this: *mut FileProtocol) -> Status {
    if this.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    let fh = this as *mut ExFatFileHandle;
    let bs = unsafe { (*(*fh).vol).bs };
    unsafe { free_mem(bs, fh as *mut c_void) };
    EFI_SUCCESS
}

extern "efiapi" fn file_delete(this: *mut FileProtocol) -> Status {
    let _ = file_close(this);
    EFI_WARN_DELETE_FAILURE
}

fn fill_file_info(meta: &ExFatNodeMeta, cluster_size: u32, buf_size: &mut usize, buf: *mut c_void) -> Status {
    let hdr_size = size_of::<EfiFileInfoHeader>();
    let name_bytes = (meta.name_len + 1) * 2;
    let needed = hdr_size + name_bytes;
    if *buf_size < needed || buf.is_null() {
        *buf_size = needed;
        return EFI_BUFFER_TOO_SMALL;
    }
    let phys = if meta.data_length == 0 {
        0
    } else {
        let cs = cluster_size as u64;
        meta.data_length.div_ceil(cs) * cs
    };
    let info = EfiFileInfoHeader {
        size: needed as u64,
        file_size: meta.data_length,
        physical_size: phys,
        create_time: EfiTime {
            year: 2026,
            month: 1,
            day: 1,
            ..EfiTime::default()
        },
        last_access_time: EfiTime {
            year: 2026,
            month: 1,
            day: 1,
            ..EfiTime::default()
        },
        modification_time: EfiTime {
            year: 2026,
            month: 1,
            day: 1,
            ..EfiTime::default()
        },
        attribute: if meta.is_dir {
            EFI_FILE_DIRECTORY
        } else {
            EFI_FILE_ARCHIVE
        },
    };
    unsafe {
        ptr::write_unaligned(buf as *mut EfiFileInfoHeader, info);
        let name_dst = (buf as *mut u8).add(hdr_size) as *mut u16;
        for (i, &u) in meta.name.iter().enumerate().take(meta.name_len) {
            ptr::write_unaligned(name_dst.add(i), u);
        }
        ptr::write_unaligned(name_dst.add(meta.name_len), 0);
    }
    *buf_size = needed;
    EFI_SUCCESS
}

extern "efiapi" fn file_read(
    this: *mut FileProtocol,
    buffer_size: *mut usize,
    buffer: *mut c_void,
) -> Status {
    if this.is_null() || buffer_size.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    let fh = unsafe { &mut *(this as *mut ExFatFileHandle) };
    let vol = unsafe { &mut *fh.vol };

    // Directory enumeration via Read()
    if fh.meta.is_dir {
        let saved_off = fh.dir_iter_offset;
        let Some(child) = (unsafe {
            vol.next_dir_child(
                fh.meta.first_cluster,
                fh.meta.no_fat_chain,
                fh.meta.data_length,
                &mut fh.dir_iter_offset,
            )
        }) else {
            unsafe {
                *buffer_size = 0;
            }
            return EFI_SUCCESS;
        };
        let st = fill_file_info(&child, vol.cluster_size, unsafe { &mut *buffer_size }, buffer);
        if st == EFI_BUFFER_TOO_SMALL {
            fh.dir_iter_offset = saved_off; // Caller will retry with larger buffer
        }
        return st;
    }

    // Regular file read
    let req = unsafe { *buffer_size };
    if req == 0 || fh.position >= fh.meta.data_length || fh.meta.first_cluster < 2 {
        unsafe {
            *buffer_size = 0;
        }
        return EFI_SUCCESS;
    }
    if buffer.is_null() {
        return EFI_INVALID_PARAMETER;
    }

    let avail = fh.meta.data_length - fh.position;
    let to_read = (req as u64).min(avail) as usize;
    let dst = unsafe { slice::from_raw_parts_mut(buffer as *mut u8, to_read) };

    let csz = vol.cluster_size as u64;
    let mut done = 0usize;

    while done < to_read {
        let c_idx = (fh.position / csz) as u32;
        let in_c = (fh.position % csz) as usize;
        let Some(start_cl) = (unsafe {
            vol.cluster_at(
                fh.meta.first_cluster,
                fh.meta.no_fat_chain,
                &mut fh.cur_cluster_idx,
                &mut fh.cur_cluster,
                c_idx,
            )
        }) else {
            return EFI_DEVICE_ERROR;
        };

        // Coalesce contiguous clusters into a single fast BlockIo.ReadBlocks call!
        let mut run_clusters = 1usize;
        let max_needed_bytes = to_read - done;
        let max_run_clusters = ((in_c + max_needed_bytes).div_ceil(vol.cluster_size as usize)).min(32);
        let mut last_cl = start_cl;
        while run_clusters < max_run_clusters {
            let next_opt = if fh.meta.no_fat_chain {
                Some(last_cl + 1)
            } else {
                unsafe { vol.next_cluster(last_cl) }
            };
            if next_opt == Some(last_cl + 1) {
                last_cl += 1;
                run_clusters += 1;
                fh.cur_cluster_idx += 1;
                fh.cur_cluster = last_cl;
            } else {
                break;
            }
        }

        let run_avail = run_clusters * (vol.cluster_size as usize) - in_c;
        let take = run_avail.min(max_needed_bytes);
        let abs_off = vol.cluster_byte_offset(start_cl) + in_c as u64;
        let st = unsafe { vol.read_bytes(abs_off, &mut dst[done..done + take]) };
        if st != EFI_SUCCESS {
            return st;
        }
        done += take;
        fh.position += take as u64;
    }

    unsafe {
        *buffer_size = done;
    }
    EFI_SUCCESS
}

extern "efiapi" fn file_write(
    _this: *mut FileProtocol,
    _buffer_size: *mut usize,
    _buffer: *const c_void,
) -> Status {
    EFI_WRITE_PROTECTED
}

extern "efiapi" fn file_get_position(this: *mut FileProtocol, position: *mut u64) -> Status {
    if this.is_null() || position.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    let fh = unsafe { &*(this as *mut ExFatFileHandle) };
    if fh.meta.is_dir {
        return EFI_UNSUPPORTED;
    }
    unsafe {
        *position = fh.position;
    }
    EFI_SUCCESS
}

extern "efiapi" fn file_set_position(this: *mut FileProtocol, position: u64) -> Status {
    if this.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    let fh = unsafe { &mut *(this as *mut ExFatFileHandle) };
    if fh.meta.is_dir {
        if position != 0 {
            return EFI_UNSUPPORTED;
        }
        fh.dir_iter_offset = 0;
        return EFI_SUCCESS;
    }
    fh.position = if position == u64::MAX {
        fh.meta.data_length
    } else {
        position
    };
    EFI_SUCCESS
}

extern "efiapi" fn file_get_info(
    this: *mut FileProtocol,
    info_type: *const Guid,
    buffer_size: *mut usize,
    buffer: *mut c_void,
) -> Status {
    if this.is_null() || info_type.is_null() || buffer_size.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    let fh = unsafe { &*(this as *mut ExFatFileHandle) };
    let vol = unsafe { &*fh.vol };
    let guid = unsafe { *info_type };

    if guid == EFI_FILE_INFO_ID {
        return fill_file_info(&fh.meta, vol.cluster_size, unsafe { &mut *buffer_size }, buffer);
    }

    const VOL_LABEL: &[u16] = &[
        b'B' as u16, b'E' as u16, b'A' as u16, b'G' as u16, b'L' as u16, b'E' as u16, b'_' as u16,
        b'E' as u16, b'X' as u16, b'F' as u16, b'A' as u16, b'T' as u16, 0,
    ];

    if guid == EFI_FILE_SYSTEM_INFO_ID {
        // In UEFI C ABI, CHAR16 VolumeLabel[] starts at byte offset 36 (immediately after UINT32 BlockSize).
        const LABEL_OFFSET: usize = 36;
        let needed = LABEL_OFFSET + VOL_LABEL.len() * 2;
        if unsafe { *buffer_size } < needed || buffer.is_null() {
            unsafe {
                *buffer_size = needed;
            }
            return EFI_BUFFER_TOO_SMALL;
        }
        let info = EfiFileSystemInfoHeader {
            size: needed as u64,
            read_only: 1,
            _pad: [0; 7],
            volume_size: vol.volume_length_sectors * vol.sector_size as u64,
            free_space: 0,
            block_size: vol.cluster_size,
        };
        unsafe {
            ptr::copy_nonoverlapping(&info as *const _ as *const u8, buffer as *mut u8, LABEL_OFFSET);
            let lbl_dst = (buffer as *mut u8).add(LABEL_OFFSET) as *mut u16;
            for (i, &u) in VOL_LABEL.iter().enumerate() {
                ptr::write_unaligned(lbl_dst.add(i), u);
            }
            *buffer_size = needed;
        }
        return EFI_SUCCESS;
    }

    if guid == EFI_FILE_SYSTEM_VOLUME_LABEL_ID {
        let needed = VOL_LABEL.len() * 2;
        if unsafe { *buffer_size } < needed || buffer.is_null() {
            unsafe {
                *buffer_size = needed;
            }
            return EFI_BUFFER_TOO_SMALL;
        }
        unsafe {
            let lbl_dst = buffer as *mut u16;
            for (i, &u) in VOL_LABEL.iter().enumerate() {
                ptr::write_unaligned(lbl_dst.add(i), u);
            }
            *buffer_size = needed;
        }
        return EFI_SUCCESS;
    }

    EFI_UNSUPPORTED
}

extern "efiapi" fn file_set_info(
    _this: *mut FileProtocol,
    _info_type: *const Guid,
    _buffer_size: usize,
    _buffer: *const c_void,
) -> Status {
    EFI_WRITE_PROTECTED
}

extern "efiapi" fn file_flush(_this: *mut FileProtocol) -> Status {
    EFI_SUCCESS
}

// ============================================================================
// UEFI Entry Point: Find Sibling exFAT Partition -> Mount Driver -> Chainload
// ============================================================================

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main(image_handle: Handle, st: *mut SystemTable) -> Status {
    if st.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    let bs = unsafe { (*st).boot_services };
    let con_out = unsafe { (*st).con_out };

    unsafe {
        log_ascii(con_out, "[beagle] UEFI exFAT chainloader starting...\r\n");
    }

    // 1. Get our own LoadedImageProtocol to identify our ESP device handle
    let mut li_ptr: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).handle_protocol)(image_handle, &LOADED_IMAGE_PROTOCOL_GUID, &mut li_ptr)
    };
    if status != EFI_SUCCESS || li_ptr.is_null() {
        unsafe {
            log_ascii(con_out, "[beagle] Failed to query LoadedImageProtocol\r\n");
        }
        return status;
    }
    let esp_handle = unsafe { (*(li_ptr as *const LoadedImageProtocol)).device_handle };

    let mut esp_dp_ptr: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).handle_protocol)(esp_handle, &DEVICE_PATH_PROTOCOL_GUID, &mut esp_dp_ptr)
    };
    if status != EFI_SUCCESS || esp_dp_ptr.is_null() {
        unsafe {
            log_ascii(con_out, "[beagle] Failed to query ESP DevicePath\r\n");
        }
        return status;
    }
    let esp_dp = esp_dp_ptr as *const DevicePathProtocol;

    // 2. Enumerate BlockIo handles to locate the sibling exFAT partition on the same disk
    let mut handle_count: usize = 0;
    let mut handles: *mut Handle = ptr::null_mut();
    let status = unsafe {
        ((*bs).locate_handle_buffer)(
            BY_PROTOCOL,
            &BLOCK_IO_PROTOCOL_GUID,
            ptr::null(),
            &mut handle_count,
            &mut handles,
        )
    };
    if status != EFI_SUCCESS || handles.is_null() {
        unsafe {
            log_ascii(con_out, "[beagle] No BlockIo handles found\r\n");
        }
        return status;
    }

    let mut target_handle: Handle = ptr::null_mut();
    let mut target_bio: *mut BlockIoProtocol = ptr::null_mut();
    let mut target_dp: *const DevicePathProtocol = ptr::null();
    let mut vbr_copy = [0u8; 512];

    for idx in 0..handle_count {
        let h = unsafe { *handles.add(idx) };
        if h == esp_handle {
            continue;
        }
        let mut bio_ptr: *mut c_void = ptr::null_mut();
        if unsafe { ((*bs).handle_protocol)(h, &BLOCK_IO_PROTOCOL_GUID, &mut bio_ptr) }
            != EFI_SUCCESS
            || bio_ptr.is_null()
        {
            continue;
        }
        let bio = bio_ptr as *mut BlockIoProtocol;
        let media = unsafe { &*(*bio).media };
        if media.media_present == 0 || media.logical_partition == 0 || media.block_size < 512 {
            continue;
        }

        let mut dp_ptr: *mut c_void = ptr::null_mut();
        if unsafe { ((*bs).handle_protocol)(h, &DEVICE_PATH_PROTOCOL_GUID, &mut dp_ptr) }
            != EFI_SUCCESS
            || dp_ptr.is_null()
        {
            continue;
        }
        let dp = dp_ptr as *const DevicePathProtocol;
        if !unsafe { dp_same_parent_disk(esp_dp, dp) } {
            continue;
        }

        // Probe LBA 0 for exFAT OEM signature ("EXFAT   ")
        let bsz = media.block_size as usize;
        let probe = unsafe { alloc_zeroed(bs, bsz) };
        if probe.is_null() {
            continue;
        }
        let rd = unsafe {
            ((*bio).read_blocks)(bio, media.media_id, 0, bsz, probe as *mut c_void)
        };
        let is_exfat = rd == EFI_SUCCESS && unsafe {
            let s = slice::from_raw_parts(probe, 512);
            &s[3..11] == b"EXFAT   " && s[510] == 0x55 && s[511] == 0xAA
        };
        if is_exfat {
            unsafe {
                ptr::copy_nonoverlapping(probe, vbr_copy.as_mut_ptr(), 512);
                free_mem(bs, probe as *mut c_void);
            }
            target_handle = h;
            target_bio = bio;
            target_dp = dp;
            break;
        }
        unsafe { free_mem(bs, probe as *mut c_void) };
    }

    unsafe { free_mem(bs, handles as *mut c_void) };

    if target_handle.is_null() {
        unsafe {
            log_ascii(con_out, "[beagle] Sibling exFAT partition not found\r\n");
        }
        return EFI_NOT_FOUND;
    }

    // 3. Install EFI_SIMPLE_FILE_SYSTEM_PROTOCOL onto `target_handle` if firmware lacks native exFAT
    let mut existing_sfs: *mut c_void = ptr::null_mut();
    let has_sfs = unsafe {
        ((*bs).handle_protocol)(
            target_handle,
            &SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
            &mut existing_sfs,
        )
    } == EFI_SUCCESS;

    if !has_sfs {
        let sector_shift = vbr_copy[108];
        let spc_shift = vbr_copy[109];
        if !(9..=12).contains(&sector_shift) || (sector_shift as u32 + spc_shift as u32) > 25 {
            unsafe {
                log_ascii(con_out, "[beagle] Invalid exFAT boot parameters\r\n");
            }
            return EFI_LOAD_ERROR;
        }
        let sector_size = 1u32 << sector_shift;
        let sectors_per_cluster = 1u32 << spc_shift;
        let cluster_size = sector_size * sectors_per_cluster;
        let media = unsafe { &*(*target_bio).media };

        let vol_mem = unsafe { alloc_zeroed(bs, size_of::<ExFatVolume>()) } as *mut ExFatVolume;
        let fat_buf = unsafe { alloc_zeroed(bs, media.block_size as usize) };
        let cl_buf = unsafe { alloc_zeroed(bs, media.block_size as usize) };
        if vol_mem.is_null() || fat_buf.is_null() || cl_buf.is_null() {
            return EFI_OUT_OF_RESOURCES;
        }

        let vol_len_sec = u64::from_le_bytes(vbr_copy[72..80].try_into().unwrap());
        let fat_off_sec = u32::from_le_bytes(vbr_copy[80..84].try_into().unwrap()) as u64;
        let heap_off_sec = u32::from_le_bytes(vbr_copy[88..92].try_into().unwrap()) as u64;
        let cluster_count = u32::from_le_bytes(vbr_copy[92..96].try_into().unwrap());
        let root_first_cl = u32::from_le_bytes(vbr_copy[96..100].try_into().unwrap());

        unsafe {
            *vol_mem = ExFatVolume {
                sfs: SimpleFileSystemProtocol {
                    revision: 0x0001_0000,
                    open_volume: sfs_open_volume,
                },
                bs,
                block_io: target_bio,
                media_id: media.media_id,
                block_size: media.block_size,
                sector_size,
                sectors_per_cluster,
                cluster_size,
                volume_length_sectors: vol_len_sec,
                fat_offset_bytes: fat_off_sec * sector_size as u64,
                heap_offset_bytes: heap_off_sec * sector_size as u64,
                cluster_count,
                root_first_cluster: root_first_cl,
                fat_cache_lba: 0,
                fat_cache_valid: false,
                fat_cache_buf: fat_buf,
                cluster_buf: cl_buf,
            };
        }

        let inst_st = unsafe {
            ((*bs).install_protocol_interface)(
                &mut target_handle,
                &SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
                EFI_NATIVE_INTERFACE,
                vol_mem as *mut c_void,
            )
        };
        if inst_st != EFI_SUCCESS {
            unsafe {
                log_ascii(con_out, "[beagle] Failed to install exFAT SimpleFileSystem\r\n");
            }
            return inst_st;
        }
    }

    // 4. Chainload \EFI\BOOT\BOOTX64.EFI (x86_64) or \EFI\BOOT\BOOTAA64.EFI (aarch64) from exFAT!
    #[cfg(target_arch = "aarch64")]
    const BOOT_PATH_ASCII: &str = "\\EFI\\BOOT\\BOOTAA64.EFI";
    #[cfg(not(target_arch = "aarch64"))]
    const BOOT_PATH_ASCII: &str = "\\EFI\\BOOT\\BOOTX64.EFI";

    #[cfg(target_arch = "aarch64")]
    const BOOT_PATH: &[u16] = &[
        b'\\' as u16, b'E' as u16, b'F' as u16, b'I' as u16, b'\\' as u16, b'B' as u16,
        b'O' as u16, b'O' as u16, b'T' as u16, b'\\' as u16, b'B' as u16, b'O' as u16,
        b'O' as u16, b'T' as u16, b'A' as u16, b'A' as u16, b'6' as u16, b'4' as u16,
        b'.' as u16, b'E' as u16, b'F' as u16, b'I' as u16, 0,
    ];
    #[cfg(not(target_arch = "aarch64"))]
    const BOOT_PATH: &[u16] = &[
        b'\\' as u16, b'E' as u16, b'F' as u16, b'I' as u16, b'\\' as u16, b'B' as u16,
        b'O' as u16, b'O' as u16, b'T' as u16, b'\\' as u16, b'B' as u16, b'O' as u16,
        b'O' as u16, b'T' as u16, b'X' as u16, b'6' as u16, b'4' as u16, b'.' as u16,
        b'E' as u16, b'F' as u16, b'I' as u16, 0,
    ];

    #[cfg(feature = "multiboot")]
    {
        unsafe {
            multiboot::run_multiboot_menu(
                image_handle,
                st,
                bs,
                target_handle,
                target_dp,
                BOOT_PATH,
                BOOT_PATH_ASCII,
            )
        }
    }

    #[cfg(not(feature = "multiboot"))]
    {
        unsafe {
            log_ascii(con_out, "[beagle] Mounted exFAT volume; chainloading ");
            log_ascii(con_out, BOOT_PATH_ASCII);
            log_ascii(con_out, "\r\n");
        }

        let full_dp = unsafe { build_file_device_path(bs, target_dp, BOOT_PATH) };
        if full_dp.is_null() {
            return EFI_OUT_OF_RESOURCES;
        }

        let mut child_handle: Handle = ptr::null_mut();
        let load_st = unsafe {
            ((*bs).load_image)(
                0,
                image_handle,
                full_dp,
                ptr::null(),
                0,
                &mut child_handle,
            )
        };
        unsafe { free_mem(bs, full_dp as *mut c_void) };

        if load_st != EFI_SUCCESS {
            unsafe {
                log_ascii(
                    con_out,
                    "[beagle] LoadImage failed for \\EFI\\BOOT\\BOOTX64.EFI\r\n",
                );
            }
            return load_st;
        }

        unsafe { ((*bs).start_image)(child_handle, ptr::null_mut(), ptr::null_mut()) }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
