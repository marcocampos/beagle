#![cfg(target_os = "macos")]

use super::{BlockDevice, BusType, DeviceEvent, DeviceFilter, is_critical_mount};
use crate::progress::CancelToken;
use crate::{BeagleError, Result};
use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::PathBuf;
use std::ptr;
use std::time::{Duration, Instant};

// ============================================================================
// CoreFoundation, IOKit & DiskArbitration C ABI Bindings (zero external crates)
// ============================================================================

type CFAllocatorRef = *const c_void;
type CFTypeRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;
type CFBooleanRef = *const c_void;
type CFNumberRef = *const c_void;
type CFRunLoopRef = *mut c_void;
type CFRunLoopMode = CFStringRef;
type DASessionRef = *mut c_void;
type DADiskRef = *mut c_void;
type DADissenterRef = *const c_void;

type MachPort = u32;
type IoObject = u32;
type IoIterator = u32;
type KernReturn = i32;

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_NUMBER_SINT64_TYPE: isize = 4;
const K_DA_DISK_UNMOUNT_OPTION_WHOLE: u32 = 0x0000_0001;
const K_DA_DISK_UNMOUNT_OPTION_FORCE: u32 = 0x0008_0000;
const K_DA_DISK_EJECT_OPTION_DEFAULT: u32 = 0x0000_0000;
const KERN_SUCCESS: KernReturn = 0;

type DADiskUnmountCallback =
    extern "C" fn(disk: DADiskRef, dissenter: DADissenterRef, context: *mut c_void);
type DADiskEjectCallback =
    extern "C" fn(disk: DADiskRef, dissenter: DADissenterRef, context: *mut c_void);
type DADiskAppearedCallback = extern "C" fn(disk: DADiskRef, context: *mut c_void);
type DADiskDisappearedCallback = extern "C" fn(disk: DADiskRef, context: *mut c_void);

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFBooleanTrue: CFBooleanRef;
    static kCFRunLoopDefaultMode: CFRunLoopMode;

    fn CFRelease(cf: CFTypeRef);
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFStringCreateWithCString(
        alloc: CFAllocatorRef,
        c_str: *const c_char,
        encoding: u32,
    ) -> CFStringRef;
    fn CFStringGetLength(the_string: CFStringRef) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFBooleanGetValue(boolean: CFBooleanRef) -> u8;
    fn CFNumberGetValue(number: CFNumberRef, the_type: isize, value_ptr: *mut c_void) -> u8;
    fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: *const c_void) -> CFTypeRef;
    fn CFDictionarySetValue(
        the_dict: CFMutableDictionaryRef,
        key: *const c_void,
        value: *const c_void,
    );
    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopRunInMode(
        mode: CFRunLoopMode,
        seconds: f64,
        return_after_source_handled: u8,
    ) -> i32;
    fn CFRunLoopStop(rl: CFRunLoopRef);
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
    fn IOServiceGetMatchingServices(
        main_port: MachPort,
        matching: CFDictionaryRef,
        existing: *mut IoIterator,
    ) -> KernReturn;
    fn IOIteratorNext(iterator: IoIterator) -> IoObject;
    fn IOObjectRelease(object: IoObject) -> KernReturn;
    fn IOObjectConformsTo(object: IoObject, class_name: *const c_char) -> u32;
    fn IORegistryEntryGetParentEntry(
        entry: IoObject,
        plane: *const c_char,
        parent: *mut IoObject,
    ) -> KernReturn;
    fn IORegistryEntryCreateCFProperty(
        entry: IoObject,
        key: CFStringRef,
        allocator: CFAllocatorRef,
        options: u32,
    ) -> CFTypeRef;
}

#[link(name = "DiskArbitration", kind = "framework")]
unsafe extern "C" {
    fn DASessionCreate(allocator: CFAllocatorRef) -> DASessionRef;
    fn DADiskCreateFromIOMedia(
        allocator: CFAllocatorRef,
        session: DASessionRef,
        media: IoObject,
    ) -> DADiskRef;
    fn DADiskCreateFromBSDName(
        allocator: CFAllocatorRef,
        session: DASessionRef,
        name: *const c_char,
    ) -> DADiskRef;
    fn DADiskCopyDescription(disk: DADiskRef) -> CFDictionaryRef;
    fn DADiskGetBSDName(disk: DADiskRef) -> *const c_char;
    fn DADiskUnmount(
        disk: DADiskRef,
        options: u32,
        callback: Option<DADiskUnmountCallback>,
        context: *mut c_void,
    );
    fn DADiskEject(
        disk: DADiskRef,
        options: u32,
        callback: Option<DADiskEjectCallback>,
        context: *mut c_void,
    );
    fn DADissenterGetStatus(dissenter: DADissenterRef) -> i32;
    fn DASessionScheduleWithRunLoop(
        session: DASessionRef,
        run_loop: CFRunLoopRef,
        run_loop_mode: CFRunLoopMode,
    );
    fn DASessionUnscheduleFromRunLoop(
        session: DASessionRef,
        run_loop: CFRunLoopRef,
        run_loop_mode: CFRunLoopMode,
    );
    fn DARegisterDiskAppearedCallback(
        session: DASessionRef,
        match_dict: CFDictionaryRef,
        callback: DADiskAppearedCallback,
        context: *mut c_void,
    );
    fn DARegisterDiskDisappearedCallback(
        session: DASessionRef,
        match_dict: CFDictionaryRef,
        callback: DADiskDisappearedCallback,
        context: *mut c_void,
    );
    fn DAUnregisterCallback(session: DASessionRef, callback: *const c_void, context: *mut c_void);
}

// ============================================================================
// Safe RAII Wrappers
// ============================================================================

struct CfGuard(CFTypeRef);
impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `CfGuard` exclusively owns one CoreFoundation retain count on `self.0`.
            unsafe { CFRelease(self.0) };
        }
    }
}

struct IoGuard(IoObject);
impl Drop for IoGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `IoGuard` exclusively owns one IOKit reference to `self.0`.
            unsafe {
                IOObjectRelease(self.0);
            }
        }
    }
}

fn cf_str(s: &str) -> Option<CfGuard> {
    let cs = CString::new(s).ok()?;
    // SAFETY: `cs` is a valid NUL-terminated UTF-8 string; returns an owned CFStringRef or null.
    let ptr =
        unsafe { CFStringCreateWithCString(ptr::null(), cs.as_ptr(), K_CF_STRING_ENCODING_UTF8) };
    if ptr.is_null() {
        None
    } else {
        Some(CfGuard(ptr))
    }
}

fn cf_to_string(val: CFTypeRef) -> Option<String> {
    if val.is_null() {
        return None;
    }
    // SAFETY: `val` is a valid non-null CFTypeRef checked by `CFGetTypeID` before CFString calls.
    unsafe {
        if CFGetTypeID(val) != CFStringGetTypeID() {
            return None;
        }
        // Fast path: stack buffer handles nearly all BSD names, models, and volume names.
        let mut stack_buf = [0 as c_char; 512];
        if CFStringGetCString(
            val,
            stack_buf.as_mut_ptr(),
            stack_buf.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
        ) != 0
        {
            return Some(
                CStr::from_ptr(stack_buf.as_ptr())
                    .to_string_lossy()
                    .into_owned(),
            );
        }

        // Dynamic fallback for long CFStrings (>511 UTF-8 bytes) so nothing is silently dropped.
        let utf16_len = CFStringGetLength(val);
        if utf16_len <= 0 {
            return Some(String::new());
        }
        let max_bytes = CFStringGetMaximumSizeForEncoding(utf16_len, K_CF_STRING_ENCODING_UTF8);
        let alloc_len = usize::try_from(max_bytes).ok()?.checked_add(1)?;
        // Guard against absurd CFString allocations (1 MiB cap for device metadata strings).
        if alloc_len > 1024 * 1024 {
            return None;
        }
        let mut heap_buf = vec![0 as c_char; alloc_len];
        if CFStringGetCString(
            val,
            heap_buf.as_mut_ptr(),
            heap_buf.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
        ) == 0
        {
            return None;
        }
        Some(
            CStr::from_ptr(heap_buf.as_ptr())
                .to_string_lossy()
                .into_owned(),
        )
    }
}

fn cf_dict_string(dict: CFDictionaryRef, key: &str) -> Option<String> {
    let k = cf_str(key)?;
    // SAFETY: `dict` is a valid CFDictionaryRef and `k.0` is a valid CFStringRef.
    let val = unsafe { CFDictionaryGetValue(dict, k.0) };
    cf_to_string(val)
}

fn cf_dict_bool(dict: CFDictionaryRef, key: &str) -> Option<bool> {
    let k = cf_str(key)?;
    // SAFETY: `dict` is a valid CFDictionaryRef and `k.0` is a valid CFStringRef.
    let val = unsafe { CFDictionaryGetValue(dict, k.0) };
    if val.is_null() {
        return None;
    }
    // SAFETY: `val` is non-null and its CoreFoundation type ID is verified before `CFBooleanGetValue`.
    unsafe {
        if CFGetTypeID(val) != CFBooleanGetTypeID() {
            return None;
        }
        Some(CFBooleanGetValue(val) != 0)
    }
}

fn cf_dict_u64(dict: CFDictionaryRef, key: &str) -> Option<u64> {
    let k = cf_str(key)?;
    // SAFETY: `dict` is a valid CFDictionaryRef and `k.0` is a valid CFStringRef.
    let val = unsafe { CFDictionaryGetValue(dict, k.0) };
    if val.is_null() {
        return None;
    }
    // SAFETY: `val` is non-null, type-checked as CFNumber, and `out` is a valid `i64` out-param.
    unsafe {
        if CFGetTypeID(val) != CFNumberGetTypeID() {
            return None;
        }
        let mut out: i64 = 0;
        if CFNumberGetValue(
            val,
            K_CF_NUMBER_SINT64_TYPE,
            &mut out as *mut i64 as *mut c_void,
        ) == 0
        {
            return None;
        }
        u64::try_from(out).ok()
    }
}

// ============================================================================
// POSIX Mount Enumeration + IOKit APFS Container -> Physical Disk Propagation
// ============================================================================

fn collect_posix_mounts() -> HashMap<String, Vec<PathBuf>> {
    let mut map: HashMap<String, Vec<PathBuf>> = HashMap::new();
    // SAFETY: Passing null/0 queries the number of mounted filesystems without writing memory.
    let count = unsafe { libc::getfsstat(ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count <= 0 {
        return map;
    }

    let capacity = (count as usize).saturating_add(8);
    let Some(byte_len) = capacity.checked_mul(std::mem::size_of::<libc::statfs>()) else {
        return map;
    };
    let Ok(buf_bytes) = libc::c_int::try_from(byte_len) else {
        return map;
    };

    // SAFETY: `libc::statfs` is a C POD struct where all-zero is a valid initial state.
    let mut entries: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; capacity];
    // SAFETY: `entries` holds `buf_bytes` writable bytes for `getfsstat`.
    let actual = unsafe { libc::getfsstat(entries.as_mut_ptr(), buf_bytes, libc::MNT_NOWAIT) };
    if actual <= 0 {
        return map;
    }

    // Clamp to `entries.len()` in case additional filesystems mounted between the two calls.
    let valid_count = (actual as usize).min(entries.len());
    for st in &entries[..valid_count] {
        // SAFETY: Kernel populates `f_mntfromname` and `f_mntonname` as NUL-terminated C strings.
        let from = unsafe { CStr::from_ptr(st.f_mntfromname.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: Same as above for `f_mntonname`.
        let on = unsafe { CStr::from_ptr(st.f_mntonname.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        if let Some(dev_name) = from.strip_prefix("/dev/")
            && let Some(whole) = super::macos::parent_whole_disk(dev_name)
        {
            map.entry(whole).or_default().push(PathBuf::from(on));
        }
    }
    map
}

/// Walks up the `IOService` plane from an `IOMedia` node to inspect whether it is a virtual
/// disk (synthesized APFS container or disk image) and, for APFS containers, returns the backing
/// physical whole-disk BSD name (e.g. `"disk0"` for synthesized `"disk3"`).
fn inspect_io_ancestry(media: IoObject) -> (bool, Option<String>) {
    let plane = c"IOService".as_ptr();
    let mut is_virtual = false;
    let mut apfs_backing_disk: Option<String> = None;
    let mut seen_apfs_container = false;

    let mut cur = media;
    let mut owned_guards: Vec<IoGuard> = Vec::new();
    let bsd_key = cf_str("BSD Name");

    for _ in 0..12 {
        let mut parent: IoObject = 0;
        // SAFETY: `cur` is a live IOKit registry entry handle and `plane` is a static C string.
        let kr = unsafe { IORegistryEntryGetParentEntry(cur, plane, &mut parent) };
        if kr != KERN_SUCCESS || parent == 0 {
            break;
        }
        owned_guards.push(IoGuard(parent));
        cur = parent;

        // SAFETY: `cur` is kept alive by `owned_guards`; all class names are static C literals.
        unsafe {
            if IOObjectConformsTo(cur, c"AppleAPFSContainer".as_ptr()) != 0
                || IOObjectConformsTo(cur, c"AppleAPFSContainerScheme".as_ptr()) != 0
            {
                is_virtual = true;
                seen_apfs_container = true;
            }
            if IOObjectConformsTo(cur, c"IOHDIXHDDriveOutKernel".as_ptr()) != 0
                || IOObjectConformsTo(cur, c"AppleDiskImageDevice".as_ptr()) != 0
                || IOObjectConformsTo(cur, c"AppleDiskImagesController".as_ptr()) != 0
            {
                is_virtual = true;
            }
            if seen_apfs_container
                && apfs_backing_disk.is_none()
                && IOObjectConformsTo(cur, c"IOMedia".as_ptr()) != 0
                && let Some(ref k) = bsd_key
            {
                let prop = IORegistryEntryCreateCFProperty(cur, k.0, ptr::null(), 0);
                let _g = CfGuard(prop);
                if let Some(bsd) = cf_to_string(prop)
                    && let Some(whole) = super::macos::parent_whole_disk(&bsd)
                {
                    apfs_backing_disk = Some(whole);
                }
            }
        }
    }

    (is_virtual, apfs_backing_disk)
}

fn parse_bus_type(protocol: Option<&str>, is_virtual: bool) -> BusType {
    if is_virtual {
        return BusType::Virtual;
    }
    let Some(proto) = protocol else {
        return BusType::Unknown;
    };
    let lower = proto.to_ascii_lowercase();
    if lower.contains("usb") {
        BusType::Usb
    } else if lower.contains("secure digital") || lower.contains("sd") {
        BusType::Sd
    } else if lower.contains("thunderbolt") {
        BusType::Thunderbolt
    } else if lower.contains("sata") || lower.contains("ata") {
        BusType::Sata
    } else if lower.contains("nvme")
        || lower.contains("pci-express")
        || lower.contains("apple fabric")
    {
        BusType::Nvme
    } else if lower.contains("scsi") || lower.contains("sas") {
        BusType::Scsi
    } else if lower.contains("disk image") || lower.contains("virtual") {
        BusType::Virtual
    } else {
        BusType::Unknown
    }
}

fn build_block_device_from_da_desc(
    desc: CFDictionaryRef,
    is_virtual_ancestry: bool,
    mount_points: Vec<PathBuf>,
) -> Option<BlockDevice> {
    let disk_id = cf_dict_string(desc, "DAMediaBSDName")?;
    let is_whole = cf_dict_bool(desc, "DAMediaWhole").unwrap_or(false);
    if !is_whole {
        return None;
    }

    let protocol = cf_dict_string(desc, "DADeviceProtocol");
    let content = cf_dict_string(desc, "DAMediaContent").unwrap_or_default();
    let is_virtual = is_virtual_ancestry
        || content.contains("APFS_Container")
        || protocol
            .as_deref()
            .map(|p| {
                p.eq_ignore_ascii_case("Disk Image") || p.eq_ignore_ascii_case("Virtual Interface")
            })
            .unwrap_or(false);

    let is_internal = cf_dict_bool(desc, "DADeviceInternal").unwrap_or(true);
    let media_removable = cf_dict_bool(desc, "DAMediaRemovable").unwrap_or(false);
    let media_ejectable = cf_dict_bool(desc, "DAMediaEjectable").unwrap_or(false);
    let writable = cf_dict_bool(desc, "DAMediaWritable").unwrap_or(true);
    let size_bytes = cf_dict_u64(desc, "DAMediaSize").unwrap_or(0);
    let sector_size = cf_dict_u64(desc, "DAMediaBlockSize").unwrap_or(512) as u32;

    let bus_type = parse_bus_type(protocol.as_deref(), is_virtual);

    let name = cf_dict_string(desc, "DAMediaName")
        .or_else(|| cf_dict_string(desc, "DADeviceModel"))
        .or_else(|| cf_dict_string(desc, "DAVolumeName"))
        .unwrap_or_else(|| "Unknown Disk".into())
        .trim()
        .to_string();

    let has_critical_mount = mount_points.iter().any(|p| is_critical_mount(p));
    let is_system = is_internal || has_critical_mount;
    let is_removable = !is_internal
        && !is_virtual
        && (media_removable
            || media_ejectable
            || matches!(bus_type, BusType::Usb | BusType::Sd | BusType::Thunderbolt));

    Some(BlockDevice {
        device_path: PathBuf::from(format!("/dev/{disk_id}")),
        raw_path: PathBuf::from(format!("/dev/r{disk_id}")),
        id: disk_id,
        name,
        size_bytes,
        sector_size: sector_size.max(512),
        bus_type,
        is_removable,
        is_system,
        is_read_only: !writable,
        is_virtual,
        mount_points,
    })
}

/// Enumerates all whole block devices natively via IOKit (`IOMedia`) + DiskArbitration + `getfsstat`,
/// with zero `diskutil` subprocesses.
pub fn list_devices_native(filter: &DeviceFilter) -> Result<Vec<BlockDevice>> {
    // SAFETY: `DASessionCreate` with null allocator returns an owned DASessionRef or null.
    let session = unsafe { DASessionCreate(ptr::null()) };
    if session.is_null() {
        return Err(BeagleError::PlatformError(
            "DASessionCreate returned null (DiskArbitration unavailable)".into(),
        ));
    }
    let _session_guard = CfGuard(session as CFTypeRef);

    // SAFETY: `IOServiceMatching` takes a static C string and returns an owned mutable dictionary.
    let matching = unsafe { IOServiceMatching(c"IOMedia".as_ptr()) };
    if matching.is_null() {
        return Err(BeagleError::PlatformError(
            "IOServiceMatching(IOMedia) failed".into(),
        ));
    }
    if let Some(whole_key) = cf_str("Whole") {
        // SAFETY: `matching` is non-null and `whole_key.0` / `kCFBooleanTrue` are valid CF types.
        unsafe { CFDictionarySetValue(matching, whole_key.0, kCFBooleanTrue) };
    }

    let mut iter: IoIterator = 0;
    // SAFETY: `IOServiceGetMatchingServices` consumes one reference to `matching` (whether it
    // succeeds or fails) and writes an owned iterator handle to `iter` on success.
    let kr = unsafe { IOServiceGetMatchingServices(0, matching as CFDictionaryRef, &mut iter) };
    if kr != KERN_SUCCESS {
        return Err(BeagleError::PlatformError(format!(
            "IOServiceGetMatchingServices failed (kern_return={kr})"
        )));
    }
    let _iter_guard = IoGuard(iter);

    let mut mounts_map = collect_posix_mounts();
    let mut raw_entries: Vec<(BlockDevice, Option<String>)> = Vec::new();

    loop {
        // SAFETY: `iter` is a live owned IOKit iterator; returns 0 when exhausted.
        let media = unsafe { IOIteratorNext(iter) };
        if media == 0 {
            break;
        }
        let _media_guard = IoGuard(media);

        // SAFETY: `session` and `media` are valid owned handles.
        let disk = unsafe { DADiskCreateFromIOMedia(ptr::null(), session, media) };
        if disk.is_null() {
            continue;
        }
        let _disk_guard = CfGuard(disk as CFTypeRef);

        // SAFETY: `disk` is a valid non-null `DADiskRef`.
        let desc = unsafe { DADiskCopyDescription(disk) };
        if desc.is_null() {
            continue;
        }
        let _desc_guard = CfGuard(desc as CFTypeRef);

        let (is_virtual_ancestry, apfs_backing) = inspect_io_ancestry(media);
        let bsd_id = cf_dict_string(desc, "DAMediaBSDName").unwrap_or_default();
        let mounts = mounts_map.get(&bsd_id).cloned().unwrap_or_default();

        if let Some(dev) = build_block_device_from_da_desc(desc, is_virtual_ancestry, mounts) {
            raw_entries.push((dev, apfs_backing));
        }
    }

    // Propagate mounts from synthesized APFS containers to their backing physical disks
    let mut extra_mounts: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for (dev, backing) in &raw_entries {
        if let Some(phys_id) = backing
            && !dev.mount_points.is_empty()
        {
            extra_mounts
                .entry(phys_id.clone())
                .or_default()
                .extend(dev.mount_points.iter().cloned());
        }
    }

    let mut devices = Vec::new();
    for (mut dev, _) in raw_entries {
        if let Some(extra) = extra_mounts.get(&dev.id) {
            let existing: HashSet<PathBuf> = dev.mount_points.iter().cloned().collect();
            for mp in extra {
                if !existing.contains(mp) {
                    dev.mount_points.push(mp.clone());
                }
            }
            if dev.mount_points.iter().any(|p| is_critical_mount(p)) {
                dev.is_system = true;
            }
        }
        // Also merge any POSIX mounts if not already attached
        if let Some(pm) = mounts_map.remove(&dev.id) {
            let existing: HashSet<PathBuf> = dev.mount_points.iter().cloned().collect();
            for mp in pm {
                if !existing.contains(&mp) {
                    dev.mount_points.push(mp);
                }
            }
            if dev.mount_points.iter().any(|p| is_critical_mount(p)) {
                dev.is_system = true;
            }
        }
        if filter.matches(&dev) {
            devices.push(dev);
        }
    }

    devices.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(devices)
}

// ============================================================================
// Native Unmount & Eject via DiskArbitration RunLoop
// ============================================================================

struct DaOpContext {
    done: bool,
    status: i32,
    run_loop: CFRunLoopRef,
}

extern "C" fn da_op_callback(_disk: DADiskRef, dissenter: DADissenterRef, context: *mut c_void) {
    if context.is_null() {
        return;
    }
    // SAFETY: `context` points to the stack-pinned `DaOpContext` in `run_da_disk_op`, which
    // remains alive and exclusively accessed on the current CFRunLoop thread until unscheduled.
    let ctx = unsafe { &mut *(context as *mut DaOpContext) };
    ctx.done = true;
    ctx.status = if dissenter.is_null() {
        0
    } else {
        // SAFETY: `dissenter` was verified non-null by DiskArbitration.
        unsafe { DADissenterGetStatus(dissenter) }
    };
    // SAFETY: `ctx.run_loop` is the active `CFRunLoopRef` for this thread.
    unsafe { CFRunLoopStop(ctx.run_loop) };
}

pub fn unmount_native(device: &BlockDevice) -> Result<()> {
    run_da_disk_op(device, false)
}

pub fn eject_native(device: &BlockDevice) -> Result<()> {
    run_da_disk_op(device, true)
}

fn run_da_disk_op(device: &BlockDevice, eject: bool) -> Result<()> {
    // SAFETY: `DASessionCreate` with null allocator returns an owned DASessionRef or null.
    let session = unsafe { DASessionCreate(ptr::null()) };
    if session.is_null() {
        return Err(BeagleError::PlatformError(
            "DASessionCreate returned null".into(),
        ));
    }
    let _session_guard = CfGuard(session as CFTypeRef);

    let bsd_c = CString::new(device.id.as_str()).map_err(|e| {
        BeagleError::PlatformError(format!("invalid BSD device id '{}': {e}", device.id))
    })?;
    // SAFETY: `session` is valid and `bsd_c` is a NUL-terminated C string.
    let disk = unsafe { DADiskCreateFromBSDName(ptr::null(), session, bsd_c.as_ptr()) };
    if disk.is_null() {
        return Err(BeagleError::DeviceNotFound {
            target: device.device_path.display().to_string(),
        });
    }
    let _disk_guard = CfGuard(disk as CFTypeRef);

    // SAFETY: Returns the borrowed CFRunLoop for the calling thread.
    let rl = unsafe { CFRunLoopGetCurrent() };
    let mut ctx = DaOpContext {
        done: false,
        status: 0,
        run_loop: rl,
    };

    // SAFETY: `session`, `disk`, and `rl` are valid; `ctx` stays pinned on this stack frame and
    // is unscheduled before returning.
    unsafe {
        DASessionScheduleWithRunLoop(session, rl, kCFRunLoopDefaultMode);
        if eject {
            DADiskEject(
                disk,
                K_DA_DISK_EJECT_OPTION_DEFAULT,
                Some(da_op_callback),
                &mut ctx as *mut DaOpContext as *mut c_void,
            );
        } else {
            DADiskUnmount(
                disk,
                K_DA_DISK_UNMOUNT_OPTION_WHOLE | K_DA_DISK_UNMOUNT_OPTION_FORCE,
                Some(da_op_callback),
                &mut ctx as *mut DaOpContext as *mut c_void,
            );
        }

        let deadline = Instant::now() + Duration::from_secs(15);
        while !ctx.done && Instant::now() < deadline {
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.25, 1);
        }
        DASessionUnscheduleFromRunLoop(session, rl, kCFRunLoopDefaultMode);
    }

    if !ctx.done {
        let msg = "timed out waiting for DiskArbitration".to_string();
        return Err(if eject {
            BeagleError::EjectFailed {
                device: device.device_path.display().to_string(),
                message: msg,
            }
        } else {
            BeagleError::UnmountFailed {
                device: device.device_path.display().to_string(),
                message: msg,
            }
        });
    }

    if ctx.status != 0 {
        let msg = format!(
            "DiskArbitration dissenter status 0x{:08x}",
            ctx.status as u32
        );
        return Err(if eject {
            BeagleError::EjectFailed {
                device: device.device_path.display().to_string(),
                message: msg,
            }
        } else {
            BeagleError::UnmountFailed {
                device: device.device_path.display().to_string(),
                message: msg,
            }
        });
    }

    Ok(())
}

// ============================================================================
// Real-Time Hotplug Watcher via DARegisterDiskAppeared / Disappeared Callbacks
// ============================================================================

struct WatchContext<'a> {
    filter: DeviceFilter,
    known_ids: HashSet<String>,
    on_event: &'a mut dyn FnMut(DeviceEvent),
    run_loop: CFRunLoopRef,
    panic_payload: Option<Box<dyn Any + Send>>,
}

extern "C" fn on_disk_appeared(disk: DADiskRef, context: *mut c_void) {
    if disk.is_null() || context.is_null() {
        return;
    }
    // SAFETY: `context` points to the stack-pinned `WatchContext` in `watch_devices_native`,
    // invoked synchronously on the same CFRunLoop thread before callbacks are unregistered.
    let ctx = unsafe { &mut *(context as *mut WatchContext<'_>) };
    if ctx.panic_payload.is_some() {
        return;
    }

    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `disk` was checked non-null and is provided by DiskArbitration.
        let desc = unsafe { DADiskCopyDescription(disk) };
        if desc.is_null() {
            return;
        }
        let _desc_guard = CfGuard(desc as CFTypeRef);

        let Some(dev) = build_block_device_from_da_desc(desc, false, Vec::new()) else {
            return;
        };
        if !ctx.filter.matches(&dev) {
            return;
        }
        if ctx.known_ids.insert(dev.id.clone()) {
            (ctx.on_event)(DeviceEvent::Added { device: dev });
        }
    }));

    if let Err(payload) = res {
        ctx.panic_payload = Some(payload);
        // SAFETY: Stops the active run loop so `watch_devices_native` unregisters cleanly and
        // resumes unwinding back on the Rust side of the FFI boundary.
        unsafe { CFRunLoopStop(ctx.run_loop) };
    }
}

extern "C" fn on_disk_disappeared(disk: DADiskRef, context: *mut c_void) {
    if disk.is_null() || context.is_null() {
        return;
    }
    // SAFETY: `context` points to the stack-pinned `WatchContext` in `watch_devices_native`.
    let ctx = unsafe { &mut *(context as *mut WatchContext<'_>) };
    if ctx.panic_payload.is_some() {
        return;
    }

    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `disk` was checked non-null and is provided by DiskArbitration.
        let bsd_ptr = unsafe { DADiskGetBSDName(disk) };
        if bsd_ptr.is_null() {
            return;
        }
        // SAFETY: DiskArbitration returns a valid NUL-terminated C string for the BSD name.
        let id = unsafe { CStr::from_ptr(bsd_ptr) }
            .to_string_lossy()
            .into_owned();
        if ctx.known_ids.remove(&id) {
            (ctx.on_event)(DeviceEvent::Removed {
                device_path: PathBuf::from(format!("/dev/{id}")),
                id,
            });
        }
    }));

    if let Err(payload) = res {
        ctx.panic_payload = Some(payload);
        // SAFETY: Stops the active run loop so `watch_devices_native` unregisters cleanly.
        unsafe { CFRunLoopStop(ctx.run_loop) };
    }
}

/// Watches for real-time USB/block device hotplug events via macOS DiskArbitration callbacks
/// until `cancel` is triggered.
pub fn watch_devices_native(
    filter: &DeviceFilter,
    cancel: &CancelToken,
    on_event: &mut dyn FnMut(DeviceEvent),
) -> Result<()> {
    // SAFETY: `DASessionCreate` with null allocator returns an owned DASessionRef or null.
    let session = unsafe { DASessionCreate(ptr::null()) };
    if session.is_null() {
        return Err(BeagleError::PlatformError(
            "DASessionCreate returned null (DiskArbitration unavailable)".into(),
        ));
    }
    let _session_guard = CfGuard(session as CFTypeRef);

    // SAFETY: Returns the borrowed CFRunLoop for the calling thread.
    let rl = unsafe { CFRunLoopGetCurrent() };
    let mut ctx = WatchContext {
        filter: *filter,
        known_ids: HashSet::new(),
        on_event,
        run_loop: rl,
        panic_payload: None,
    };

    let ctx_ptr = &mut ctx as *mut WatchContext<'_> as *mut c_void;

    // SAFETY: `session` and `rl` are valid, `ctx` remains alive on this stack frame, and both
    // callbacks are explicitly unregistered and unscheduled before `ctx` is dropped.
    unsafe {
        DARegisterDiskAppearedCallback(session, ptr::null(), on_disk_appeared, ctx_ptr);
        DARegisterDiskDisappearedCallback(session, ptr::null(), on_disk_disappeared, ctx_ptr);
        DASessionScheduleWithRunLoop(session, rl, kCFRunLoopDefaultMode);

        while !cancel.is_cancelled() && ctx.panic_payload.is_none() {
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.25, 0);
        }

        DASessionUnscheduleFromRunLoop(session, rl, kCFRunLoopDefaultMode);
        DAUnregisterCallback(session, on_disk_appeared as *const c_void, ctx_ptr);
        DAUnregisterCallback(session, on_disk_disappeared as *const c_void, ctx_ptr);
    }

    if let Some(payload) = ctx.panic_payload.take() {
        resume_unwind(payload);
    }

    Ok(())
}
