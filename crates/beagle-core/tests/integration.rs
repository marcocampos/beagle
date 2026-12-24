use beagle_core::device::MockBackend;
use beagle_core::image::IsoArchive;
use beagle_core::partition::bios::{FAT32_VBR_STAGE1, MBR_BOOT_CODE, STAGE2_TARGET_NAME_OFFSET};
use beagle_core::partition::fat32::AlignedPartitionIo;
use beagle_core::partition::{BiosBootTarget, PartitionLayout, PartitionScheme};
use beagle_core::windows::{
    FLAG_HEADER_SPANNED, RESHDR_DISK_SIZE, RESHDR_FLAG_METADATA, ResHdrShort, WIM_HEADER_SIZE,
    WimHeader, WimLookupEntry,
};
use beagle_core::{
    BeagleError, CancelToken, CompressionFormat, DeviceBackend, DeviceSafetyPolicy, FlashEngine,
    FlashMode, FlashOptions, FlashStage, FnProgress, ImageKind, MockDevice, NoopProgress,
    ProgressEvent, TargetSystem, inspect_image,
};
use fatfs::{FileSystem, FsOptions};
use flate2::Compression;
use flate2::write::GzEncoder;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use xz2::write::XzEncoder;

// ============================================================================
// Safety Policy Tests
// ============================================================================

#[test]
fn safety_policy_blocks_system_readonly_virtual_and_critical_mounts() {
    let dir = TempDir::new().unwrap();
    let mock = MockDevice::create("usb0", dir.path().join("usb0.bin"), 64 * 1024 * 1024).unwrap();
    let strict = DeviceSafetyPolicy::strict();

    // Valid removable USB passes
    assert!(strict.validate_target(&mock.info).is_ok());

    // System disk rejected
    let mut sys = mock.info.clone();
    sys.is_system = true;
    assert!(matches!(
        strict.validate_target(&sys),
        Err(BeagleError::UnsafeTarget { .. })
    ));

    // Non-removable rejected
    let mut internal = mock.info.clone();
    internal.is_removable = false;
    assert!(matches!(
        strict.validate_target(&internal),
        Err(BeagleError::UnsafeTarget { .. })
    ));

    // Virtual disk rejected
    let mut virt = mock.info.clone();
    virt.is_virtual = true;
    assert!(matches!(
        strict.validate_target(&virt),
        Err(BeagleError::UnsafeTarget { .. })
    ));

    // Read-only rejected even with allow_unsafe_target
    let mut ro = mock.info.clone();
    ro.is_read_only = true;
    let permissive = DeviceSafetyPolicy {
        allow_unsafe_target: true,
    };
    assert!(matches!(
        permissive.validate_target(&ro),
        Err(BeagleError::UnsafeTarget { .. })
    ));

    // Critical OS mount `/` rejected even with allow_unsafe_target
    let mut root_mounted = mock.info;
    root_mounted.mount_points.push(PathBuf::from("/"));
    assert!(matches!(
        permissive.validate_target(&root_mounted),
        Err(BeagleError::UnsafeTarget { .. })
    ));
}

// ============================================================================
// Raw Flashing, Decompression, Verification, and Cancellation Tests
// ============================================================================

fn build_fake_mbr_image(size: usize) -> Vec<u8> {
    let mut data = vec![0u8; size];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i * 31 + 17) & 0xFF) as u8;
    }
    // Clear MBR partition area and set a valid MBR partition entry + 0x55AA signature
    data[446..510].fill(0);
    data[446] = 0x80;
    data[450] = 0x83; // Linux
    data[454..458].copy_from_slice(&2048u32.to_le_bytes());
    data[458..462].copy_from_slice(&4096u32.to_le_bytes());
    data[510] = 0x55;
    data[511] = 0xAA;
    data
}

#[test]
fn raw_flash_and_verify_uncompressed_and_non_sector_aligned() {
    let dir = TempDir::new().unwrap();
    // Intentionally NOT a multiple of 512 bytes to test sector-aligned padding + exact SHA-256 verify!
    let img_bytes = build_fake_mbr_image(128 * 1024 + 137);
    let img_path = dir.path().join("disk.img");
    fs::write(&img_path, &img_bytes).unwrap();

    let info = inspect_image(&img_path).unwrap();
    assert_eq!(info.kind, ImageKind::RawDisk);
    assert_eq!(info.compression, CompressionFormat::None);
    assert!(info.has_mbr);

    let mock = MockDevice::create("usb0", dir.path().join("usb0.bin"), 4 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);
    let engine = FlashEngine::new(&backend);

    let stages = Arc::new(Mutex::new(Vec::new()));
    let stages_clone = stages.clone();
    let reporter = FnProgress(move |ev| {
        if let ProgressEvent::StageChanged { stage, .. } = ev {
            stages_clone.lock().unwrap().push(stage);
        }
    });

    let opts = FlashOptions {
        eject: true,
        verify: true,
        ..FlashOptions::default()
    };
    let report = engine
        .flash(&img_path, "usb0", &opts, &reporter, &CancelToken::new())
        .unwrap();

    assert_eq!(report.effective_mode, FlashMode::Raw);
    assert_eq!(report.bytes_written, img_bytes.len() as u64);
    assert!(report.verified);
    assert!(report.sha256.is_some());
    assert_eq!(backend.unmounted_ids(), vec!["usb0"]);
    assert_eq!(backend.ejected_ids(), vec!["usb0"]);

    let written = fs::read(&mock.backing_file).unwrap();
    assert_eq!(&written[..img_bytes.len()], img_bytes.as_slice());

    let seen = stages.lock().unwrap().clone();
    assert!(seen.contains(&FlashStage::Writing));
    assert!(seen.contains(&FlashStage::Verifying));
    assert!(seen.contains(&FlashStage::Completed));
}

#[test]
fn raw_flash_transparent_gzip_xz_and_zstd_decompression() {
    let dir = TempDir::new().unwrap();
    let raw = build_fake_mbr_image(256 * 1024);

    // Gzip
    let gz_path = dir.path().join("os.img.gz");
    {
        let mut enc = GzEncoder::new(File::create(&gz_path).unwrap(), Compression::fast());
        enc.write_all(&raw).unwrap();
        enc.finish().unwrap();
    }

    // XZ
    let xz_path = dir.path().join("os.img.xz");
    {
        let mut enc = XzEncoder::new(File::create(&xz_path).unwrap(), 1);
        enc.write_all(&raw).unwrap();
        enc.finish().unwrap();
    }

    // Zstd
    let zst_path = dir.path().join("os.img.zst");
    {
        let mut enc =
            zstd::stream::write::Encoder::new(File::create(&zst_path).unwrap(), 1).unwrap();
        enc.write_all(&raw).unwrap();
        enc.finish().unwrap();
    }

    for (path, expected_comp) in [
        (&gz_path, CompressionFormat::Gzip),
        (&xz_path, CompressionFormat::Xz),
        (&zst_path, CompressionFormat::Zstd),
    ] {
        let info = inspect_image(path).unwrap();
        assert_eq!(info.compression, expected_comp);
        assert_eq!(info.kind, ImageKind::RawDisk);

        let dev_file = dir.path().join(format!("dev_{expected_comp}.bin"));
        let mock = MockDevice::create("usb0", &dev_file, 2 * 1024 * 1024).unwrap();
        let backend = MockBackend::new(vec![mock]);
        let engine = FlashEngine::new(&backend);

        let report = engine
            .flash(
                path,
                "usb0",
                &FlashOptions::default(),
                &NoopProgress,
                &CancelToken::new(),
            )
            .unwrap();
        assert!(report.verified);
        assert_eq!(report.bytes_written, raw.len() as u64);

        let on_disk = fs::read(&dev_file).unwrap();
        assert_eq!(&on_disk[..raw.len()], raw.as_slice());
    }
}

#[test]
fn raw_flash_rejects_image_larger_than_device_and_handles_cancel() {
    let dir = TempDir::new().unwrap();
    let img_path = dir.path().join("big.img");
    fs::write(&img_path, vec![0xAB; 2 * 1024 * 1024]).unwrap();

    let mock = MockDevice::create("small", dir.path().join("small.bin"), 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock]);
    let engine = FlashEngine::new(&backend);

    let err = engine
        .flash(
            &img_path,
            "small",
            &FlashOptions::default(),
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap_err();
    assert!(matches!(err, BeagleError::ImageTooLarge { .. }));

    // Cancellation before start returns Cancelled
    let cancel = CancelToken::new();
    cancel.cancel();
    let err = engine
        .flash(
            &img_path,
            "small",
            &FlashOptions::default(),
            &NoopProgress,
            &cancel,
        )
        .unwrap_err();
    assert!(matches!(err, BeagleError::Cancelled));
}

// ============================================================================
// Synthetic WIM + Synthetic UDF 1.02 Windows ISO End-to-End Test
// ============================================================================

/// Builds a valid single-part WIM file with 1 metadata resource and `num_data_res` data resources.
fn build_synthetic_wim(num_data_res: usize, res_size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; WIM_HEADER_SIZE as usize];
    let mut entries = Vec::new();

    // 1. Metadata resource (boot image metadata)
    let meta_payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    let meta_offset = buf.len() as u64;
    buf.extend_from_slice(&meta_payload);
    let boot_meta = ResHdrShort {
        size_in_wim: meta_payload.len() as u64,
        flags: RESHDR_FLAG_METADATA,
        offset: meta_offset,
        original_size: meta_payload.len() as u64,
    };
    entries.push(WimLookupEntry {
        hdr: boot_meta,
        part_number: 1,
        ref_count: 1,
        hash: [0x11; 20],
    });

    // 2. Multiple data resources
    for idx in 0..num_data_res {
        let offset = buf.len() as u64;
        let payload = vec![0x30u8.wrapping_add(idx as u8); res_size];
        buf.extend_from_slice(&payload);
        entries.push(WimLookupEntry {
            hdr: ResHdrShort {
                size_in_wim: payload.len() as u64,
                flags: 0,
                offset,
                original_size: payload.len() as u64,
            },
            part_number: 1,
            ref_count: 1,
            hash: [idx as u8; 20],
        });
    }

    // 3. Lookup table
    let table_offset = buf.len() as u64;
    let table_len = (entries.len() * RESHDR_DISK_SIZE) as u64;
    let mut raw_entry = [0u8; RESHDR_DISK_SIZE];
    for e in &entries {
        e.write_to(&mut raw_entry);
        buf.extend_from_slice(&raw_entry);
    }

    // 4. UTF-16LE XML data
    let xml_str = "<WIM><TOTALBYTES>12345</TOTALBYTES></WIM>";
    let mut xml_bytes = vec![0xFF, 0xFE]; // UTF-16LE BOM
    for u in xml_str.encode_utf16() {
        xml_bytes.extend_from_slice(&u.to_le_bytes());
    }
    let xml_offset = buf.len() as u64;
    buf.extend_from_slice(&xml_bytes);

    let header = WimHeader {
        cb_size: WIM_HEADER_SIZE,
        version: 0x0001_0D00,
        flags: 0x0000_0002,
        compression_size: 32768,
        guid: [0xAA; 16],
        part_number: 1,
        total_parts: 1,
        image_count: 1,
        offset_table: ResHdrShort {
            size_in_wim: table_len,
            flags: 0,
            offset: table_offset,
            original_size: table_len,
        },
        xml_data: ResHdrShort {
            size_in_wim: xml_bytes.len() as u64,
            flags: 0,
            offset: xml_offset,
            original_size: xml_bytes.len() as u64,
        },
        boot_metadata: boot_meta,
        boot_index: 1,
        integrity: ResHdrShort::default(),
    };
    buf[..208].copy_from_slice(&header.serialize());
    buf
}

/// Minimal UDF 1.02 builder producing a real ECMA-167/UDF image with Windows-like directories/files.
fn build_synthetic_windows_udf_iso(
    label: &str,
    efi_boot_bytes: &[u8],
    boot_wim_bytes: &[u8],
    install_wim_bytes: &[u8],
) -> Vec<u8> {
    const SEC: usize = 2048;
    const PART_START: u32 = 260;

    // Partition-relative LBN layout:
    // LBN 0: File Set Descriptor (tag 256)
    // LBN 1: Root Dir FE (tag 261) -> data at LBN 2
    // LBN 2: Root Dir FIDs (`efi`, `sources`)
    // LBN 3: `efi` Dir FE -> data at LBN 4
    // LBN 4: `efi` Dir FIDs (`boot`)
    // LBN 5: `efi/boot` Dir FE -> data at LBN 6
    // LBN 6: `efi/boot` Dir FIDs (`bootx64.efi`)
    // LBN 7: `sources` Dir FE -> data at LBN 8
    // LBN 8: `sources` Dir FIDs (`boot.wim`, `install.wim`)
    // LBN 9: `bootx64.efi` File FE
    // LBN 10: `boot.wim` File FE
    // LBN 11: `install.wim` File FE
    // LBN 12..: File payloads sequentially
    let efi_sectors = efi_boot_bytes.len().div_ceil(SEC) as u32;
    let boot_sectors = boot_wim_bytes.len().div_ceil(SEC) as u32;
    let inst_sectors = install_wim_bytes.len().div_ceil(SEC) as u32;

    let efi_data_lbn = 12u32;
    let boot_data_lbn = efi_data_lbn + efi_sectors.max(1);
    let inst_data_lbn = boot_data_lbn + boot_sectors.max(1);
    let total_part_sectors = inst_data_lbn + inst_sectors.max(1) + 4;
    let total_sectors = (PART_START + total_part_sectors) as usize;

    let mut img = vec![0u8; total_sectors * SEC];

    let put_sec = |img: &mut [u8], abs_sec: u32, data: &[u8]| {
        let start = abs_sec as usize * SEC;
        img[start..start + data.len()].copy_from_slice(data);
    };

    // 1. UDF Volume Recognition Sequence at sectors 16..18
    let mut bea = vec![0u8; SEC];
    bea[1..6].copy_from_slice(b"BEA01");
    put_sec(&mut img, 16, &bea);

    let mut nsr = vec![0u8; SEC];
    nsr[1..6].copy_from_slice(b"NSR02");
    put_sec(&mut img, 17, &nsr);

    let mut tea = vec![0u8; SEC];
    tea[1..6].copy_from_slice(b"TEA01");
    put_sec(&mut img, 18, &tea);

    // 2. Anchor Volume Descriptor Pointer at sector 256 (points to MVDS at sector 32, 16 sectors)
    let mut avdp = vec![0u8; SEC];
    avdp[0..2].copy_from_slice(&2u16.to_le_bytes()); // Tag 2
    avdp[16..20].copy_from_slice(&(16 * SEC as u32).to_le_bytes()); // MVDS length
    avdp[20..24].copy_from_slice(&32u32.to_le_bytes()); // MVDS location
    put_sec(&mut img, 256, &avdp);

    // 3. MVDS: Partition Descriptor (tag 5) at sector 32, LVD (tag 6) at sector 33, Terminator (tag 8) at sector 34
    let mut pd = vec![0u8; SEC];
    pd[0..2].copy_from_slice(&5u16.to_le_bytes());
    pd[22..24].copy_from_slice(&0u16.to_le_bytes()); // partition_number = 0
    pd[188..192].copy_from_slice(&PART_START.to_le_bytes());
    pd[192..196].copy_from_slice(&total_part_sectors.to_le_bytes());
    put_sec(&mut img, 32, &pd);

    let mut lvd = vec![0u8; SEC];
    lvd[0..2].copy_from_slice(&6u16.to_le_bytes());
    // OSTA dstring volume label at 84..212 (128 bytes)
    lvd[84] = 8; // 8-bit CS0
    let lbl_bytes = label.as_bytes();
    lvd[85..85 + lbl_bytes.len()].copy_from_slice(lbl_bytes);
    lvd[211] = (1 + lbl_bytes.len()) as u8;
    lvd[212..216].copy_from_slice(&(SEC as u32).to_le_bytes()); // logical block size = 2048
    // FSD long_ad at 248..264: len=2048, lbn=0, part=0
    lvd[248..252].copy_from_slice(&(SEC as u32).to_le_bytes());
    lvd[252..256].copy_from_slice(&0u32.to_le_bytes());
    lvd[256..258].copy_from_slice(&0u16.to_le_bytes());
    put_sec(&mut img, 33, &lvd);

    let mut term = vec![0u8; SEC];
    term[0..2].copy_from_slice(&8u16.to_le_bytes());
    put_sec(&mut img, 34, &term);

    // Helper: build UDF File Entry (tag 261) with a single short_ad
    let build_fe = |file_type: u8, info_len: u64, data_lbn: u32| -> Vec<u8> {
        let mut fe = vec![0u8; SEC];
        fe[0..2].copy_from_slice(&261u16.to_le_bytes());
        fe[27] = file_type; // 4 = dir, 5 = file
        fe[34..36].copy_from_slice(&0u16.to_le_bytes()); // ad_type = 0 (short_ad)
        fe[56..64].copy_from_slice(&info_len.to_le_bytes());
        fe[168..172].copy_from_slice(&0u32.to_le_bytes()); // L_EA = 0
        fe[172..176].copy_from_slice(&8u32.to_le_bytes()); // L_AD = 8 (1 short_ad)
        fe[176..180].copy_from_slice(&(info_len as u32).to_le_bytes());
        fe[180..184].copy_from_slice(&data_lbn.to_le_bytes());
        fe
    };

    // Helper: build FIDs block for a directory
    let build_fids = |entries: &[(&str, u32, bool)]| -> Vec<u8> {
        let mut out = Vec::new();
        for &(name, icb_lbn, is_dir) in entries {
            let mut fid = vec![0u8; 38];
            fid[0..2].copy_from_slice(&257u16.to_le_bytes());
            fid[18] = if is_dir { 0x02 } else { 0x00 };
            let l_fi = 1 + name.len();
            fid[19] = l_fi as u8;
            fid[20..24].copy_from_slice(&(SEC as u32).to_le_bytes());
            fid[24..28].copy_from_slice(&icb_lbn.to_le_bytes());
            fid[28..30].copy_from_slice(&0u16.to_le_bytes());
            fid[36..38].copy_from_slice(&0u16.to_le_bytes()); // L_IU = 0
            fid.push(8); // CS0 8-bit
            fid.extend_from_slice(name.as_bytes());
            while !fid.len().is_multiple_of(4) {
                fid.push(0);
            }
            out.extend_from_slice(&fid);
        }
        out
    };

    // 4. File Set Descriptor at LBN 0 -> Root ICB at LBN 1
    let mut fsd = vec![0u8; SEC];
    fsd[0..2].copy_from_slice(&256u16.to_le_bytes());
    fsd[400..404].copy_from_slice(&(SEC as u32).to_le_bytes());
    fsd[404..408].copy_from_slice(&1u32.to_le_bytes());
    fsd[408..410].copy_from_slice(&0u16.to_le_bytes());
    put_sec(&mut img, PART_START, &fsd);

    // Root dir (LBN 1 -> LBN 2)
    let root_fids = build_fids(&[("efi", 3, true), ("sources", 7, true)]);
    put_sec(
        &mut img,
        PART_START + 1,
        &build_fe(4, root_fids.len() as u64, 2),
    );
    put_sec(&mut img, PART_START + 2, &root_fids);

    // `efi` dir (LBN 3 -> LBN 4)
    let efi_fids = build_fids(&[("boot", 5, true)]);
    put_sec(
        &mut img,
        PART_START + 3,
        &build_fe(4, efi_fids.len() as u64, 4),
    );
    put_sec(&mut img, PART_START + 4, &efi_fids);

    // `efi/boot` dir (LBN 5 -> LBN 6)
    let efi_boot_fids = build_fids(&[("bootx64.efi", 9, false)]);
    put_sec(
        &mut img,
        PART_START + 5,
        &build_fe(4, efi_boot_fids.len() as u64, 6),
    );
    put_sec(&mut img, PART_START + 6, &efi_boot_fids);

    // `sources` dir (LBN 7 -> LBN 8)
    let sources_fids = build_fids(&[("boot.wim", 10, false), ("install.wim", 11, false)]);
    put_sec(
        &mut img,
        PART_START + 7,
        &build_fe(4, sources_fids.len() as u64, 8),
    );
    put_sec(&mut img, PART_START + 8, &sources_fids);

    // File FEs (LBN 9, 10, 11)
    put_sec(
        &mut img,
        PART_START + 9,
        &build_fe(5, efi_boot_bytes.len() as u64, efi_data_lbn),
    );
    put_sec(
        &mut img,
        PART_START + 10,
        &build_fe(5, boot_wim_bytes.len() as u64, boot_data_lbn),
    );
    put_sec(
        &mut img,
        PART_START + 11,
        &build_fe(5, install_wim_bytes.len() as u64, inst_data_lbn),
    );

    // File data payloads
    let write_at_lbn = |img: &mut [u8], lbn: u32, payload: &[u8]| {
        let start = (PART_START + lbn) as usize * SEC;
        img[start..start + payload.len()].copy_from_slice(payload);
    };
    write_at_lbn(&mut img, efi_data_lbn, efi_boot_bytes);
    write_at_lbn(&mut img, boot_data_lbn, boot_wim_bytes);
    write_at_lbn(&mut img, inst_data_lbn, install_wim_bytes);

    img
}

#[test]
fn windows_udf_iso_detection_gpt_fat32_and_wim_split_end_to_end() {
    let dir = TempDir::new().unwrap();

    let efi_payload = b"MZ_FAKE_BOOTX64_EFI_BINARY";
    let boot_wim_payload = build_synthetic_wim(2, 4096);
    // 6 data resources * 32 KiB = 192 KiB; we'll set wim_split_bytes = 80 KiB so it splits into 3 .swm parts!
    let install_wim_payload = build_synthetic_wim(6, 32 * 1024);

    let iso_bytes = build_synthetic_windows_udf_iso(
        "WIN11_TEST",
        efi_payload,
        &boot_wim_payload,
        &install_wim_payload,
    );
    let iso_path = dir.path().join("Win11_Test.iso");
    fs::write(&iso_path, &iso_bytes).unwrap();

    // 1. Inspect image -> must recognize as WindowsIso + UDF + label
    let info = inspect_image(&iso_path).unwrap();
    assert!(info.has_udf);
    assert_eq!(info.kind, ImageKind::WindowsIso);
    assert_eq!(info.volume_label.as_deref(), Some("WIN11_TEST"));
    assert_eq!(
        info.install_wim_size,
        Some(install_wim_payload.len() as u64)
    );

    // Confirm archive reader directly sees all files
    let archive = IsoArchive::open(&iso_path).unwrap();
    assert!(archive.is_udf());
    assert_eq!(archive.list_entries().unwrap().len(), 6); // 3 dirs + 3 files

    // 2. Flash onto a 64 MiB MockDevice using FlashMode::Auto (routes to ISO + GPT + FAT32 + WIM split!)
    let usb_path = dir.path().join("mock_usb_64m.bin");
    let mock = MockDevice::create("usb1", &usb_path, 64 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);
    let engine = FlashEngine::new(&backend);

    let opts = FlashOptions {
        mode: FlashMode::Auto,
        partition_scheme: Some(PartitionScheme::Gpt),
        wim_split_bytes: 80 * 1024, // Force multi-part .swm split
        ..FlashOptions::default()
    };

    let report = engine
        .flash(&iso_path, "usb1", &opts, &NoopProgress, &CancelToken::new())
        .unwrap();

    assert_eq!(report.effective_mode, FlashMode::Iso);
    assert!(
        report.verified,
        "ISO mode should verify all extracted & split files"
    );
    assert_eq!(report.files_extracted, Some(3));
    let parts = report
        .wim_parts_created
        .expect("install.wim should be split");
    assert!(parts >= 3, "expected >=3 .swm parts, got {parts}");

    // 3. Validate GPT Primary & Backup headers directly on the mock USB
    let mut raw_usb = File::open(&usb_path).unwrap();
    let mut sector0 = [0u8; 512];
    let mut sector1 = [0u8; 512];
    raw_usb.read_exact(&mut sector0).unwrap();
    raw_usb.read_exact(&mut sector1).unwrap();
    assert_eq!(sector0[450], 0xEE); // Protective MBR
    assert_eq!(&sector0[510..512], &[0x55, 0xAA]);
    assert_eq!(&sector1[0..8], b"EFI PART"); // Primary GPT

    let last_lba_off = (64 * 1024 * 1024) - 512;
    raw_usb.seek(SeekFrom::Start(last_lba_off)).unwrap();
    let mut backup_hdr = [0u8; 512];
    raw_usb.read_exact(&mut backup_hdr).unwrap();
    assert_eq!(&backup_hdr[0..8], b"EFI PART"); // Backup GPT

    // 4. Mount the written FAT32 partition directly from the mock USB and verify every file & .swm part!
    let mut handle = backend.open_rw(&mock.info).unwrap();
    let total_lbas = (64 * 1024 * 1024u64) / 512;
    let start_lba = 2048u64;
    let last_usable_lba = total_lbas - 1 - 32 - 1;
    let layout = PartitionLayout {
        scheme: PartitionScheme::Gpt,
        sector_size: 512,
        start_lba,
        sector_count: last_usable_lba - start_lba + 1,
        byte_offset: start_lba * 512,
        byte_length: (last_usable_lba - start_lba + 1) * 512,
        mbr_disk_signature: None,
    };

    let io = AlignedPartitionIo::new(&mut *handle, &layout);
    let fat = FileSystem::new(io, FsOptions::new()).unwrap();
    let root = fat.root_dir();

    // Check efi/boot/bootx64.efi
    let mut read_efi = Vec::new();
    root.open_file("efi/boot/bootx64.efi")
        .unwrap()
        .read_to_end(&mut read_efi)
        .unwrap();
    assert_eq!(read_efi, efi_payload);

    // Check sources/boot.wim
    let mut read_boot = Vec::new();
    root.open_file("sources/boot.wim")
        .unwrap()
        .read_to_end(&mut read_boot)
        .unwrap();
    assert_eq!(read_boot, boot_wim_payload);

    // Check every split .swm file (install.swm, install2.swm, ...)
    let mut total_data_resources = 0usize;
    let mut saw_metadata_in_part1 = false;

    for part_idx in 1..=parts {
        let name = if part_idx == 1 {
            "sources/install.swm".to_string()
        } else {
            format!("sources/install{part_idx}.swm")
        };
        let mut swm_bytes = Vec::new();
        root.open_file(&name)
            .unwrap_or_else(|e| panic!("missing {name}: {e}"))
            .read_to_end(&mut swm_bytes)
            .unwrap();

        assert!(swm_bytes.len() as u64 <= opts.wim_split_bytes);

        let hdr_arr: [u8; 208] = swm_bytes[..208].try_into().unwrap();
        let hdr = WimHeader::parse(&hdr_arr).unwrap();
        assert_eq!(hdr.part_number, part_idx as u16);
        assert_eq!(hdr.total_parts, parts as u16);
        assert_ne!(hdr.flags & FLAG_HEADER_SPANNED, 0);
        assert_eq!(hdr.guid, [0xAA; 16]);

        // Parse lookup table for this part
        let tbl_start = hdr.offset_table.offset as usize;
        let tbl_end = tbl_start + hdr.offset_table.size_in_wim as usize;
        for chunk in swm_bytes[tbl_start..tbl_end]
            .as_chunks::<RESHDR_DISK_SIZE>()
            .0
        {
            let entry = WimLookupEntry::parse(chunk);
            assert_eq!(entry.part_number, part_idx as u16);
            let res_start = entry.hdr.offset as usize;
            let res_end = res_start + entry.hdr.size_in_wim as usize;
            assert!(res_end <= tbl_start);
            if (entry.hdr.flags & RESHDR_FLAG_METADATA) != 0 {
                assert_eq!(part_idx, 1, "metadata must only reside in part 1");
                saw_metadata_in_part1 = true;
            } else {
                total_data_resources += 1;
            }
        }
    }

    assert!(saw_metadata_in_part1);
    assert_eq!(total_data_resources, 6);
}

#[test]
fn verify_raw_device_detects_corrupted_byte() {
    use beagle_core::flash::verify::verify_raw_device;

    let dir = TempDir::new().unwrap();
    let img_bytes = build_fake_mbr_image(64 * 1024);
    let img_path = dir.path().join("disk.img");
    fs::write(&img_path, &img_bytes).unwrap();

    let mock = MockDevice::create("usb2", dir.path().join("usb2.bin"), 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);
    let engine = FlashEngine::new(&backend);

    let report = engine
        .flash(
            &img_path,
            "usb2",
            &FlashOptions::default(),
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    let expected = report.sha256.unwrap();

    // Flip a single bit on the backing device
    {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&mock.backing_file)
            .unwrap();
        f.seek(SeekFrom::Start(4096)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0x01;
        f.seek(SeekFrom::Start(4096)).unwrap();
        f.write_all(&b).unwrap();
    }

    let err = verify_raw_device(
        &backend,
        &mock.info,
        img_bytes.len() as u64,
        &expected,
        &NoopProgress,
        &CancelToken::new(),
    )
    .unwrap_err();
    assert!(matches!(err, BeagleError::VerificationFailed { .. }));
}

#[test]
fn iso9660_standard_iso_and_mbr_fat32_extraction() {
    const SEC: usize = 2048;
    let dir = TempDir::new().unwrap();

    // Build a minimal valid ISO9660 image with 1 file: `hello.txt`
    let file_data = b"Hello from ISO9660!";
    let mut iso = vec![0u8; 24 * SEC];

    // Sector 16: Primary Volume Descriptor
    let pvd = &mut iso[16 * SEC..17 * SEC];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    pvd[40..49].copy_from_slice(b"ISO_LABEL");
    // Root directory record at offset 156 (34 bytes), pointing to sector 18 (len 2048)
    let root_rec = &mut pvd[156..190];
    root_rec[0] = 34;
    root_rec[2..6].copy_from_slice(&18u32.to_le_bytes());
    root_rec[10..14].copy_from_slice(&(SEC as u32).to_le_bytes());
    root_rec[25] = 0x02; // directory
    root_rec[32] = 1;
    root_rec[33] = 0x00;

    // Sector 17: Volume Descriptor Set Terminator
    let term = &mut iso[17 * SEC..18 * SEC];
    term[0] = 255;
    term[1..6].copy_from_slice(b"CD001");
    term[6] = 1;

    // Sector 18: Root directory entries (".", "..", "HELLO.TXT;1" -> sector 19)
    let root_dir = &mut iso[18 * SEC..19 * SEC];
    // "."
    root_dir[0] = 34;
    root_dir[2..6].copy_from_slice(&18u32.to_le_bytes());
    root_dir[10..14].copy_from_slice(&(SEC as u32).to_le_bytes());
    root_dir[25] = 0x02;
    root_dir[32] = 1;
    root_dir[33] = 0x00;
    // ".."
    root_dir[34] = 34;
    root_dir[36..40].copy_from_slice(&18u32.to_le_bytes());
    root_dir[44..48].copy_from_slice(&(SEC as u32).to_le_bytes());
    root_dir[59] = 0x02;
    root_dir[66] = 1;
    root_dir[67] = 0x01;
    // "HELLO.TXT;1" (len 11 -> record len 33 + 11 = 44)
    let name = b"HELLO.TXT;1";
    let rec_off = 68;
    root_dir[rec_off] = (33 + name.len()) as u8;
    root_dir[rec_off + 2..rec_off + 6].copy_from_slice(&19u32.to_le_bytes());
    root_dir[rec_off + 10..rec_off + 14].copy_from_slice(&(file_data.len() as u32).to_le_bytes());
    root_dir[rec_off + 25] = 0x00;
    root_dir[rec_off + 32] = name.len() as u8;
    root_dir[rec_off + 33..rec_off + 33 + name.len()].copy_from_slice(name);

    // Sector 19: File payload
    iso[19 * SEC..19 * SEC + file_data.len()].copy_from_slice(file_data);

    let iso_path = dir.path().join("simple.iso");
    fs::write(&iso_path, &iso).unwrap();

    let info = inspect_image(&iso_path).unwrap();
    assert!(info.has_iso9660);
    assert_eq!(info.kind, ImageKind::StandardIso);
    assert_eq!(info.volume_label.as_deref(), Some("ISO_LABEL"));

    let usb_path = dir.path().join("mbr_usb.bin");
    let mock = MockDevice::create("usb_mbr", &usb_path, 48 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);
    let engine = FlashEngine::new(&backend);

    let opts = FlashOptions {
        mode: FlashMode::Iso,
        partition_scheme: Some(PartitionScheme::Mbr),
        ..FlashOptions::default()
    };

    let report = engine
        .flash(
            &iso_path,
            "usb_mbr",
            &opts,
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(report.effective_mode, FlashMode::Iso);
    assert_eq!(report.files_extracted, Some(1));

    // Verify MBR bootable FAT32 LBA entry (0x0C) at LBA 0
    let mut mbr = [0u8; 512];
    File::open(&usb_path).unwrap().read_exact(&mut mbr).unwrap();
    assert_eq!(mbr[446], 0x80);
    assert_eq!(mbr[450], 0x0C);
    assert_eq!(&mbr[510..512], &[0x55, 0xAA]);

    // Mount FAT32 partition and read back HELLO.TXT
    let start_lba = u32::from_le_bytes(mbr[454..458].try_into().unwrap()) as u64;
    let sectors = u32::from_le_bytes(mbr[458..462].try_into().unwrap()) as u64;
    let layout = PartitionLayout {
        scheme: PartitionScheme::Mbr,
        sector_size: 512,
        start_lba,
        sector_count: sectors,
        byte_offset: start_lba * 512,
        byte_length: sectors * 512,
        mbr_disk_signature: None,
    };
    let mut handle = backend.open_rw(&mock.info).unwrap();
    let fat = FileSystem::new(
        AlignedPartitionIo::new(&mut *handle, &layout),
        FsOptions::new(),
    )
    .unwrap();
    let mut out = Vec::new();
    fat.root_dir()
        .open_file("HELLO.TXT")
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, file_data);
}

#[test]
fn large_240gib_sparse_device_gpt_and_fat32_format_succeeds() {
    use beagle_core::partition::create_single_partition;
    use beagle_core::partition::fat32::{create_fat_file, format_and_open_fat32};

    let dir = TempDir::new().unwrap();
    let sparse_path = dir.path().join("usb_240gib.bin");
    let size_240gib = 240u64 * 1024 * 1024 * 1024;
    let mock = MockDevice::create("bigusb", &sparse_path, size_240gib).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);

    let mut handle = backend.open_rw(&mock.info).unwrap();
    let layout = create_single_partition(&mut *handle, PartitionScheme::Gpt, "WIN7_USB").unwrap();
    let fs = format_and_open_fat32(&mut *handle, &layout, "WIN7_USB").unwrap();

    let mut f = create_fat_file(&fs, "efi/boot/bootx64.efi").unwrap();
    f.write_all(b"UEFI_TEST_OK").unwrap();
    f.flush().unwrap();
    drop(f);
    fs.unmount().unwrap();
}

#[test]
fn legacy_bios_bootmgr_mbr_vbr_and_backup_sectors_verified() {
    use beagle_core::partition::fat32::{create_fat_file, format_and_open_fat32};
    use beagle_core::partition::{create_single_partition, install_fat32_bios_vbr};

    let dir = TempDir::new().unwrap();
    let usb_path = dir.path().join("bios_usb.bin");
    let mock = MockDevice::create("bios_usb", &usb_path, 48 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);

    let layout = {
        let mut handle = backend.open_rw(&mock.info).unwrap();
        let layout =
            create_single_partition(&mut *handle, PartitionScheme::Mbr, "WIN7_BIOS").unwrap();
        let fs = format_and_open_fat32(&mut *handle, &layout, "WIN7_BIOS").unwrap();
        let mut f = create_fat_file(&fs, "bootmgr").unwrap();
        f.write_all(b"FAKE_BOOTMGR_PAYLOAD").unwrap();
        f.flush().unwrap();
        drop(f);
        fs.unmount().unwrap();
        install_fat32_bios_vbr(&mut *handle, &layout, BiosBootTarget::WindowsBootmgr).unwrap();
        handle.sync_all_data().unwrap();
        layout
    };

    // 1. Verify Stage-0 MBR boot code and active partition entry at LBA 0
    let mut raw = File::open(&usb_path).unwrap();
    let mut lba0 = [0u8; 512];
    raw.read_exact(&mut lba0).unwrap();
    assert_eq!(&lba0[..MBR_BOOT_CODE.len()], MBR_BOOT_CODE);
    assert_eq!(lba0[446], 0x80);
    assert_eq!(lba0[450], 0x0C);
    assert_eq!(&lba0[510..512], &[0x55, 0xAA]);

    // 2. Verify FAT32 VBR (sector 0), Stage-2 (sector 2), and backup copies (sectors 6 & 8)
    let read_part_sec = |f: &mut File, rel_sec: u64| -> [u8; 512] {
        let mut buf = [0u8; 512];
        f.seek(SeekFrom::Start(layout.byte_offset + rel_sec * 512))
            .unwrap();
        f.read_exact(&mut buf).unwrap();
        buf
    };
    let vbr = read_part_sec(&mut raw, 0);
    let stage2 = read_part_sec(&mut raw, 2);
    let rsvd_sec = u16::from_le_bytes([vbr[14], vbr[15]]) as u64;
    let bk_sec = u16::from_le_bytes([vbr[50], vbr[51]]) as u64;
    let bk_vbr = read_part_sec(&mut raw, bk_sec);

    assert_eq!(&vbr[0..3], &[0xEB, 0x58, 0x90]);
    assert_eq!(u16::from_le_bytes([vbr[24], vbr[25]]), 63);
    assert_eq!(u16::from_le_bytes([vbr[26], vbr[27]]), 255);
    assert_eq!(
        u32::from_le_bytes(vbr[28..32].try_into().unwrap()),
        layout.start_lba as u32
    );
    assert_eq!(vbr[64], 0x80);
    assert_eq!(&vbr[90..90 + FAT32_VBR_STAGE1.len()], FAT32_VBR_STAGE1);
    assert_eq!(&vbr[510..512], &[0x55, 0xAA]);

    assert_eq!(
        &stage2[STAGE2_TARGET_NAME_OFFSET..STAGE2_TARGET_NAME_OFFSET + 11],
        b"BOOTMGR    "
    );
    assert_eq!(&stage2[510..512], &[0x55, 0xAA]);
    assert_eq!(vbr, bk_vbr);
    if bk_sec + 2 < rsvd_sec {
        let bk_stage2 = read_part_sec(&mut raw, bk_sec + 2);
        assert_eq!(stage2, bk_stage2);
    }

    // 3. Ensure FAT32 filesystem remains 100% readable after VBR installation
    let mut handle = backend.open_rw(&mock.info).unwrap();
    let fat = FileSystem::new(
        AlignedPartitionIo::new(&mut *handle, &layout),
        FsOptions::new(),
    )
    .unwrap();
    let mut bootmgr = Vec::new();
    fat.root_dir()
        .open_file("bootmgr")
        .unwrap()
        .read_to_end(&mut bootmgr)
        .unwrap();
    assert_eq!(bootmgr, b"FAKE_BOOTMGR_PAYLOAD");
}

#[test]
fn windows_xp_iso_auto_detects_bios_mbr_ntldr_and_stages_root_files() {
    const SEC: usize = 2048;
    let dir = TempDir::new().unwrap();

    let setupldr = b"XP_SETUPLDR_BINARY";
    let ntdetect = b"XP_NTDETECT_COM";
    let txtsetup = b"[SetupData]\r\nSetupSourcePath = \"\\\"\r\n";

    // Minimal ISO9660 image with I386/{SETUPLDR.BIN, NTDETECT.COM, TXTSETUP.SIF}
    let mut iso = vec![0u8; 26 * SEC];

    let pvd = &mut iso[16 * SEC..17 * SEC];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    pvd[40..49].copy_from_slice(b"WINXP_SP3");
    let root_rec = &mut pvd[156..190];
    root_rec[0] = 34;
    root_rec[2..6].copy_from_slice(&18u32.to_le_bytes());
    root_rec[10..14].copy_from_slice(&(SEC as u32).to_le_bytes());
    root_rec[25] = 0x02;
    root_rec[32] = 1;
    root_rec[33] = 0x00;

    let term = &mut iso[17 * SEC..18 * SEC];
    term[0] = 255;
    term[1..6].copy_from_slice(b"CD001");
    term[6] = 1;

    let write_iso_rec =
        |buf: &mut [u8], off: usize, lba: u32, len: u32, flags: u8, name: &[u8]| -> usize {
            let rec_len = (33 + name.len() + 1) & !1;
            buf[off] = rec_len as u8;
            buf[off + 2..off + 6].copy_from_slice(&lba.to_le_bytes());
            buf[off + 10..off + 14].copy_from_slice(&len.to_le_bytes());
            buf[off + 25] = flags;
            buf[off + 32] = name.len() as u8;
            buf[off + 33..off + 33 + name.len()].copy_from_slice(name);
            off + rec_len
        };

    // Sector 18: Root directory containing I386 (at sector 19)
    let root_dir = &mut iso[18 * SEC..19 * SEC];
    let mut p = write_iso_rec(root_dir, 0, 18, SEC as u32, 0x02, &[0x00]);
    p = write_iso_rec(root_dir, p, 18, SEC as u32, 0x02, &[0x01]);
    write_iso_rec(root_dir, p, 19, SEC as u32, 0x02, b"I386");

    // Sector 19: I386 directory containing SETUPLDR.BIN (20), NTDETECT.COM (21), TXTSETUP.SIF (22)
    let i386_dir = &mut iso[19 * SEC..20 * SEC];
    let mut p = write_iso_rec(i386_dir, 0, 19, SEC as u32, 0x02, &[0x00]);
    p = write_iso_rec(i386_dir, p, 18, SEC as u32, 0x02, &[0x01]);
    p = write_iso_rec(
        i386_dir,
        p,
        20,
        setupldr.len() as u32,
        0x00,
        b"SETUPLDR.BIN;1",
    );
    p = write_iso_rec(
        i386_dir,
        p,
        21,
        ntdetect.len() as u32,
        0x00,
        b"NTDETECT.COM;1",
    );
    write_iso_rec(
        i386_dir,
        p,
        22,
        txtsetup.len() as u32,
        0x00,
        b"TXTSETUP.SIF;1",
    );

    iso[20 * SEC..20 * SEC + setupldr.len()].copy_from_slice(setupldr);
    iso[21 * SEC..21 * SEC + ntdetect.len()].copy_from_slice(ntdetect);
    iso[22 * SEC..22 * SEC + txtsetup.len()].copy_from_slice(txtsetup);

    let xp_iso = dir.path().join("winxp.iso");
    fs::write(&xp_iso, &iso).unwrap();

    // 1. Inspect -> must detect WindowsXpIso
    let info = inspect_image(&xp_iso).unwrap();
    assert_eq!(info.kind, ImageKind::WindowsXpIso);

    // 2. Flash with default Auto options -> auto-selects MBR + Legacy BIOS NTLDR
    let usb_path = dir.path().join("xp_usb.bin");
    let mock = MockDevice::create("xp_usb", &usb_path, 48 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);
    let engine = FlashEngine::new(&backend);

    let report = engine
        .flash(
            &xp_iso,
            "xp_usb",
            &FlashOptions {
                target_system: TargetSystem::Auto,
                ..FlashOptions::default()
            },
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();

    assert_eq!(report.effective_mode, FlashMode::Iso);
    assert_eq!(report.partition_scheme, Some(PartitionScheme::Mbr));
    assert_eq!(report.bios_boot_target, BiosBootTarget::WindowsNtldr);

    // 3. Verify Stage-2 VBR targets NTLDR
    let mut raw = File::open(&usb_path).unwrap();
    let mut mbr = [0u8; 512];
    raw.read_exact(&mut mbr).unwrap();
    assert_eq!(&mbr[..MBR_BOOT_CODE.len()], MBR_BOOT_CODE);
    let start_lba = u32::from_le_bytes(mbr[454..458].try_into().unwrap()) as u64;
    let sectors = u32::from_le_bytes(mbr[458..462].try_into().unwrap()) as u64;

    let mut stage2 = [0u8; 512];
    raw.seek(SeekFrom::Start((start_lba + 2) * 512)).unwrap();
    raw.read_exact(&mut stage2).unwrap();
    assert_eq!(
        &stage2[STAGE2_TARGET_NAME_OFFSET..STAGE2_TARGET_NAME_OFFSET + 11],
        b"NTLDR      "
    );

    // 4. Verify staged root files on FAT32
    let layout = PartitionLayout {
        scheme: PartitionScheme::Mbr,
        sector_size: 512,
        start_lba,
        sector_count: sectors,
        byte_offset: start_lba * 512,
        byte_length: sectors * 512,
        mbr_disk_signature: None,
    };
    let mut handle = backend.open_rw(&mock.info).unwrap();
    let fat = FileSystem::new(
        AlignedPartitionIo::new(&mut *handle, &layout),
        FsOptions::new(),
    )
    .unwrap();
    let root = fat.root_dir();

    let mut got_ntldr = Vec::new();
    root.open_file("NTLDR")
        .unwrap()
        .read_to_end(&mut got_ntldr)
        .unwrap();
    assert_eq!(got_ntldr, setupldr);

    let mut got_ntdetect = Vec::new();
    root.open_file("NTDETECT.COM")
        .unwrap()
        .read_to_end(&mut got_ntdetect)
        .unwrap();
    assert_eq!(got_ntdetect, ntdetect);

    let mut got_txtsetup = Vec::new();
    root.open_file("TXTSETUP.SIF")
        .unwrap()
        .read_to_end(&mut got_txtsetup)
        .unwrap();
    let txt_str = String::from_utf8_lossy(&got_txtsetup);
    assert!(txt_str.contains("BootPath = \\$WIN_NT$.~BT\\"));
    assert!(txt_str.contains("SetupSourcePath = \"\\\""));

    // Verify `$WIN_NT$.~BT/TXTSETUP.SIF` and boot files were staged
    let mut bt_txt = Vec::new();
    root.open_file("$WIN_NT$.~BT/TXTSETUP.SIF")
        .unwrap()
        .read_to_end(&mut bt_txt)
        .unwrap();
    assert_eq!(bt_txt, got_txtsetup);

    let mut bt_ntdetect = Vec::new();
    root.open_file("$WIN_NT$.~BT/NTDETECT.COM")
        .unwrap()
        .read_to_end(&mut bt_ntdetect)
        .unwrap();
    assert_eq!(bt_ntdetect, ntdetect);
}

#[test]
fn patch_txtsetup_sif_sets_usb_bootpath_and_source_path() {
    use beagle_core::windows::patch_txtsetup_sif;

    let sample = b"[SetupData]\r\nSetupSourcePath = \"\\I386\"\r\nMajorVersion = 5\r\n[Other]\r\nFoo = 1\r\n";
    let patched = String::from_utf8(patch_txtsetup_sif(sample)).unwrap();
    assert!(patched.contains("SetupSourcePath = \"\\\"\r\n"));
    assert!(patched.contains("BootPath = \\$WIN_NT$.~BT\\\r\n"));
    assert!(patched.contains("[Other]\r\nFoo = 1\r\n"));
}

#[test]
fn hybrid_iso_with_2048_byte_sector_gpt_detected_as_raw_mode() {
    let dir = TempDir::new().unwrap();
    let mut iso = vec![0u8; 64 * 1024];
    // GPT header at 2048-byte LBA 1 (used by some Linux xorriso hybrid ISOs)
    iso[2048..2056].copy_from_slice(b"EFI PART");
    // ISO9660 PVD at sector 16 (offset 32768)
    iso[32768] = 1;
    iso[32769..32774].copy_from_slice(b"CD001");
    iso[32768 + 40..32768 + 51].copy_from_slice(b"UBUNTU_TEST");

    let path = dir.path().join("ubuntu_hybrid.iso");
    fs::write(&path, &iso).unwrap();

    let info = inspect_image(&path).unwrap();
    assert!(info.has_gpt);
    assert!(info.has_iso9660);
    assert_eq!(info.kind, ImageKind::HybridIso);
    assert_eq!(
        info.recommended_mode,
        beagle_core::image::RecommendedFlashMode::Raw
    );
}

#[test]
fn windows_unattend_xml_generation_validation_and_iso_verification() {
    use beagle_core::WindowsUnattendOptions;

    // Invalid username rejected
    let bad = WindowsUnattendOptions {
        local_account: Some("bad/user".into()),
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    let too_long = WindowsUnattendOptions {
        local_account: Some("a_very_long_username_over_20".into()),
        ..Default::default()
    };
    assert!(too_long.validate().is_err());

    // Valid full preset + local user
    let mut unattend = WindowsUnattendOptions::recommended_bypasses();
    unattend.local_account = Some("Admin&1".into());
    let xml = unattend.generate_xml("amd64").unwrap().unwrap();
    assert!(xml.contains("BypassTPMCheck"));
    assert!(xml.contains("BypassSecureBootCheck"));
    assert!(xml.contains("BypassRAMCheck"));
    assert!(xml.contains("BypassNRO"));
    assert!(xml.contains("PreventDeviceEncryption"));
    assert!(xml.contains("<ProtectYourPC>3</ProtectYourPC>"));
    assert!(xml.contains("<Name>Admin&amp;1</Name>"));

    // End-to-end: flash synthetic Windows ISO with autounattend.xml and verify read-back
    let dir = TempDir::new().unwrap();
    let efi_payload = b"MZ_FAKE_BOOTX64_EFI_BINARY";
    let boot_wim = build_synthetic_wim(1, 2048);
    let install_wim = build_synthetic_wim(2, 4096);
    let iso_bytes =
        build_synthetic_windows_udf_iso("WIN11_UNATT", efi_payload, &boot_wim, &install_wim);
    let iso_path = dir.path().join("win11_unatt.iso");
    fs::write(&iso_path, &iso_bytes).unwrap();

    let usb_path = dir.path().join("unatt_usb.bin");
    let mock = MockDevice::create("usb_unatt", &usb_path, 64 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);
    let engine = FlashEngine::new(&backend);

    let opts = FlashOptions {
        mode: FlashMode::Auto,
        windows_unattend: unattend,
        verify: true,
        ..FlashOptions::default()
    };
    let report = engine
        .flash(
            &iso_path,
            "usb_unatt",
            &opts,
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(report.verified);

    // Confirm autounattend.xml exists on FAT32 root
    let total_lbas = (64 * 1024 * 1024u64) / 512;
    let start_lba = 2048u64;
    let last_usable_lba = total_lbas - 1 - 32 - 1;
    let layout = PartitionLayout {
        scheme: PartitionScheme::Gpt,
        sector_size: 512,
        start_lba,
        sector_count: last_usable_lba - start_lba + 1,
        byte_offset: start_lba * 512,
        byte_length: (last_usable_lba - start_lba + 1) * 512,
        mbr_disk_signature: None,
    };
    let mut handle = backend.open_rw(&mock.info).unwrap();
    let fat = FileSystem::new(
        AlignedPartitionIo::new(&mut *handle, &layout),
        FsOptions::new(),
    )
    .unwrap();
    let mut written_xml = String::new();
    fat.root_dir()
        .open_file("autounattend.xml")
        .unwrap()
        .read_to_string(&mut written_xml)
        .unwrap();
    assert_eq!(written_xml, xml);
}

#[test]
fn verify_fat32_files_detects_corrupted_file_byte() {
    use beagle_core::flash::verify::{ExpectedFatFile, ExpectedFileCheck, verify_fat32_files};
    use beagle_core::partition::create_single_partition;
    use beagle_core::partition::fat32::{create_fat_file, format_and_open_fat32};

    let dir = TempDir::new().unwrap();
    let usb_path = dir.path().join("corrupt_fat.bin");
    let mock = MockDevice::create("usb_cf", &usb_path, 48 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);

    let payload = b"TRUSTED_PAYLOAD_DATA_12345";
    let layout = {
        let mut handle = backend.open_rw(&mock.info).unwrap();
        let layout =
            create_single_partition(&mut *handle, PartitionScheme::Gpt, "VERIFY_TEST").unwrap();
        let fs = format_and_open_fat32(&mut *handle, &layout, "VERIFY_TEST").unwrap();
        let mut f = create_fat_file(&fs, "test.bin").unwrap();
        f.write_all(payload).unwrap();
        f.flush().unwrap();
        drop(f);
        fs.unmount().unwrap();
        handle.sync_all_data().unwrap();
        layout
    };

    // Corrupt `test.bin` directly on the FAT32 volume
    {
        let mut handle = backend.open_rw(&mock.info).unwrap();
        let fs = FileSystem::new(
            AlignedPartitionIo::new(&mut *handle, &layout),
            FsOptions::new(),
        )
        .unwrap();
        let mut f = fs.root_dir().open_file("test.bin").unwrap();
        f.write_all(b"X").unwrap();
        f.flush().unwrap();
        drop(f);
        fs.unmount().unwrap();
        handle.sync_all_data().unwrap();
    }

    let expected = vec![ExpectedFatFile {
        path: "test.bin".into(),
        size: payload.len() as u64,
        check: ExpectedFileCheck::FullSha256(
            "0000000000000000000000000000000000000000000000000000000000000000".into(),
        ),
    }];
    let err = verify_fat32_files(
        &backend,
        &mock.info,
        &layout,
        &expected,
        &NoopProgress,
        &CancelToken::new(),
    )
    .unwrap_err();
    assert!(matches!(err, BeagleError::VerificationFailed { .. }));
}

#[test]
fn xpress_huffman_decompresses_literals_matches_and_extended_lengths() {
    use beagle_core::windows::xpress_decompress_chunk;

    // Build a minimal valid MS-XCA XPRESS-Huffman stream using a 9-bit fixed-length canonical code
    // for all 512 symbols (every symbol has length 9 -> code == sym!).
    let mut slot_q = std::collections::VecDeque::new();
    let mut out = vec![0x99u8; 256]; // 512 nibbles, all = 9 bits
    slot_q.push_back(out.len());
    out.extend_from_slice(&[0, 0]);
    slot_q.push_back(out.len());
    out.extend_from_slice(&[0, 0]);

    let mut cur_word = 0u16;
    let mut bits_in_word = 0u32;
    let mut extra_bits: i32 = 16;
    let mut active_slot = slot_q.pop_front().unwrap();

    let push_bits = |val: u32,
                     n: u32,
                     out: &mut Vec<u8>,
                     slot_q: &mut std::collections::VecDeque<usize>,
                     active_slot: &mut usize,
                     cur_word: &mut u16,
                     bits_in_word: &mut u32,
                     extra_bits: &mut i32| {
        for i in (0..n).rev() {
            *cur_word = (*cur_word << 1) | (((val >> i) & 1) as u16);
            *bits_in_word += 1;
            if *bits_in_word == 16 {
                out[*active_slot..*active_slot + 2].copy_from_slice(&cur_word.to_le_bytes());
                *cur_word = 0;
                *bits_in_word = 0;
                *active_slot = slot_q.pop_front().unwrap();
            }
        }
        *extra_bits -= n as i32;
        if *extra_bits < 0 {
            let s = out.len();
            out.extend_from_slice(&[0, 0]);
            slot_q.push_back(s);
            *extra_bits += 16;
        }
    };

    // Encode:
    // 1. Literals "ABCD"
    for &b in b"ABCD" {
        push_bits(
            b as u32,
            9,
            &mut out,
            &mut slot_q,
            &mut active_slot,
            &mut cur_word,
            &mut bits_in_word,
            &mut extra_bits,
        );
    }
    // 2. Short overlapping match: offset=4 (off_bits=2, extra=0), len=8 (len_nib=5) -> "ABCDABCD"
    let sym_short = 256 + (2 << 4) + 5;
    push_bits(
        sym_short,
        9,
        &mut out,
        &mut slot_q,
        &mut active_slot,
        &mut cur_word,
        &mut bits_in_word,
        &mut extra_bits,
    );
    push_bits(
        0,
        2,
        &mut out,
        &mut slot_q,
        &mut active_slot,
        &mut cur_word,
        &mut bits_in_word,
        &mut extra_bits,
    );
    // 3. Extended 1-byte match: offset=1 (off_bits=0), len=20 (len_nib=15, raw byte=2 -> 2+15+3=20)
    let sym_ext1 = 256 + 15;
    push_bits(
        sym_ext1,
        9,
        &mut out,
        &mut slot_q,
        &mut active_slot,
        &mut cur_word,
        &mut bits_in_word,
        &mut extra_bits,
    );
    out.push(2u8); // +15+3 = 20 repeats of 'D'
    // 4. Extended 2-byte match: offset=4 (off_bits=2, extra=0), len=300 (len_nib=15, raw 255, u16=297 -> 297+3=300)
    let sym_ext2 = 256 + (2 << 4) + 15;
    push_bits(
        sym_ext2,
        9,
        &mut out,
        &mut slot_q,
        &mut active_slot,
        &mut cur_word,
        &mut bits_in_word,
        &mut extra_bits,
    );
    out.push(255u8);
    out.extend_from_slice(&297u16.to_le_bytes());
    push_bits(
        0,
        2,
        &mut out,
        &mut slot_q,
        &mut active_slot,
        &mut cur_word,
        &mut bits_in_word,
        &mut extra_bits,
    );

    // Flush final partial word
    if bits_in_word > 0 {
        cur_word <<= 16 - bits_in_word;
        out[active_slot..active_slot + 2].copy_from_slice(&cur_word.to_le_bytes());
    }

    let mut expected = Vec::new();
    expected.extend_from_slice(b"ABCDABCDABCD");
    expected.extend(std::iter::repeat_n(b'D', 20));
    expected.extend(std::iter::repeat_n(b'D', 300));

    let mut decoded = Vec::new();
    xpress_decompress_chunk(&out, expected.len(), &mut decoded).unwrap();
    assert_eq!(decoded, expected);
}

#[test]
fn lzms_decompresses_range_coded_adaptive_huffman_stream() {
    use beagle_core::windows::lzms_decompress_chunk;

    // Encode a 10-byte literal sequence ("BEAGLELZMS") using exact MS-WIM LZMS encoding:
    // - Forward range coder: 10 zero bits (all literals) with initial prob 48/64 -> code = 0x0000_0000
    //   (since code=0 is always < bound, every bit decodes as 0 cleanly!)
    // - Backwards 16-bit LE bitstream: 10 uniform 8-bit literal symbols (initial adaptive literal
    //   tree has 256 uniform symbols -> exact 8-bit canonical codes `code == sym`!).
    let payload = b"BEAGLELZMS";
    let mut comp = vec![0u8; 8]; // 8 zero bytes for forward range coder (code = 0)

    // Pack the 10 literal bytes MSB-first into 16-bit LE words, then append in reverse word order
    // so the backwards 16-bit reader reads payload[0], payload[1], ..., payload[9]!
    let mut words = Vec::new();
    for pair in payload.chunks(2) {
        let hi = pair[0] as u16;
        let lo = if pair.len() > 1 { pair[1] as u16 } else { 0 };
        words.push((hi << 8) | lo);
    }
    for &w in words.iter().rev() {
        comp.extend_from_slice(&w.to_le_bytes());
    }

    let mut decoded = Vec::new();
    lzms_decompress_chunk(&comp, payload.len(), &mut decoded).unwrap();
    assert_eq!(decoded, payload);
}

#[test]
fn windows_xp_hardening_generates_migrate_inf_and_usb_boot_bus_extenders() {
    use beagle_core::windows::{generate_migrate_inf, patch_txtsetup_sif};

    // 1. Verify 12-byte MountedDevices binary key in migrate.inf
    let mig = generate_migrate_inf([0x12, 0x34, 0x56, 0x78], 0x0010_0000, 'u');
    assert!(mig.contains("Signature = \"$Windows NT$\""));
    assert!(mig.contains("\"\\DosDevices\\U:\",0x00030001,12,34,56,78,00,00,10,00,00,00,00,00"));

    // 2. Verify TXTSETUP.SIF hardening injects missing USB boot-start entries without duplicating existing ones
    let orig = b"[SetupData]\r\nSetupSourcePath = \"\\\"\r\n\r\n[BootBusExtenders.Load]\r\npci = pci.sys\r\nusbstor = usbstor.sys\r\n\r\n[BootBusExtenders]\r\npci = \"PCI Bus Driver\",files.pci,pci\r\n";
    let patched = String::from_utf8(patch_txtsetup_sif(orig)).unwrap();
    assert!(patched.contains("BootPath = \\$WIN_NT$.~BT\\"));
    assert!(patched.contains("usbehci = usbehci.sys"));
    assert!(patched.contains("usbohci = usbohci.sys"));
    assert!(patched.contains("usbuhci = usbuhci.sys"));
    assert!(patched.contains("usbhub = usbhub.sys"));
    // usbstor was already in [BootBusExtenders.Load], so it should appear only once
    assert_eq!(patched.matches("usbstor = usbstor.sys").count(), 1);
    assert!(patched.contains("usbstor = \"USB Storage Class Driver\",files.usbstor,usbstor"));
}

#[test]
fn exfat_dual_partition_flash_verify_and_corruption_detection() {
    use beagle_core::IsoFilesystem;
    use beagle_core::flash::verify::{ExpectedFatFile, ExpectedFileCheck, verify_exfat_files};
    use beagle_core::partition::exfat::ExFatReader;
    use beagle_core::partition::{
        EFI_SYSTEM_PARTITION_GUID, MICROSOFT_BASIC_DATA_GUID, UEFI_EXFAT_BOOTX64_EFI,
    };

    let dir = TempDir::new().unwrap();
    let iso_path = dir.path().join("win_exfat_test.iso");
    let efi_payload = b"MZ_WINDOWS_BOOTMGFW_EXFAT_TEST".to_vec();
    let boot_wim = build_synthetic_wim(1, 2048);
    let install_wim = build_synthetic_wim(2, 512 * 1024);
    let iso_bytes =
        build_synthetic_windows_udf_iso("WIN11_EXFAT", &efi_payload, &boot_wim, &install_wim);
    fs::write(&iso_path, &iso_bytes).unwrap();

    let usb_path = dir.path().join("mock_usb_exfat.bin");
    let mock = MockDevice::create("usb_exfat", &usb_path, 48 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);

    let mut opts = FlashOptions {
        mode: FlashMode::Iso,
        partition_scheme: Some(PartitionScheme::Gpt),
        iso_filesystem: IsoFilesystem::Exfat,
        verify: true,
        ..FlashOptions::default()
    };
    opts.windows_unattend = beagle_core::WindowsUnattendOptions::recommended_bypasses();

    let report = FlashEngine::new(&backend)
        .flash(
            &iso_path,
            "usb_exfat",
            &opts,
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(report.verified);
    assert_eq!(report.filesystem, Some(IsoFilesystem::Exfat));
    assert_eq!(report.wim_parts_created, None);

    // Inspect GPT partition entries (Entry 0 = Basic Data exFAT, Entry 1 = 2 MiB UEFI ESP)
    let mut raw = File::open(&usb_path).unwrap();
    raw.seek(SeekFrom::Start(2 * 512)).unwrap();
    let mut entries = [0u8; 256];
    raw.read_exact(&mut entries).unwrap();

    assert_eq!(&entries[0..16], &MICROSOFT_BASIC_DATA_GUID.to_bytes_le());
    assert_eq!(&entries[128..144], &EFI_SYSTEM_PARTITION_GUID.to_bytes_le());

    let data_start = u64::from_le_bytes(entries[32..40].try_into().unwrap());
    let data_end = u64::from_le_bytes(entries[40..48].try_into().unwrap());
    let esp_start = u64::from_le_bytes(entries[160..168].try_into().unwrap());
    let esp_end = u64::from_le_bytes(entries[168..176].try_into().unwrap());

    let data_layout = PartitionLayout {
        scheme: PartitionScheme::Gpt,
        sector_size: 512,
        start_lba: data_start,
        sector_count: data_end - data_start + 1,
        byte_offset: data_start * 512,
        byte_length: (data_end - data_start + 1) * 512,
        mbr_disk_signature: None,
    };
    let esp_layout = PartitionLayout {
        scheme: PartitionScheme::Gpt,
        sector_size: 512,
        start_lba: esp_start,
        sector_count: esp_end - esp_start + 1,
        byte_offset: esp_start * 512,
        byte_length: (esp_end - esp_start + 1) * 512,
        mbr_disk_signature: None,
    };

    // 1. Read back files from exFAT partition
    {
        let mut handle = backend.open_ro(&mock.info).unwrap();
        let mut exfat = ExFatReader::open(&mut *handle, &data_layout).unwrap();
        assert_eq!(
            exfat.read_file_to_vec("efi/boot/bootx64.efi").unwrap(),
            efi_payload
        );
        assert_eq!(
            exfat.read_file_to_vec("sources/boot.wim").unwrap(),
            boot_wim
        );
        assert_eq!(
            exfat.read_file_to_vec("sources/install.wim").unwrap(),
            install_wim
        );
        let unattend =
            String::from_utf8(exfat.read_file_to_vec("autounattend.xml").unwrap()).unwrap();
        assert!(unattend.contains("BypassTPMCheck"));
    }

    // 2. Verify trailing 2 MiB FAT12 ESP contains our embedded pure-Rust UEFI exFAT chainloader
    {
        let mut handle = backend.open_ro(&mock.info).unwrap();
        let esp_fs = FileSystem::new(
            AlignedPartitionIo::new(&mut *handle, &esp_layout),
            FsOptions::new(),
        )
        .unwrap();
        let mut got_efi = Vec::new();
        esp_fs
            .root_dir()
            .open_file("EFI/BOOT/BOOTX64.EFI")
            .unwrap()
            .read_to_end(&mut got_efi)
            .unwrap();
        assert_eq!(got_efi, UEFI_EXFAT_BOOTX64_EFI);
    }

    // 3. Verify `verify_exfat_files` catches digest mismatch
    let bad = vec![ExpectedFatFile {
        path: "sources/boot.wim".into(),
        size: boot_wim.len() as u64,
        check: ExpectedFileCheck::FullSha256(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
        ),
    }];
    let err = verify_exfat_files(
        &backend,
        &mock.info,
        &data_layout,
        &bad,
        &NoopProgress,
        &CancelToken::new(),
    )
    .unwrap_err();
    assert!(matches!(err, BeagleError::VerificationFailed { .. }));
}

#[test]
fn disk_check_quick_and_full_pass_on_healthy_device() {
    use beagle_core::{DiskCheckMode, DiskCheckOptions, DiskChecker};

    let dir = TempDir::new().unwrap();
    let usb_path = dir.path().join("healthy_usb.bin");
    let mock = MockDevice::create("usb_ok", &usb_path, 16 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock]);
    let checker = DiskChecker::new(&backend);

    // Quick fake-capacity probe
    let quick = checker
        .check(
            "usb_ok",
            &DiskCheckOptions {
                mode: DiskCheckMode::QuickFakeCapacity,
                ..Default::default()
            },
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(quick.passed);
    assert!(!quick.fake_capacity_detected);
    assert!(!quick.wrap_around_detected);
    assert_eq!(quick.bad_block_count, 0);
    assert!(quick.blocks_tested >= 64);

    // Full 2-pass bad-block scan
    let full = checker
        .check(
            "usb_ok",
            &DiskCheckOptions {
                mode: DiskCheckMode::FullBadBlocks { passes: 2 },
                ..Default::default()
            },
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(full.passed);
    assert_eq!(full.bad_block_count, 0);
    assert_eq!(full.bytes_tested, 2 * 16 * 1024 * 1024);
}

#[test]
fn disk_check_detects_counterfeit_wrap_around_and_silent_drop_and_bit_flip() {
    use beagle_core::device::{BlockDevice, BusType, DeviceFilter, DeviceHandle};
    use beagle_core::{BadBlockKind, DiskCheckMode, DiskCheckOptions, DiskChecker};
    use std::sync::{Arc, Mutex};

    enum FaultModel {
        /// Counterfeit flash controller wrapping writes modulo `real_size`.
        WrapAround { real_size: usize },
        /// Counterfeit flash controller silently discarding writes at or past `real_size`.
        SilentDrop { real_size: usize },
        /// Healthy storage with a single flipped bit at `corrupt_byte_offset` on read.
        SingleBitFlip { corrupt_byte_offset: usize },
    }

    struct FaultyHandle {
        mem: Arc<Mutex<Vec<u8>>>,
        reported_size: u64,
        pos: u64,
        fault: Arc<FaultModel>,
    }

    impl Read for FaultyHandle {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let avail = self.reported_size.saturating_sub(self.pos) as usize;
            let n = buf.len().min(avail);
            {
                let mem = self.mem.lock().unwrap();
                match &*self.fault {
                    FaultModel::WrapAround { real_size } => {
                        for (i, slot) in buf[..n].iter_mut().enumerate() {
                            let idx = (self.pos as usize + i) % *real_size;
                            *slot = mem[idx];
                        }
                    }
                    FaultModel::SilentDrop { real_size } => {
                        for (i, slot) in buf[..n].iter_mut().enumerate() {
                            let off = self.pos as usize + i;
                            *slot = if off < *real_size { mem[off] } else { 0 };
                        }
                    }
                    FaultModel::SingleBitFlip {
                        corrupt_byte_offset,
                    } => {
                        let start = self.pos as usize;
                        buf[..n].copy_from_slice(&mem[start..start + n]);
                        drop(mem);
                        if *corrupt_byte_offset >= start && *corrupt_byte_offset < start + n {
                            buf[*corrupt_byte_offset - start] ^= 0x01;
                        }
                    }
                }
            }
            self.pos += n as u64;
            Ok(n)
        }
    }

    impl Write for FaultyHandle {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let avail = self.reported_size.saturating_sub(self.pos) as usize;
            let n = buf.len().min(avail);
            {
                let mut mem = self.mem.lock().unwrap();
                match &*self.fault {
                    FaultModel::WrapAround { real_size } => {
                        for (i, &b) in buf[..n].iter().enumerate() {
                            let idx = (self.pos as usize + i) % *real_size;
                            mem[idx] = b;
                        }
                    }
                    FaultModel::SilentDrop { real_size } => {
                        for (i, &b) in buf[..n].iter().enumerate() {
                            let off = self.pos as usize + i;
                            if off < *real_size {
                                mem[off] = b;
                            }
                        }
                    }
                    FaultModel::SingleBitFlip { .. } => {
                        let start = self.pos as usize;
                        mem[start..start + n].copy_from_slice(&buf[..n]);
                    }
                }
            }
            self.pos += n as u64;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Seek for FaultyHandle {
        fn seek(&mut self, style: SeekFrom) -> std::io::Result<u64> {
            let next = match style {
                SeekFrom::Start(p) => p as i64,
                SeekFrom::Current(d) => self.pos as i64 + d,
                SeekFrom::End(d) => self.reported_size as i64 + d,
            };
            self.pos = next.max(0) as u64;
            Ok(self.pos)
        }
    }

    impl DeviceHandle for FaultyHandle {
        fn size_bytes(&self) -> u64 {
            self.reported_size
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn sync_all_data(&mut self) -> beagle_core::Result<()> {
            Ok(())
        }
    }

    struct FaultyBackend {
        dev: BlockDevice,
        mem: Arc<Mutex<Vec<u8>>>,
        fault: Arc<FaultModel>,
    }

    impl DeviceBackend for FaultyBackend {
        fn list_devices(&self, filter: &DeviceFilter) -> beagle_core::Result<Vec<BlockDevice>> {
            if filter.matches(&self.dev) {
                Ok(vec![self.dev.clone()])
            } else {
                Ok(Vec::new())
            }
        }
        fn unmount(&self, _: &BlockDevice) -> beagle_core::Result<()> {
            Ok(())
        }
        fn open_rw(&self, _: &BlockDevice) -> beagle_core::Result<Box<dyn DeviceHandle>> {
            Ok(Box::new(FaultyHandle {
                mem: Arc::clone(&self.mem),
                reported_size: self.dev.size_bytes,
                pos: 0,
                fault: Arc::clone(&self.fault),
            }))
        }
        fn open_ro(&self, _: &BlockDevice) -> beagle_core::Result<Box<dyn DeviceHandle>> {
            self.open_rw(&self.dev)
        }
        fn reread_partitions(&self, _: &BlockDevice) -> beagle_core::Result<()> {
            Ok(())
        }
        fn eject(&self, _: &BlockDevice) -> beagle_core::Result<()> {
            Ok(())
        }
    }

    let make_dev = |size: u64| BlockDevice {
        id: "fake0".into(),
        device_path: PathBuf::from("/dev/fake0"),
        raw_path: PathBuf::from("/dev/rfake0"),
        name: "Counterfeit USB".into(),
        size_bytes: size,
        sector_size: 512,
        bus_type: BusType::Usb,
        is_removable: true,
        is_system: false,
        is_read_only: false,
        is_virtual: false,
        mount_points: Vec::new(),
    };

    // 1. Wrap-around fake drive: reports 32 MiB, actually wraps at 8 MiB
    let wrap_backend = FaultyBackend {
        dev: make_dev(32 * 1024 * 1024),
        mem: Arc::new(Mutex::new(vec![0u8; 8 * 1024 * 1024])),
        fault: Arc::new(FaultModel::WrapAround {
            real_size: 8 * 1024 * 1024,
        }),
    };
    let wrap_rep = DiskChecker::new(&wrap_backend)
        .check(
            "fake0",
            &DiskCheckOptions::default(),
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(!wrap_rep.passed);
    assert!(wrap_rep.fake_capacity_detected);
    assert!(wrap_rep.wrap_around_detected);
    assert!(
        wrap_rep
            .bad_blocks
            .iter()
            .any(|b| matches!(b.kind, BadBlockKind::WrapAround { .. }))
    );

    // 2. Silent-drop fake drive: reports 32 MiB, drops writes past 4 MiB
    let drop_backend = FaultyBackend {
        dev: make_dev(32 * 1024 * 1024),
        mem: Arc::new(Mutex::new(vec![0u8; 4 * 1024 * 1024])),
        fault: Arc::new(FaultModel::SilentDrop {
            real_size: 4 * 1024 * 1024,
        }),
    };
    let drop_rep = DiskChecker::new(&drop_backend)
        .check(
            "fake0",
            &DiskCheckOptions::default(),
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(!drop_rep.passed);
    assert!(drop_rep.fake_capacity_detected);
    assert!(!drop_rep.wrap_around_detected);
    assert_eq!(drop_rep.estimated_real_bytes, Some(4 * 1024 * 1024));

    // 3. Single-bit NAND corruption in full scan
    let flip_backend = FaultyBackend {
        dev: make_dev(4 * 1024 * 1024),
        mem: Arc::new(Mutex::new(vec![0u8; 4 * 1024 * 1024])),
        fault: Arc::new(FaultModel::SingleBitFlip {
            corrupt_byte_offset: 2 * 1024 * 1024 + 512,
        }),
    };
    let flip_rep = DiskChecker::new(&flip_backend)
        .check(
            "fake0",
            &DiskCheckOptions {
                mode: DiskCheckMode::FullBadBlocks { passes: 1 },
                ..Default::default()
            },
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(!flip_rep.passed);
    assert_eq!(flip_rep.bad_block_count, 1);
    assert_eq!(flip_rep.bad_blocks[0].offset_bytes, 2 * 1024 * 1024);
    assert_eq!(flip_rep.bad_blocks[0].kind, BadBlockKind::BitCorruption);
}

#[test]
fn ext4_formatter_and_hybrid_persistence_partition_mbr_and_gpt() {
    use beagle_core::partition::ext4::{
        LINUX_FILESYSTEM_DATA_GUID, append_linux_persistence_partition,
    };

    let dir = TempDir::new().unwrap();

    // 1. Test hybrid MBR Linux ISO -> appends type 0x83 ext4 'persistence' with /persistence.conf
    let mbr_iso_path = dir.path().join("debian_live.iso");
    let mut iso_bytes = vec![0u8; 4 * 1024 * 1024];
    // Synthetic hybrid MBR partition 0 covering 4 MiB
    iso_bytes[446] = 0x80;
    iso_bytes[450] = 0x17;
    iso_bytes[454..458].copy_from_slice(&0u32.to_le_bytes());
    iso_bytes[458..462].copy_from_slice(&8192u32.to_le_bytes());
    iso_bytes[510] = 0x55;
    iso_bytes[511] = 0xAA;
    // ISO9660 PVD at sector 16 so inspect_image sees HybridIso
    let pvd = 16 * 2048;
    iso_bytes[pvd] = 1;
    iso_bytes[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
    iso_bytes[pvd + 6] = 1;
    iso_bytes[pvd + 40..pvd + 50].copy_from_slice(b"DEBIAN_13 ");
    fs::write(&mbr_iso_path, &iso_bytes).unwrap();

    let usb_path = dir.path().join("usb_persist_mbr.bin");
    let mock = MockDevice::create("usb_pmbr", &usb_path, 48 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock]);

    let opts = FlashOptions {
        mode: FlashMode::Auto,
        persist_mib: Some(24),
        verify: true,
        ..FlashOptions::default()
    };
    let report = FlashEngine::new(&backend)
        .flash(
            &mbr_iso_path,
            "usb_pmbr",
            &opts,
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(report.verified);
    assert_eq!(report.persistence_bytes, Some(24 * 1024 * 1024));

    // Verify MBR slot 1 has type 0x83 and points to a valid ext4 superblock labeled 'persistence'
    let mut raw = File::open(&usb_path).unwrap();
    let mut mbr = [0u8; 512];
    raw.read_exact(&mut mbr).unwrap();
    assert_eq!(mbr[446 + 16 + 4], 0x83);
    let p_start = u32::from_le_bytes(mbr[446 + 16 + 8..446 + 16 + 12].try_into().unwrap()) as u64;
    let mut sb = [0u8; 1024];
    raw.seek(SeekFrom::Start(p_start * 512 + 1024)).unwrap();
    raw.read_exact(&mut sb).unwrap();
    assert_eq!(u16::from_le_bytes([sb[0x38], sb[0x39]]), 0xEF53); // ext4 magic
    assert_eq!(&sb[0x78..0x78 + 11], b"persistence");

    // 2. Test hybrid GPT disk -> appends Linux Filesystem Data GUID entry + relocates backup GPT
    let gpt_path = dir.path().join("usb_persist_gpt.bin");
    let mock_gpt = MockDevice::create("usb_pgpt", &gpt_path, 64 * 1024 * 1024).unwrap();
    let gpt_backend = MockBackend::new(vec![mock_gpt.clone()]);
    {
        let mut h = gpt_backend.open_rw(&mock_gpt.info).unwrap();
        // Create initial GPT spanning only the first 8 MiB (like a flashed Ubuntu ISO)
        let small = beagle_core::partition::create_single_partition(
            &mut *h,
            PartitionScheme::Gpt,
            "UBUNTU",
        )
        .unwrap();
        // Shrink GPT entry 0 end_lba to 16383 (8 MiB) so remaining 56 MiB is free
        h.seek(SeekFrom::Start(2 * 512 + 40)).unwrap();
        h.write_all(&16383u64.to_le_bytes()).unwrap();
        let _ = small;

        let persist =
            append_linux_persistence_partition(&mut *h, 8 * 1024 * 1024, 32, "writable", false)
                .unwrap();
        assert_eq!(persist.byte_length, 32 * 1024 * 1024);
        h.sync_all_data().unwrap();
    }

    let mut graw = File::open(&gpt_path).unwrap();
    graw.seek(SeekFrom::Start(2 * 512 + 128)).unwrap();
    let mut entry1 = [0u8; 128];
    graw.read_exact(&mut entry1).unwrap();
    assert_eq!(&entry1[0..16], &LINUX_FILESYSTEM_DATA_GUID.to_bytes_le());
    let g_start = u64::from_le_bytes(entry1[32..40].try_into().unwrap());
    let mut gsb = [0u8; 1024];
    graw.seek(SeekFrom::Start(g_start * 512 + 1024)).unwrap();
    graw.read_exact(&mut gsb).unwrap();
    assert_eq!(u16::from_le_bytes([gsb[0x38], gsb[0x39]]), 0xEF53);
    assert_eq!(&gsb[0x78..0x78 + 8], b"writable");
}

#[test]
fn syslinux_cfg_parser_and_non_hybrid_linux_bios_staging() {
    use beagle_core::linux_boot::{build_bglinux_cfg, parse_syslinux_cfg};
    use beagle_core::partition::bios::{
        BGLINUX_LOADER_BIN, STAGE2_LOAD_SEG_OFFSET, STAGE2_TARGET_NAME_OFFSET,
    };

    // 1. Unit-test ISOLINUX / SYSLINUX config parsing
    let cfg_text = r#"
        UI vesamenu.c32
        DEFAULT live
        LABEL memtest
            KERNEL /boot/memtest.bin
        LABEL live
            KERNEL /boot/vmlinuz-lts
            INITRD /boot/initramfs-lts
            APPEND modules=loop,squashfs quiet console=tty0
    "#;
    let parsed = parse_syslinux_cfg(cfg_text, "boot/syslinux").unwrap();
    assert_eq!(parsed.label, "live");
    assert_eq!(parsed.kernel_path, "boot/vmlinuz-lts");
    assert_eq!(parsed.initrd_path.as_deref(), Some("boot/initramfs-lts"));
    assert!(parsed.cmdline.contains("modules=loop,squashfs"));

    let bin_cfg = build_bglinux_cfg(true, &parsed.cmdline, 0x0400_0000);
    assert_eq!(&bin_cfg[0..4], b"BGLX");
    assert_eq!(&bin_cfg[4..15], b"BGLKERN BIN");
    assert_eq!(&bin_cfg[15..26], b"BGLINIT IMG");

    // 2. End-to-end non-hybrid Linux ISO extraction & Stage-2 VBR verification
    let dir = TempDir::new().unwrap();
    let iso_path = dir.path().join("nonhybrid_linux.iso");
    let fake_vmlinuz = b"FAKE_LINUX_BZIMAGE_PAYLOAD_DATA";
    let fake_initrd = b"FAKE_INITRD_CPIO_GZ_PAYLOAD";
    let iso_cfg =
        b"DEFAULT linux\nLABEL linux\n  KERNEL /vmlinuz\n  APPEND initrd=/initrd.gz quiet\n";

    // Build minimal ISO9660 with root vmlinuz, initrd.gz, and syslinux.cfg (no hybrid MBR)
    let iso_bytes = build_synthetic_iso9660_files(
        "TINYLINUX",
        &[
            ("SYSLINUX.CFG", iso_cfg),
            ("VMLINUZ", fake_vmlinuz),
            ("INITRD.GZ", fake_initrd),
        ],
    );
    fs::write(&iso_path, &iso_bytes).unwrap();

    let usb_path = dir.path().join("usb_nonhybrid.bin");
    let mock = MockDevice::create("usb_nh", &usb_path, 48 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);

    let report = FlashEngine::new(&backend)
        .flash(
            &iso_path,
            "usb_nh",
            &FlashOptions::default(),
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(report.verified);
    assert_eq!(report.partition_scheme, Some(PartitionScheme::Mbr));
    assert_eq!(report.bios_boot_target, BiosBootTarget::LinuxBzImage);

    // Check Stage-2 VBR target name & load segment
    let mut raw = File::open(&usb_path).unwrap();
    let mut mbr = [0u8; 512];
    raw.read_exact(&mut mbr).unwrap();
    let start_lba = u32::from_le_bytes(mbr[454..458].try_into().unwrap()) as u64;
    let sectors = u32::from_le_bytes(mbr[458..462].try_into().unwrap()) as u64;
    raw.seek(SeekFrom::Start((start_lba + 2) * 512)).unwrap();
    let mut stage2 = [0u8; 512];
    raw.read_exact(&mut stage2).unwrap();
    assert_eq!(
        &stage2[STAGE2_TARGET_NAME_OFFSET..STAGE2_TARGET_NAME_OFFSET + 11],
        b"BGLINUX SYS"
    );
    assert_eq!(
        u16::from_le_bytes(
            stage2[STAGE2_LOAD_SEG_OFFSET..STAGE2_LOAD_SEG_OFFSET + 2]
                .try_into()
                .unwrap()
        ),
        0x2000
    );

    // Confirm BGLINUX.SYS, BGLINUX.CFG, BGLKERN.BIN, BGLINIT.IMG on FAT32
    let layout = PartitionLayout {
        scheme: PartitionScheme::Mbr,
        sector_size: 512,
        start_lba,
        sector_count: sectors,
        byte_offset: start_lba * 512,
        byte_length: sectors * 512,
        mbr_disk_signature: None,
    };
    let mut handle = backend.open_ro(&mock.info).unwrap();
    let fat = FileSystem::new(
        AlignedPartitionIo::new(&mut *handle, &layout),
        FsOptions::new(),
    )
    .unwrap();
    let mut got_loader = Vec::new();
    fat.root_dir()
        .open_file("BGLINUX.SYS")
        .unwrap()
        .read_to_end(&mut got_loader)
        .unwrap();
    assert_eq!(got_loader, BGLINUX_LOADER_BIN);
}

#[test]
fn freedos_usb_creation_builtin_shell_and_extra_files() {
    use beagle_core::partition::bios::{
        FREEDOS_STUB_KERNEL_BIN, STAGE2_LOAD_SEG_OFFSET, STAGE2_TARGET_NAME_OFFSET,
    };
    use beagle_core::{FreeDosOptions, create_freedos_usb};

    let dir = TempDir::new().unwrap();
    let extra_tool = dir.path().join("FLASHBIOS.ROM");
    fs::write(&extra_tool, b"ROM_IMAGE_PAYLOAD_XYZ").unwrap();

    let usb_path = dir.path().join("usb_freedos.bin");
    let mock = MockDevice::create("usb_dos", &usb_path, 48 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);

    let opts = FreeDosOptions {
        volume_label: "BIOS_FLASH".into(),
        extra_paths: vec![extra_tool],
        verify: true,
        ..Default::default()
    };
    let report = create_freedos_usb(
        &backend,
        "usb_dos",
        &opts,
        &NoopProgress,
        &CancelToken::new(),
    )
    .unwrap();
    assert!(report.verified);
    assert!(report.used_builtin_shell);
    assert_eq!(report.files_written, 3); // KERNEL.SYS, README.TXT, FLASHBIOS.ROM

    let mut raw = File::open(&usb_path).unwrap();
    let mut mbr = [0u8; 512];
    raw.read_exact(&mut mbr).unwrap();
    let start_lba = u32::from_le_bytes(mbr[454..458].try_into().unwrap()) as u64;
    let sectors = u32::from_le_bytes(mbr[458..462].try_into().unwrap()) as u64;
    raw.seek(SeekFrom::Start((start_lba + 2) * 512)).unwrap();
    let mut stage2 = [0u8; 512];
    raw.read_exact(&mut stage2).unwrap();
    assert_eq!(
        &stage2[STAGE2_TARGET_NAME_OFFSET..STAGE2_TARGET_NAME_OFFSET + 11],
        b"KERNEL  SYS"
    );
    assert_eq!(
        u16::from_le_bytes(
            stage2[STAGE2_LOAD_SEG_OFFSET..STAGE2_LOAD_SEG_OFFSET + 2]
                .try_into()
                .unwrap()
        ),
        0x0060
    );

    let layout = PartitionLayout {
        scheme: PartitionScheme::Mbr,
        sector_size: 512,
        start_lba,
        sector_count: sectors,
        byte_offset: start_lba * 512,
        byte_length: sectors * 512,
        mbr_disk_signature: None,
    };
    let mut handle = backend.open_ro(&mock.info).unwrap();
    let fat = FileSystem::new(
        AlignedPartitionIo::new(&mut *handle, &layout),
        FsOptions::new(),
    )
    .unwrap();
    let mut got_kern = Vec::new();
    fat.root_dir()
        .open_file("KERNEL.SYS")
        .unwrap()
        .read_to_end(&mut got_kern)
        .unwrap();
    assert_eq!(got_kern, FREEDOS_STUB_KERNEL_BIN);

    let mut got_rom = Vec::new();
    fat.root_dir()
        .open_file("FLASHBIOS.ROM")
        .unwrap()
        .read_to_end(&mut got_rom)
        .unwrap();
    assert_eq!(got_rom, b"ROM_IMAGE_PAYLOAD_XYZ");
}

fn build_synthetic_iso9660_files(volume_label: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    const SEC: usize = 2048;
    let root_lba: u32 = 18;
    let mut next_lba: u32 = 19;

    let mut root_dir = Vec::new();
    let push_dir_rec = |dir: &mut Vec<u8>, name: &[u8], lba: u32, size: u32, flags: u8| {
        let rec_len = (33 + name.len() + if name.len().is_multiple_of(2) { 1 } else { 0 }) as u8;
        let mut rec = vec![0u8; rec_len as usize];
        rec[0] = rec_len;
        rec[2..6].copy_from_slice(&lba.to_le_bytes());
        rec[6..10].copy_from_slice(&lba.to_be_bytes());
        rec[10..14].copy_from_slice(&size.to_le_bytes());
        rec[14..18].copy_from_slice(&size.to_be_bytes());
        rec[25] = flags;
        rec[28..30].copy_from_slice(&1u16.to_le_bytes());
        rec[30..32].copy_from_slice(&1u16.to_be_bytes());
        rec[32] = name.len() as u8;
        rec[33..33 + name.len()].copy_from_slice(name);
        dir.extend_from_slice(&rec);
    };

    push_dir_rec(&mut root_dir, &[0x00], root_lba, SEC as u32, 0x02);
    push_dir_rec(&mut root_dir, &[0x01], root_lba, SEC as u32, 0x02);

    let mut placed = Vec::new();
    for &(name, data) in files {
        let iso_name = format!("{name};1");
        let lba = next_lba;
        let secs = data.len().max(1).div_ceil(SEC) as u32;
        next_lba += secs;
        push_dir_rec(
            &mut root_dir,
            iso_name.as_bytes(),
            lba,
            data.len() as u32,
            0x00,
        );
        placed.push((lba, data));
    }

    let total_secs = next_lba as usize;
    let mut iso = vec![0u8; total_secs * SEC];

    // Primary Volume Descriptor at LBA 16
    let pvd = &mut iso[16 * SEC..17 * SEC];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    let lbl = volume_label.as_bytes();
    pvd[40..40 + lbl.len().min(32)].copy_from_slice(&lbl[..lbl.len().min(32)]);
    pvd[80..84].copy_from_slice(&(total_secs as u32).to_le_bytes());
    pvd[84..88].copy_from_slice(&(total_secs as u32).to_be_bytes());
    pvd[128..130].copy_from_slice(&(SEC as u16).to_le_bytes());
    pvd[130..132].copy_from_slice(&(SEC as u16).to_be_bytes());
    // Root directory record at offset 156 (34 bytes)
    pvd[156] = 34;
    pvd[158..162].copy_from_slice(&root_lba.to_le_bytes());
    pvd[162..166].copy_from_slice(&root_lba.to_be_bytes());
    pvd[166..170].copy_from_slice(&(SEC as u32).to_le_bytes());
    pvd[170..174].copy_from_slice(&(SEC as u32).to_be_bytes());
    pvd[181] = 0x02;
    pvd[188] = 1;

    // Terminator at LBA 17
    iso[17 * SEC] = 255;
    iso[17 * SEC + 1..17 * SEC + 6].copy_from_slice(b"CD001");
    iso[17 * SEC + 6] = 1;

    // Write root directory at LBA 18
    iso[root_lba as usize * SEC..root_lba as usize * SEC + root_dir.len()]
        .copy_from_slice(&root_dir);

    for (lba, data) in placed {
        iso[lba as usize * SEC..lba as usize * SEC + data.len()].copy_from_slice(data);
    }

    iso
}

#[test]
fn download_parsers_handle_ubuntu_debian_fedora_alpine_and_freedos() {
    use beagle_core::download::{
        parse_alpine_releases_yaml, parse_fedora_releases_json, parse_freedos_verify_txt,
        parse_sha256sums, sort_entries_newest_first,
    };
    use beagle_core::{DistroId, IsoArch, IsoDownloader};

    assert!(!IsoDownloader::catalog().is_empty());

    // 1. GNU SHA256SUMS (Ubuntu/Debian/Arch format with binary '*' and './' prefixes)
    let sums = "\
# comment line
a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 *ubuntu-24.04.3-desktop-amd64.iso
b1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 *ubuntu-24.04.5.1-desktop-amd64.iso
c1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 *ubuntu-24.04.4-desktop-amd64.iso
1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff  ./debian-13.0.0-amd64-netinst.iso
short_invalid_hash  ignored.iso
";
    let parsed = parse_sha256sums(sums);
    assert_eq!(parsed.len(), 4);
    let ubuntu_sorted = sort_entries_newest_first(
        parsed
            .iter()
            .filter(|(n, _)| n.starts_with("ubuntu-"))
            .cloned()
            .collect(),
    );
    assert_eq!(ubuntu_sorted[0].0, "ubuntu-24.04.5.1-desktop-amd64.iso");
    assert_eq!(ubuntu_sorted[1].0, "ubuntu-24.04.4-desktop-amd64.iso");
    assert_eq!(ubuntu_sorted[2].0, "ubuntu-24.04.3-desktop-amd64.iso");

    // 2. Fedora releases.json (chooses highest numeric stable version, ignores Beta)
    let fedora_json = r#"[
      {"version":"41","arch":"x86_64","link":"https://dl.fedoraproject.org/Fedora-Workstation-Live-x86_64-41-1.4.iso","variant":"Workstation","subvariant":"Workstation","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":"2400000000"},
      {"version":"42","arch":"x86_64","link":"https://dl.fedoraproject.org/Fedora-Workstation-Live-42-1.1.x86_64.iso","variant":"Workstation","subvariant":"Workstation","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":"2500000000"},
      {"version":"43 Beta","arch":"x86_64","link":"https://dl.fedoraproject.org/Fedora-Workstation-Live-43_Beta.iso","variant":"Workstation","subvariant":"Workstation","sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","size":"2600000000"}
    ]"#;
    let fed = parse_fedora_releases_json(
        fedora_json,
        "workstation",
        None,
        IsoArch::X86_64,
        "https://fedoraproject.org/releases.json",
    )
    .unwrap();
    assert_eq!(fed.distro, Some(DistroId::Fedora));
    assert_eq!(fed.version, "42");
    assert_eq!(fed.filename, "Fedora-Workstation-Live-42-1.1.x86_64.iso");
    assert_eq!(
        fed.sha256.as_deref(),
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    );
    assert_eq!(fed.expected_size, Some(2_500_000_000));

    // 3. Alpine latest-releases.yaml (including standalone '-' item markers as published upstream)
    let alpine_yaml = "\
---
-
  flavor: alpine-standard
  version: 3.21.3
  iso: alpine-standard-3.21.3-x86_64.iso
  size: 218103808
  sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
-
  flavor: alpine-extended
  version: 3.21.3
  iso: alpine-extended-3.21.3-x86_64.iso
  size: 890000000
  sha256: fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
";
    let alp = parse_alpine_releases_yaml(
        alpine_yaml,
        "extended",
        IsoArch::X86_64,
        "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64",
        "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml",
    )
    .unwrap();
    assert_eq!(alp.distro, Some(DistroId::Alpine));
    assert_eq!(alp.version, "3.21.3");
    assert_eq!(alp.filename, "alpine-extended-3.21.3-x86_64.iso");
    assert_eq!(alp.expected_size, Some(890_000_000));

    // 4. FreeDOS verify.txt (filters out MD5 and SHA512, keeps SHA256)
    let verify_txt = "\
# MD5:
0123456789abcdef0123456789abcdef  FD14-LiveCD.zip
# SHA256:
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  FD14-LiveCD.zip
# SHA512:
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  FD14-LiveCD.zip
";
    let fd = parse_freedos_verify_txt(verify_txt);
    assert_eq!(fd.len(), 1);
    assert_eq!(fd[0].0, "FD14-LiveCD.zip");
}

#[test]
fn iso_downloader_streams_resumes_verifies_and_rejects_corrupt_http() {
    use beagle_core::{DownloadOptions, IsoArch, IsoDownloader, ResolvedRelease};
    use sha2::{Digest, Sha256};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    // Bind a tiny local HTTP/1.1 test server with Range support; skip gracefully if sandbox
    // forbids loopback socket binding.
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(e) => panic!("failed binding loopback HTTP test server: {e}"),
    };
    let addr = listener.local_addr().unwrap();

    // Probe loopback connect: skip gracefully only in restricted sandboxes that forbid TCP connect.
    match std::net::TcpStream::connect(addr) {
        Ok(probe) => {
            drop(probe);
            let _ = listener.accept();
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(e) => panic!("unexpected loopback probe error: {e}"),
    }

    let payload: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let expected_sha = format!("{:x}", Sha256::digest(&payload));
    let payload_arc = Arc::new(payload.clone());

    let server_handle = thread::spawn(move || {
        // Serve 3 requests: fresh download, resumed Range download, and bad-hash download
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut req_buf = [0u8; 2048];
            let n = stream.read(&mut req_buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);

            let range_start = req.lines().find_map(|line| {
                let lower = line.to_ascii_lowercase();
                let rest = lower.strip_prefix("range: bytes=")?;
                let start_str = rest.split('-').next()?;
                start_str.trim().parse::<usize>().ok()
            });

            if let Some(start) = range_start {
                let slice = &payload_arc[start.min(payload_arc.len())..];
                let end = payload_arc.len().saturating_sub(1);
                let header = format!(
                    "HTTP/1.1 206 Partial Content\r\n\
                     Content-Length: {}\r\n\
                     Content-Range: bytes {}-{}/{}\r\n\
                     Connection: close\r\n\r\n",
                    slice.len(),
                    start,
                    end,
                    payload_arc.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(slice);
            } else {
                let header = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Length: {}\r\n\
                     Accept-Ranges: bytes\r\n\
                     Connection: close\r\n\r\n",
                    payload_arc.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&payload_arc);
            }
            let _ = stream.flush();
        }
    });

    let dir = TempDir::new().unwrap();
    let downloader = IsoDownloader::new();
    let base_release = ResolvedRelease {
        distro: None,
        name: "Test OS".into(),
        variant: "standard".into(),
        version: "1.0".into(),
        arch: IsoArch::X86_64,
        filename: "test-os.iso".into(),
        url: format!("http://{addr}/test-os.iso"),
        sha256: Some(expected_sha.clone()),
        expected_size: Some(payload.len() as u64),
        checksum_source: None,
    };

    // 1. Fresh download + SHA-256 verification
    let opts = DownloadOptions {
        output_dir: dir.path().to_path_buf(),
        output_path: None,
        resume: true,
        verify_sha256: true,
        overwrite: false,
    };
    let rep = downloader
        .download(&base_release, &opts, &NoopProgress, &CancelToken::new())
        .unwrap();
    assert!(rep.verified);
    assert!(!rep.skipped_existing);
    assert_eq!(rep.bytes_downloaded, payload.len() as u64);
    assert_eq!(rep.sha256, expected_sha);
    assert_eq!(fs::read(&rep.output_path).unwrap(), payload);

    // 2. Existing verified file skips network completely
    let rep_skip = downloader
        .download(&base_release, &opts, &NoopProgress, &CancelToken::new())
        .unwrap();
    assert!(rep_skip.verified);
    assert!(rep_skip.skipped_existing);
    assert_eq!(rep_skip.bytes_downloaded, 0);

    // 3. Resumed download from partial `.part` file via HTTP 206 Range
    fs::remove_file(&rep.output_path).unwrap();
    let part_path = dir.path().join("test-os.iso.part");
    let prefix_len = 40_000usize;
    fs::write(&part_path, &payload[..prefix_len]).unwrap();
    let rep_resume = downloader
        .download(&base_release, &opts, &NoopProgress, &CancelToken::new())
        .unwrap();
    assert!(rep_resume.verified);
    assert_eq!(rep_resume.resumed_from_bytes, prefix_len as u64);
    assert_eq!(
        rep_resume.bytes_downloaded,
        (payload.len() - prefix_len) as u64
    );
    assert_eq!(fs::read(&rep_resume.output_path).unwrap(), payload);

    // 4. Corrupt / mismatched SHA-256 fails and does not create final output file
    let mut bad_release = base_release;
    bad_release.filename = "corrupt-os.iso".into();
    bad_release.sha256 =
        Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into());
    let err = downloader
        .download(&bad_release, &opts, &NoopProgress, &CancelToken::new())
        .unwrap_err();
    assert!(matches!(err, BeagleError::VerificationFailed { .. }));
    assert!(!dir.path().join("corrupt-os.iso").exists());

    let _ = server_handle.join();
}

#[test]
fn wim_edition_parser_autounattend_index_and_driver_injection() {
    use beagle_core::partition::exfat::ExFatReader;
    use beagle_core::partition::{UEFI_EXFAT_BOOTAA64_EFI, UEFI_EXFAT_BOOTX64_EFI};
    use beagle_core::windows::parse_wim_xml_editions;
    use beagle_core::{IsoFilesystem, WindowsUnattendOptions};

    // 1. Parse realistic multi-edition Windows 11 WIM XML manifest
    let xml = r#"<WIM><IMAGE INDEX="1"><NAME>Windows 11 Home</NAME><DISPLAYNAME>Windows 11 Home</DISPLAYNAME><TOTALBYTES>15000000000</TOTALBYTES><WINDOWS><ARCH>9</ARCH><EDITIONID>Core</EDITIONID><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>26200</BUILD><SPBUILD>6584</SPBUILD></VERSION></WINDOWS></IMAGE><IMAGE INDEX="6"><NAME>Windows 11 Pro</NAME><DISPLAYNAME>Windows 11 Pro</DISPLAYNAME><TOTALBYTES>15500000000</TOTALBYTES><WINDOWS><ARCH>9</ARCH><EDITIONID>Professional</EDITIONID><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>26200</BUILD><SPBUILD>6584</SPBUILD></VERSION></WINDOWS></IMAGE></WIM>"#;
    let editions = parse_wim_xml_editions(xml);
    assert_eq!(editions.len(), 2);
    assert_eq!(editions[0].index, 1);
    assert_eq!(editions[0].name, "Windows 11 Home");
    assert_eq!(editions[0].architecture.as_deref(), Some("amd64"));
    assert_eq!(editions[0].build.as_deref(), Some("10.0.26200.6584"));
    assert_eq!(editions[1].index, 6);
    assert_eq!(editions[1].edition_id.as_deref(), Some("Professional"));

    // 2. Verify autounattend.xml embeds `/IMAGE/INDEX` when image_index is selected
    let unattend = WindowsUnattendOptions {
        image_index: Some(6),
        ..WindowsUnattendOptions::recommended_bypasses()
    };
    let generated = unattend.generate_xml("amd64").unwrap().unwrap();
    assert!(generated.contains("<Key>/IMAGE/INDEX</Key>"));
    assert!(generated.contains("<Value>6</Value>"));

    // 3. Flash synthetic Windows ISO onto exFAT with driver injection + verify both x64 & aa64 ESP
    let dir = TempDir::new().unwrap();
    let iso_path = dir.path().join("win_drv.iso");
    let efi_payload = b"MZ_TEST_BOOTMGFW".to_vec();
    let boot_wim = build_synthetic_wim(1, 2048);
    let install_wim = build_synthetic_wim(2, 64 * 1024);
    fs::write(
        &iso_path,
        build_synthetic_windows_udf_iso("WIN11_DRV", &efi_payload, &boot_wim, &install_wim),
    )
    .unwrap();

    let drv_dir = dir.path().join("nvme_vmd");
    fs::create_dir_all(drv_dir.join("x64")).unwrap();
    fs::write(
        drv_dir.join("iaStorVD.inf"),
        b"[Version]\r\nClass=SCSIAdapter\r\n",
    )
    .unwrap();
    fs::write(drv_dir.join("x64/iaStorVD.sys"), b"FAKE_SYS_DRIVER_BYTES").unwrap();

    let usb_path = dir.path().join("usb_win_drv.bin");
    let mock = MockDevice::create("usb_drv", &usb_path, 48 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);

    let opts = FlashOptions {
        mode: FlashMode::Iso,
        partition_scheme: Some(PartitionScheme::Gpt),
        iso_filesystem: IsoFilesystem::Exfat,
        verify: true,
        windows_unattend: unattend,
        win_driver_dirs: vec![drv_dir],
        ..FlashOptions::default()
    };

    let rep = FlashEngine::new(&backend)
        .flash(
            &iso_path,
            "usb_drv",
            &opts,
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(rep.verified);

    // Inspect GPT entries and verify injected `$WinPEDriver$` files + dual-arch ESP
    let mut raw = File::open(&usb_path).unwrap();
    raw.seek(SeekFrom::Start(2 * 512)).unwrap();
    let mut entries = [0u8; 256];
    raw.read_exact(&mut entries).unwrap();
    let data_start = u64::from_le_bytes(entries[32..40].try_into().unwrap());
    let data_end = u64::from_le_bytes(entries[40..48].try_into().unwrap());
    let esp_start = u64::from_le_bytes(entries[160..168].try_into().unwrap());
    let esp_end = u64::from_le_bytes(entries[168..176].try_into().unwrap());

    let data_layout = PartitionLayout {
        scheme: PartitionScheme::Gpt,
        sector_size: 512,
        start_lba: data_start,
        sector_count: data_end - data_start + 1,
        byte_offset: data_start * 512,
        byte_length: (data_end - data_start + 1) * 512,
        mbr_disk_signature: None,
    };
    let esp_layout = PartitionLayout {
        scheme: PartitionScheme::Gpt,
        sector_size: 512,
        start_lba: esp_start,
        sector_count: esp_end - esp_start + 1,
        byte_offset: esp_start * 512,
        byte_length: (esp_end - esp_start + 1) * 512,
        mbr_disk_signature: None,
    };

    {
        let mut h = backend.open_ro(&mock.info).unwrap();
        let mut exfat = ExFatReader::open(&mut *h, &data_layout).unwrap();
        assert_eq!(
            exfat
                .read_file_to_vec("$WinPEDriver$/nvme_vmd/iaStorVD.inf")
                .unwrap(),
            b"[Version]\r\nClass=SCSIAdapter\r\n"
        );
        assert_eq!(
            exfat
                .read_file_to_vec("$WinPEDriver$/nvme_vmd/x64/iaStorVD.sys")
                .unwrap(),
            b"FAKE_SYS_DRIVER_BYTES"
        );
        let xml_on_usb =
            String::from_utf8(exfat.read_file_to_vec("autounattend.xml").unwrap()).unwrap();
        assert!(xml_on_usb.contains("<Value>6</Value>"));
    }

    {
        let mut h = backend.open_ro(&mock.info).unwrap();
        let esp_fs = FileSystem::new(
            AlignedPartitionIo::new(&mut *h, &esp_layout),
            FsOptions::new(),
        )
        .unwrap();
        let mut got_x64 = Vec::new();
        esp_fs
            .root_dir()
            .open_file("EFI/BOOT/BOOTX64.EFI")
            .unwrap()
            .read_to_end(&mut got_x64)
            .unwrap();
        assert_eq!(got_x64, UEFI_EXFAT_BOOTX64_EFI);

        let mut got_aa64 = Vec::new();
        esp_fs
            .root_dir()
            .open_file("EFI/BOOT/BOOTAA64.EFI")
            .unwrap()
            .read_to_end(&mut got_aa64)
            .unwrap();
        assert_eq!(got_aa64, UEFI_EXFAT_BOOTAA64_EFI);
    }
}

#[test]
fn multiboot_usb_init_list_and_in_place_iso_append() {
    use beagle_core::partition::exfat::ExFatReader;
    use beagle_core::partition::{UEFI_MULTIBOOT_BOOTAA64_EFI, UEFI_MULTIBOOT_BOOTX64_EFI};
    use beagle_core::{
        DeviceSafetyPolicy, MultiBootInitOptions, add_multiboot_iso, init_multiboot_usb,
        list_multiboot_usb,
    };

    let dir = TempDir::new().unwrap();
    let iso1_path = dir.path().join("first-os.iso");
    let iso2_path = dir.path().join("second-os.iso");
    let iso1_data: Vec<u8> = (0..(180 * 1024))
        .map(|i| ((i * 13 + 3) & 0xFF) as u8)
        .collect();
    let iso2_data: Vec<u8> = (0..(260 * 1024))
        .map(|i| ((i * 29 + 11) & 0xFF) as u8)
        .collect();
    fs::write(&iso1_path, &iso1_data).unwrap();
    fs::write(&iso2_path, &iso2_data).unwrap();

    let usb_path = dir.path().join("multiboot_usb.bin");
    let mock = MockDevice::create("usb_mb", &usb_path, 48 * 1024 * 1024).unwrap();
    let backend = MockBackend::new(vec![mock.clone()]);

    // 1. Initialize Multi-Boot USB with first-os.iso
    let init_opts = MultiBootInitOptions {
        volume_label: "BEAGLE_MB".into(),
        initial_isos: vec![iso1_path],
        verify: true,
        eject: false,
        safety: DeviceSafetyPolicy::strict(),
    };
    let init_rep = init_multiboot_usb(
        &backend,
        "usb_mb",
        &init_opts,
        &NoopProgress,
        &CancelToken::new(),
    )
    .unwrap();
    assert!(init_rep.verified);
    assert_eq!(init_rep.isos_written.len(), 1);
    assert_eq!(init_rep.isos_written[0].filename, "first-os.iso");

    let status1 = list_multiboot_usb(&backend, "usb_mb").unwrap();
    assert_eq!(status1.volume_label.as_deref(), Some("BEAGLE_MB"));
    assert_eq!(status1.isos.len(), 1);
    assert!(status1.free_bytes > 30 * 1024 * 1024);

    // 2. Append second-os.iso IN-PLACE without erasing first-os.iso
    let add_rep = add_multiboot_iso(
        &backend,
        "usb_mb",
        &iso2_path,
        &DeviceSafetyPolicy::strict(),
        true,
        &NoopProgress,
        &CancelToken::new(),
    )
    .unwrap();
    assert!(add_rep.verified);
    assert_eq!(add_rep.bytes_written, iso2_data.len() as u64);

    let status2 = list_multiboot_usb(&backend, "usb_mb").unwrap();
    assert_eq!(status2.isos.len(), 2);
    assert!(status2.free_bytes < status1.free_bytes);

    // 3. Verify BOTH ISOs read back byte-for-byte identically AND ESP carries dual-arch Multi-Boot UEFI menu
    let mut raw = File::open(&usb_path).unwrap();
    raw.seek(SeekFrom::Start(2 * 512)).unwrap();
    let mut entries = [0u8; 256];
    raw.read_exact(&mut entries).unwrap();
    let data_start = u64::from_le_bytes(entries[32..40].try_into().unwrap());
    let data_end = u64::from_le_bytes(entries[40..48].try_into().unwrap());
    let esp_start = u64::from_le_bytes(entries[160..168].try_into().unwrap());
    let esp_end = u64::from_le_bytes(entries[168..176].try_into().unwrap());

    let data_layout = PartitionLayout {
        scheme: PartitionScheme::Gpt,
        sector_size: 512,
        start_lba: data_start,
        sector_count: data_end - data_start + 1,
        byte_offset: data_start * 512,
        byte_length: (data_end - data_start + 1) * 512,
        mbr_disk_signature: None,
    };
    let esp_layout = PartitionLayout {
        scheme: PartitionScheme::Gpt,
        sector_size: 512,
        start_lba: esp_start,
        sector_count: esp_end - esp_start + 1,
        byte_offset: esp_start * 512,
        byte_length: (esp_end - esp_start + 1) * 512,
        mbr_disk_signature: None,
    };

    {
        let mut h = backend.open_ro(&mock.info).unwrap();
        let mut exfat = ExFatReader::open(&mut *h, &data_layout).unwrap();
        assert_eq!(
            exfat.read_file_to_vec("isos/first-os.iso").unwrap(),
            iso1_data
        );
        assert_eq!(
            exfat.read_file_to_vec("isos/second-os.iso").unwrap(),
            iso2_data
        );
    }

    {
        let mut h = backend.open_ro(&mock.info).unwrap();
        let esp_fs = FileSystem::new(
            AlignedPartitionIo::new(&mut *h, &esp_layout),
            FsOptions::new(),
        )
        .unwrap();
        let mut got_x64 = Vec::new();
        esp_fs
            .root_dir()
            .open_file("EFI/BOOT/BOOTX64.EFI")
            .unwrap()
            .read_to_end(&mut got_x64)
            .unwrap();
        assert_eq!(got_x64, UEFI_MULTIBOOT_BOOTX64_EFI);

        let mut got_aa64 = Vec::new();
        esp_fs
            .root_dir()
            .open_file("EFI/BOOT/BOOTAA64.EFI")
            .unwrap()
            .read_to_end(&mut got_aa64)
            .unwrap();
        assert_eq!(got_aa64, UEFI_MULTIBOOT_BOOTAA64_EFI);
    }
}

#[test]
fn windows_vista_rtm_auto_bios_and_sp1_uefi_bcd_fallback() {
    use beagle_core::image::RecommendedFlashMode;
    use beagle_core::{BiosBootTarget, TargetSystem};

    // Helper: minimal WIM with custom UTF-16LE XML manifest
    let make_wim_with_xml = |xml_str: &str| -> Vec<u8> {
        let mut xml_bytes = vec![0xFFu8, 0xFE];
        for u in xml_str.encode_utf16() {
            xml_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let xml_off = 208u64;
        let mut wim = vec![0u8; 208 + xml_bytes.len()];
        wim[0..8].copy_from_slice(b"MSWIM\0\0\0");
        wim[8..12].copy_from_slice(&208u32.to_le_bytes());
        wim[12..16].copy_from_slice(&0x0001_0D00u32.to_le_bytes());
        wim[40..42].copy_from_slice(&1u16.to_le_bytes()); // part_number
        wim[42..44].copy_from_slice(&1u16.to_le_bytes()); // total_parts
        wim[44..48].copy_from_slice(&1u32.to_le_bytes()); // image_count
        // xml_data ResHdrShort at offset 72..96
        wim[72..80].copy_from_slice(&(xml_bytes.len() as u64).to_le_bytes());
        wim[80..88].copy_from_slice(&xml_off.to_le_bytes());
        wim[88..96].copy_from_slice(&(xml_bytes.len() as u64).to_le_bytes());
        wim[208..].copy_from_slice(&xml_bytes);
        wim
    };

    let dir = TempDir::new().unwrap();

    // 1. Vista RTM (6.0.6000) x64 ISO — even with Microsoft's pre-SP1 `bootmgr.efi` present
    //    (which fails on UEFI 2.x with BlInitializeLibrary 0xc0000225) — must auto-recommend
    //    WindowsBios (MBR + WindowsBootmgr).
    let vista_rtm_xml = r#"<WIM><IMAGE INDEX="1"><NAME>Windows Vista ULTIMATE</NAME><WINDOWS><ARCH>9</ARCH><VERSION><MAJOR>6</MAJOR><MINOR>0</MINOR><BUILD>6000</BUILD><SPBUILD>16386</SPBUILD></VERSION></WINDOWS></IMAGE></WIM>"#;
    let vista_rtm_wim = make_wim_with_xml(vista_rtm_xml);
    let boot_wim = build_synthetic_wim(1, 2048);
    let bcd_payload = b"regf_VISTA_BCD_STORE_TEST".to_vec();
    let vista_iso_path = dir.path().join("vista_rtm.iso");
    fs::write(
        &vista_iso_path,
        build_synthetic_iso9660_multi_dir(
            "VISTA_RTM",
            &[
                ("BOOTMGR", b"BOOTMGR_VISTA_BIN"),
                ("BOOTMGR.EFI", b"PRE_SP1_BROKEN_EFI_BIN"),
                ("BOOT/BCD", &bcd_payload),
                ("SOURCES/BOOT.WIM", &boot_wim),
                ("SOURCES/INSTALL.WIM", &vista_rtm_wim),
            ],
        ),
    )
    .unwrap();

    let info = inspect_image(&vista_iso_path).unwrap();
    assert_eq!(info.kind, ImageKind::WindowsIso);
    assert_eq!(info.recommended_mode, RecommendedFlashMode::WindowsBios);
    assert_eq!(info.windows_editions.len(), 1);
    assert_eq!(
        info.windows_editions[0].build.as_deref(),
        Some("6.0.6000.16386")
    );

    let usb_rtm = dir.path().join("usb_vista_rtm.bin");
    let mock_rtm = MockDevice::create("usb_vr", &usb_rtm, 64 * 1024 * 1024).unwrap();
    let backend_rtm = MockBackend::new(vec![mock_rtm]);
    let rep_rtm = FlashEngine::new(&backend_rtm)
        .flash(
            &vista_iso_path,
            "usb_vr",
            &FlashOptions {
                mode: FlashMode::Auto,
                target_system: TargetSystem::Auto,
                verify: true,
                ..Default::default()
            },
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(rep_rtm.verified);
    assert_eq!(rep_rtm.partition_scheme, Some(PartitionScheme::Mbr));
    assert_eq!(rep_rtm.bios_boot_target, BiosBootTarget::WindowsBootmgr);

    // 2. Vista SP1 x64 (6.0.6001) ISO missing `efi/microsoft/boot/bcd` -> recommends WindowsUefi
    //    and synthesizes `efi/microsoft/boot/bcd` from `boot/bcd` on FAT32!
    let vista_sp1_xml = r#"<WIM><IMAGE INDEX="1"><NAME>Windows Vista SP1 ULTIMATE</NAME><WINDOWS><ARCH>9</ARCH><VERSION><MAJOR>6</MAJOR><MINOR>0</MINOR><BUILD>6001</BUILD><SPBUILD>18000</SPBUILD></VERSION></WINDOWS></IMAGE></WIM>"#;
    let vista_sp1_wim = make_wim_with_xml(vista_sp1_xml);
    let vista_sp1_path = dir.path().join("vista_sp1_x64.iso");
    fs::write(
        &vista_sp1_path,
        build_synthetic_iso9660_multi_dir(
            "VISTA_SP1",
            &[
                ("BOOTMGR", b"BOOTMGR_VISTA_SP1"),
                ("BOOT/BCD", &bcd_payload),
                ("SOURCES/BOOT.WIM", &boot_wim),
                ("SOURCES/INSTALL.WIM", &vista_sp1_wim),
            ],
        ),
    )
    .unwrap();

    let sp1_info = inspect_image(&vista_sp1_path).unwrap();
    assert_eq!(sp1_info.recommended_mode, RecommendedFlashMode::WindowsUefi);

    let usb_sp1 = dir.path().join("usb_vista_sp1.bin");
    let mock_sp1 = MockDevice::create("usb_vs1", &usb_sp1, 64 * 1024 * 1024).unwrap();
    let backend_sp1 = MockBackend::new(vec![mock_sp1.clone()]);
    let rep_sp1 = FlashEngine::new(&backend_sp1)
        .flash(
            &vista_sp1_path,
            "usb_vs1",
            &FlashOptions {
                mode: FlashMode::Auto,
                target_system: TargetSystem::Auto,
                verify: true,
                ..Default::default()
            },
            &NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
    assert!(rep_sp1.verified);
    assert_eq!(rep_sp1.partition_scheme, Some(PartitionScheme::Gpt));

    // Verify `efi/microsoft/boot/bcd` was copied from `boot/bcd`
    let mut handle = backend_sp1.open_ro(&mock_sp1.info).unwrap();
    let layout = PartitionLayout {
        scheme: PartitionScheme::Gpt,
        sector_size: 512,
        start_lba: 2048,
        sector_count: (64 * 1024 * 1024 / 512) - 2048 - 34,
        byte_offset: 2048 * 512,
        byte_length: ((64 * 1024 * 1024 / 512) - 2048 - 34) * 512,
        mbr_disk_signature: None,
    };
    let fs_vol = FileSystem::new(
        AlignedPartitionIo::new(&mut *handle, &layout),
        FsOptions::new(),
    )
    .unwrap();
    let mut got_bcd = Vec::new();
    fs_vol
        .root_dir()
        .open_file("efi/microsoft/boot/bcd")
        .unwrap()
        .read_to_end(&mut got_bcd)
        .unwrap();
    assert_eq!(got_bcd, bcd_payload);
}

fn build_synthetic_iso9660_multi_dir(volume_label: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    use std::collections::BTreeMap;
    const SEC: usize = 2048;

    fn dir_rec(name: &[u8], lba: u32, size: u32, is_dir: bool) -> Vec<u8> {
        let mut len = 33 + name.len();
        if !len.is_multiple_of(2) {
            len += 1;
        }
        let mut r = vec![0u8; len];
        r[0] = len as u8;
        r[2..6].copy_from_slice(&lba.to_le_bytes());
        r[6..10].copy_from_slice(&lba.to_be_bytes());
        r[10..14].copy_from_slice(&size.to_le_bytes());
        r[14..18].copy_from_slice(&size.to_be_bytes());
        r[25] = if is_dir { 0x02 } else { 0x00 };
        r[28..30].copy_from_slice(&1u16.to_le_bytes());
        r[30..32].copy_from_slice(&1u16.to_be_bytes());
        r[32] = name.len() as u8;
        r[33..33 + name.len()].copy_from_slice(name);
        r
    }

    // Group files by top-level directory (supports root files and 1-level subdirs like BOOT/BCD, SOURCES/BOOT.WIM)
    let mut subdirs: BTreeMap<String, Vec<(String, &[u8])>> = BTreeMap::new();
    let mut root_files: Vec<(String, &[u8])> = Vec::new();
    for &(path, data) in files {
        if let Some((d, f)) = path.split_once('/') {
            subdirs
                .entry(d.to_string())
                .or_default()
                .push((f.to_string(), data));
        } else {
            root_files.push((path.to_string(), data));
        }
    }

    let root_lba = 18u32;
    let mut next_lba = 19u32;
    let mut dir_lbas: BTreeMap<String, u32> = BTreeMap::new();
    for d in subdirs.keys() {
        dir_lbas.insert(d.clone(), next_lba);
        next_lba += 1;
    }

    let mut placed: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut root_dir = Vec::new();
    root_dir.extend_from_slice(&dir_rec(&[0], root_lba, SEC as u32, true));
    root_dir.extend_from_slice(&dir_rec(&[1], root_lba, SEC as u32, true));

    for (fname, data) in &root_files {
        let lba = next_lba;
        let secs = data.len().div_ceil(SEC).max(1) as u32;
        next_lba += secs;
        placed.push((lba, data.to_vec()));
        let iso_name = format!("{fname};1");
        root_dir.extend_from_slice(&dir_rec(iso_name.as_bytes(), lba, data.len() as u32, false));
    }

    for (dname, dfiles) in &subdirs {
        let dlba = dir_lbas[dname];
        root_dir.extend_from_slice(&dir_rec(dname.as_bytes(), dlba, SEC as u32, true));
        let mut sdir = Vec::new();
        sdir.extend_from_slice(&dir_rec(&[0], dlba, SEC as u32, true));
        sdir.extend_from_slice(&dir_rec(&[1], root_lba, SEC as u32, true));
        for (fname, data) in dfiles {
            let lba = next_lba;
            let secs = data.len().div_ceil(SEC).max(1) as u32;
            next_lba += secs;
            placed.push((lba, data.to_vec()));
            let iso_name = format!("{fname};1");
            sdir.extend_from_slice(&dir_rec(iso_name.as_bytes(), lba, data.len() as u32, false));
        }
        placed.push((dlba, sdir));
    }
    placed.push((root_lba, root_dir));

    let total_secs = next_lba + 4;
    let mut iso = vec![0u8; total_secs as usize * SEC];

    let pvd = &mut iso[16 * SEC..17 * SEC];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    let lbl = volume_label.as_bytes();
    pvd[40..40 + lbl.len().min(32)].copy_from_slice(&lbl[..lbl.len().min(32)]);
    pvd[80..84].copy_from_slice(&total_secs.to_le_bytes());
    pvd[84..88].copy_from_slice(&total_secs.to_be_bytes());
    pvd[128..130].copy_from_slice(&(SEC as u16).to_le_bytes());
    pvd[130..132].copy_from_slice(&(SEC as u16).to_be_bytes());
    let root_ent = dir_rec(&[0], root_lba, SEC as u32, true);
    pvd[156..156 + root_ent.len()].copy_from_slice(&root_ent);

    iso[17 * SEC] = 255;
    iso[17 * SEC + 1..17 * SEC + 6].copy_from_slice(b"CD001");
    iso[17 * SEC + 6] = 1;

    for (lba, data) in placed {
        let off = lba as usize * SEC;
        iso[off..off + data.len()].copy_from_slice(&data);
    }
    iso
}

#[test]
fn checksum_md5_sha1_sha256_sha512_official_vectors_and_file_verification() {
    use beagle_core::{
        ChecksumAlgorithm, compute_file_checksums, parse_checksum_file,
        verify_against_checksum_file, verify_file_checksum,
    };

    let dir = TempDir::new().unwrap();

    // 1. Official RFC 1321 / FIPS 180-4 empty-input vectors
    let empty_file = dir.path().join("empty.bin");
    fs::write(&empty_file, b"").unwrap();
    let cs_empty = compute_file_checksums(&empty_file, &NoopProgress, &CancelToken::new()).unwrap();
    assert_eq!(cs_empty.md5, "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(cs_empty.sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(
        cs_empty.sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        cs_empty.sha512,
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );

    // 2. Official "The quick brown fox jumps over the lazy dog" vectors
    let fox_file = dir.path().join("ubuntu-test.iso");
    fs::write(&fox_file, b"The quick brown fox jumps over the lazy dog").unwrap();
    let cs_fox = compute_file_checksums(&fox_file, &NoopProgress, &CancelToken::new()).unwrap();
    assert_eq!(cs_fox.md5, "9e107d9d372bb6826bd81d3542a419d6");
    assert_eq!(cs_fox.sha1, "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12");
    assert_eq!(
        cs_fox.sha256,
        "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
    );
    assert_eq!(
        cs_fox.sha512,
        "07e547d9586f6a73f73fbac0435ed76951218fb7d0c8d788a309d785436bbb642e93a252a954f23912547d1e8a3b5ed6e1bfd7097821233fa0538f3db854fee6"
    );

    // 3. Pasted-hash normalization (with `sha256:` prefix & trailing filename)
    assert_eq!(
        cs_fox.compare_pasted("SHA256: D7A8FBB307D7809469CA9ABCB0082E4F8D5651E46D3CDB762D02D0BF37C9E592  ubuntu-test.iso"),
        Some((ChecksumAlgorithm::Sha256, true))
    );
    assert_eq!(
        cs_fox.compare_pasted("md5:9e107d9d372bb6826bd81d3542a419d6"),
        Some((ChecksumAlgorithm::Md5, true))
    );
    assert_eq!(
        cs_fox.compare_pasted("00000000000000000000000000000000"),
        Some((ChecksumAlgorithm::Md5, false))
    );

    // 4. Direct verify_file_checksum
    let ver =
        verify_file_checksum(&fox_file, &cs_fox.sha1, &NoopProgress, &CancelToken::new()).unwrap();
    assert!(ver.matched);
    assert_eq!(ver.algorithm, ChecksumAlgorithm::Sha1);

    // 5. GNU & BSD checksum file parsing + verify_against_checksum_file
    let sums_path = dir.path().join("SHA256SUMS");
    let sums_text = format!(
        "# Official sums\n\
         {}  *ubuntu-test.iso\n\
         SHA256 (ubuntu-test.iso) = {}\n",
        cs_fox.md5, cs_fox.sha256
    );
    assert_eq!(parse_checksum_file(&sums_text).len(), 2);
    fs::write(&sums_path, &sums_text).unwrap();

    let fver =
        verify_against_checksum_file(&fox_file, &sums_path, &NoopProgress, &CancelToken::new())
            .unwrap();
    assert!(fver.matched);
    assert_eq!(fver.algorithm, ChecksumAlgorithm::Sha256); // Prefers stronger SHA-256 over MD5
}
