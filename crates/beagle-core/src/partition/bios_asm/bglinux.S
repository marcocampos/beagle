/*
 * Beagle Pure-x86 Legacy BIOS Linux bzImage Bootloader (`BGLINUX.SYS`)
 *
 * Loaded by Beagle's Stage-2 FAT32 VBR at 2000:0000 (origin 0x0000 within segment 0x2000).
 * Reads `BGLINUX.CFG` (512 bytes at FAT32 root), loads the Linux bzImage setup sectors to
 * 1000:0000, streams the protected-mode kernel payload to 0x00100000 and optional initrd
 * to `initrd_load_addr` via BIOS INT 15h AH=87h (Move Extended Memory Block), sets up the
 * Linux x86 Boot Protocol (>= 2.02) header & command line at 1000:E000, and jumps to
 * 1020:0000.
 */
.code16
.intel_syntax noprefix

.macro call16 target
    .att_syntax
    callw \target
    .intel_syntax noprefix
.endm
.macro ret16
    .byte 0xC3
.endm

/* Segment layout:
 *   0000:7C00 -> FAT32 BPB (preserved by VBR)
 *   1000:0000 -> Linux bzImage real-mode setup + cmdline at 1000:E000
 *   2000:0000 -> This loader (CS = DS = ES = 0x2000, SS:SP = 2000:F800)
 *   2000:2000 -> 512-byte BGLINUX.CFG buffer
 *   2000:2400 -> 512-byte FAT/dir scratch sector buffer
 *   3000:0000 -> 8 KiB (16-sector) bounce buffer for INT 15h AH=87h extended memory copies
 */
.equ LOADER_SEG,    0x2000
.equ LINUX_SEG,     0x1000
.equ BOUNCE_SEG,    0x3000
.equ BOUNCE_PHYS,   0x00030000
.equ CFG_BUF,       0x2000
.equ SCRATCH_BUF,   0x2400
.equ FAT_CACHE_BUF, 0x2800

/* FAT32 BPB offsets inside segment 0x0000 (accessed via FS = 0) */
.equ BPB_SEC_PER_CLUS, 0x7C0D
.equ BPB_RSVD_SEC,     0x7C0E
.equ BPB_NUM_FATS,     0x7C10
.equ BPB_HIDD_SEC,     0x7C1C
.equ BPB_FAT_SZ32,     0x7C24
.equ BPB_ROOT_CLUS,    0x7C2C
.equ BPB_DRV_NUM,      0x7C40

.text
.global _start
_start:
    cli
    mov ax, LOADER_SEG
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0xF800
    xor ax, ax
    mov fs, ax                      /* FS = 0 for reading BPB at 0000:7C00 */
    sti

    mov si, offset msg_banner
    call16 print_str

    /* Enable A20 line (BIOS INT 15h AX=2401h + Fast A20 port 0x92 fallback) */
    mov ax, 0x2401
    int 0x15
    in al, 0x92
    or al, 0x02
    and al, 0xFE
    out 0x92, al

    /* Compute FAT32 geometry from BPB at FS:7C00 */
    mov al, byte ptr fs:[BPB_DRV_NUM]
    mov byte ptr [boot_drive], al
    mov al, byte ptr fs:[BPB_SEC_PER_CLUS]
    mov byte ptr [sec_per_clus], al

    mov eax, dword ptr fs:[BPB_HIDD_SEC]
    movzx edx, word ptr fs:[BPB_RSVD_SEC]
    add eax, edx
    mov dword ptr [fat_start_lba], eax

    movzx ecx, byte ptr fs:[BPB_NUM_FATS]
    mov edx, dword ptr fs:[BPB_FAT_SZ32]
    imul edx, ecx
    add eax, edx
    mov dword ptr [data_start_lba], eax

    mov eax, dword ptr fs:[BPB_ROOT_CLUS]
    mov dword ptr [root_cluster], eax

    /* 1. Load BGLINUX.CFG (512 bytes) from FAT32 root into 2000:CFG_BUF */
    mov si, offset cfg_name
    call16 find_root_file
    jc err_cfg
    /* EAX = start cluster; read first sector to 2000:CFG_BUF */
    call16 cluster_to_lba
    mov bx, LOADER_SEG
    mov dx, CFG_BUF
    call16 read_sector_lba

    /* Verify "BGLX" magic at CFG_BUF[0..4] */
    cmp dword ptr [CFG_BUF], 0x584C4742
    jne err_cfg

    /* 2. Locate Linux kernel (11-byte 8.3 name at CFG_BUF+4) */
    mov si, CFG_BUF + 4
    call16 find_root_file
    jc err_kern
    mov dword ptr [kern_cluster], eax
    mov dword ptr [kern_size], ebx

    /* Read first sector of kernel to 2000:SCRATCH_BUF to inspect setup_sects (at 0x1F1) */
    mov eax, dword ptr [kern_cluster]
    call16 cluster_to_lba
    mov bx, LOADER_SEG
    mov dx, SCRATCH_BUF
    call16 read_sector_lba

    movzx ax, byte ptr [SCRATCH_BUF + 0x1F1]         /* setup_sects */
    test ax, ax
    jnz have_setup_sects
    mov ax, 4
have_setup_sects:
    inc ax                                           /* +1 for boot sector */
    mov word ptr [setup_total_sects], ax

    /* 3. Stream entire kernel file:
     *    - First `setup_total_sects` sectors -> 1000:0000
     *    - Remaining sectors -> extended memory at 0x00100000 via INT 15h AH=87h
     */
    mov ax, word ptr [setup_total_sects]
    mov word ptr [setup_sects_left], ax
    mov eax, dword ptr [kern_cluster]
    mov edx, dword ptr [kern_size]
    add edx, 511
    shr edx, 9                                       /* total sectors in kernel */
    mov dword ptr [file_sects_left], edx
    mov word ptr [setup_dest_seg], LINUX_SEG
    mov dword ptr [ext_dest_addr], 0x00100000        /* 1 MiB */
    mov byte ptr [loading_kernel], 1
    call16 stream_file_clusters

    /* 4. Verify "HdrS" magic at 1000:0202, patch Linux Boot Protocol header & copy cmdline */
    mov ax, LINUX_SEG
    mov gs, ax
    cmp dword ptr gs:[0x202], 0x53726448             /* "HdrS" */
    jne err_hdr
    mov byte ptr gs:[0x210], 0xFF                    /* type_of_loader = undefined/custom */
    or byte ptr gs:[0x211], 0x80                     /* loadflags |= CAN_USE_HEAP */
    mov word ptr gs:[0x224], 0xDE00                  /* heap_end_ptr = 0xE000 - 0x200 */
    mov dword ptr gs:[0x228], 0x0001E000             /* cmd_line_ptr = 1000:E000 */
    mov word ptr gs:[0x1FA], 0xFFFF                  /* vid_mode = normal */
    mov dword ptr gs:[0x218], 0                      /* ramdisk_image = 0 (default) */
    mov dword ptr gs:[0x21C], 0                      /* ramdisk_size = 0 (default) */

    /* Copy cmdline (up to 479 bytes from CFG_BUF+32) to 1000:E000 */
    push es
    mov ax, LINUX_SEG
    mov es, ax
    mov si, CFG_BUF + 32
    mov di, 0xE000
    mov cx, 479
    cld
    rep movsb
    mov byte ptr es:[di], 0
    pop es

    /* 5. Load optional initrd if CFG_BUF[15] != ' ' and != 0 */
    mov al, byte ptr [CFG_BUF + 15]
    cmp al, 0
    je boot_linux
    cmp al, 0x20
    je boot_linux

    mov si, offset msg_initrd
    call16 print_str

    mov si, CFG_BUF + 15
    call16 find_root_file
    jc err_initrd
    mov dword ptr [initrd_size], ebx

    mov edx, dword ptr [CFG_BUF + 26]                /* initrd_load_addr */
    test edx, edx
    jnz have_initrd_addr
    mov edx, 0x04000000                              /* default 64 MiB */
have_initrd_addr:
    mov dword ptr [ext_dest_addr], edx
    mov dword ptr gs:[0x218], edx                    /* ramdisk_image */
    mov dword ptr gs:[0x21C], ebx                    /* ramdisk_size */

    add ebx, 511
    shr ebx, 9
    mov dword ptr [file_sects_left], ebx
    mov word ptr [setup_sects_left], 0
    mov byte ptr [loading_kernel], 0
    call16 stream_file_clusters

boot_linux:
    mov si, offset msg_boot
    call16 print_str

    cli
    mov ax, LINUX_SEG
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov sp, 0xE000
    .byte 0xEA
    .word 0x0000
    .word 0x1020                                     /* ljmp 1020:0000 (kernel setup entry) */

/* ============================================================================
 * stream_file_clusters:
 *   Input: EAX = first cluster, [file_sects_left], [setup_sects_left], [ext_dest_addr]
 *   Reads setup sectors into [setup_dest_seg]:0000 and streams whole clusters (up to
 *   64 sectors = 32 KiB per INT 13h AH=42h call) into BOUNCE_SEG -> [ext_dest_addr]
 *   via INT 15h AH=87h!
 * ============================================================================ */
stream_file_clusters:
sfc_cluster_loop:
    and eax, 0x0FFFFFFF
    cmp dword ptr [file_sects_left], 0
    je sfc_ret
    cmp eax, 2
    jb sfc_ret
    cmp eax, 0x0FFFFFF8
    jae sfc_ret
    mov dword ptr [cur_cluster], eax

    call16 cluster_to_lba
    movzx cx, byte ptr [sec_per_clus]

    /* Fast path: when setup_sects_left == 0 and sec_per_clus <= 64, read the whole
     * cluster in ONE multi-sector BIOS INT 13h AH=42h call into BOUNCE_SEG:0000! */
    cmp word ptr [setup_sects_left], 0
    jne sfc_setup_sector_loop

    movzx edx, cx
    cmp edx, dword ptr [file_sects_left]
    jbe sfc_have_take
    mov edx, dword ptr [file_sects_left]
sfc_have_take:
    cmp dx, 64
    ja sfc_setup_sector_loop                         /* fallback if >32 KiB cluster */

    /* Read DX sectors at LBA EAX into BOUNCE_SEG:0000 in one INT 13h call */
    mov word ptr [bounce_sects], dx
    mov bx, BOUNCE_SEG
    xor si, si
    call16 read_sectors_lba
    call16 flush_bounce_to_ext

    movzx edx, word ptr [bounce_sects_done]
    sub dword ptr [file_sects_left], edx
    jmp sfc_next_clus

sfc_setup_sector_loop:
    cmp dword ptr [file_sects_left], 0
    je sfc_ret
    push cx
    push eax

    cmp word ptr [setup_sects_left], 0
    je sfc_single_to_ext

    /* Direct 1-sector read into real-mode Linux setup area (1000:xxxx) */
    mov bx, word ptr [setup_dest_seg]
    xor dx, dx
    call16 read_sector_lba
    add word ptr [setup_dest_seg], 0x0020
    dec word ptr [setup_sects_left]
    jmp sfc_next_sec

sfc_single_to_ext:
    mov bx, BOUNCE_SEG
    xor dx, dx
    call16 read_sector_lba
    mov word ptr [bounce_sects], 1
    call16 flush_bounce_to_ext

sfc_next_sec:
    dec dword ptr [file_sects_left]
    pop eax
    pop cx
    inc eax
    loop sfc_setup_sector_loop

sfc_next_clus:
    mov eax, dword ptr [cur_cluster]
    call16 next_fat32_cluster
    jmp sfc_cluster_loop

sfc_ret:
    ret16

/* Copies [bounce_sects] * 512 bytes from BOUNCE_PHYS -> [ext_dest_addr] via INT 15h AH=87h */
flush_bounce_to_ext:
    movzx eax, word ptr [bounce_sects]
    mov word ptr [bounce_sects_done], ax
    test eax, eax
    jz fbe_ret
    /* CX = word count = bounce_sects * 256 */
    mov cx, ax
    shl cx, 8

    /* Fill destination GDT descriptor at gdt_table + 0x18 */
    mov edx, dword ptr [ext_dest_addr]
    mov word ptr [gdt_dst + 2], dx                   /* base 0..15 */
    shr edx, 16
    mov byte ptr [gdt_dst + 4], dl                   /* base 16..23 */
    mov byte ptr [gdt_dst + 7], dh                   /* base 24..31 */

    push es
    push si
    mov si, LOADER_SEG
    mov es, si
    mov si, offset gdt_table
    mov ah, 0x87
    int 0x15
    pop si
    pop es
    jc err_extmem

    /* Advance ext_dest_addr += bounce_sects * 512 */
    movzx eax, word ptr [bounce_sects]
    shl eax, 9
    add dword ptr [ext_dest_addr], eax
    mov word ptr [bounce_sects], 0
fbe_ret:
    ret16

/* ============================================================================
 * find_root_file:
 *   Input:  DS:SI = 11-byte 8.3 uppercase filename
 *   Output: CF=0, EAX = start cluster, EBX = file size in bytes (CF=1 if not found)
 * ============================================================================ */
find_root_file:
    mov word ptr [search_name_ptr], si
    mov eax, dword ptr [root_cluster]
frf_clus:
    and eax, 0x0FFFFFFF
    cmp eax, 2
    jb frf_not_found
    cmp eax, 0x0FFFFFF8
    jae frf_not_found
    mov dword ptr [cur_cluster], eax

    call16 cluster_to_lba
    movzx cx, byte ptr [sec_per_clus]
frf_sec:
    push cx
    push eax
    mov bx, LOADER_SEG
    mov dx, SCRATCH_BUF
    call16 read_sector_lba

    mov di, SCRATCH_BUF
    mov cx, 16
frf_ent:
    mov al, byte ptr [di]
    test al, al
    jz frf_end
    cmp al, 0xE5
    je frf_skip
    test byte ptr [di + 11], 0x18
    jnz frf_skip

    push cx
    push di
    mov si, word ptr [search_name_ptr]
    mov cx, 11
    cld
    repe cmpsb
    pop di
    pop cx
    je frf_found
frf_skip:
    add di, 32
    loop frf_ent

    pop eax
    pop cx
    inc eax
    loop frf_sec

    mov eax, dword ptr [cur_cluster]
    call16 next_fat32_cluster
    jmp frf_clus

frf_end:
    pop eax
    pop cx
frf_not_found:
    stc
    ret16

frf_found:
    add sp, 6
    mov ebx, dword ptr [di + 28]                     /* file size */
    movzx eax, word ptr [di + 20]
    shl eax, 16
    mov ax, word ptr [di + 26]                       /* first cluster */
    clc
    ret16

/* ============================================================================
 * FAT32 & BIOS INT 13h Helpers
 * ============================================================================ */
cluster_to_lba:
    sub eax, 2
    movzx edx, byte ptr [sec_per_clus]
    imul eax, edx
    add eax, dword ptr [data_start_lba]
    ret16

next_fat32_cluster:
    mov edx, eax
    shr eax, 7
    add eax, dword ptr [fat_start_lba]
    cmp eax, dword ptr [cached_fat_lba]
    je fat_cache_hit
    mov dword ptr [cached_fat_lba], eax
    push edx
    mov bx, LOADER_SEG
    mov dx, FAT_CACHE_BUF
    call16 read_sector_lba
    pop edx
fat_cache_hit:
    and dx, 0x007F
    shl dx, 2
    mov bx, dx
    mov eax, dword ptr [bx + FAT_CACHE_BUF]
    ret16

/* Multi-sector read: EAX=LBA, DX=count (1..64), BX=dest_seg, SI=dest_off */
read_sectors_lba:
    push eax
    mov word ptr [dap_count], dx
    mov dword ptr [dap_lba_lo], eax
    mov word ptr [dap_buf_off], si
    mov word ptr [dap_buf_seg], bx
    mov ah, 0x42
    mov dl, byte ptr [boot_drive]
    mov si, offset dap
    int 0x13
    pop eax
    jc err_disk
    ret16

read_sector_lba:
    push eax
    mov word ptr [dap_count], 1
    mov dword ptr [dap_lba_lo], eax
    mov word ptr [dap_buf_off], dx
    mov word ptr [dap_buf_seg], bx
    mov ah, 0x42
    mov dl, byte ptr [boot_drive]
    mov si, offset dap
    int 0x13
    pop eax
    jc err_disk
    ret16

print_str:
    lodsb
    test al, al
    jz ps_done
    mov ah, 0x0E
    xor bx, bx
    int 0x10
    jmp print_str
ps_done:
    ret16

err_cfg:
    mov si, offset msg_err_cfg
    jmp fatal
err_kern:
    mov si, offset msg_err_kern
    jmp fatal
err_hdr:
    mov si, offset msg_err_hdr
    jmp fatal
err_initrd:
    mov si, offset msg_err_initrd
    jmp fatal
err_extmem:
    mov si, offset msg_err_extmem
    jmp fatal
err_disk:
    mov si, offset msg_err_disk
fatal:
    call16 print_str
    cli
    hlt
    jmp fatal

/* ============================================================================
 * Data & GDT for BIOS INT 15h AH=87h
 * ============================================================================ */
.align 8
gdt_table:
    .quad 0                                          /* 0x00: null */
    .quad 0                                          /* 0x08: GDT descriptor (filled by BIOS) */
gdt_src:
    .word 0xFFFF                                     /* limit 0..15 */
    .word 0x0000                                     /* base 0..15 (0x00030000) */
    .byte 0x03                                       /* base 16..23 */
    .byte 0x93                                       /* access: present, ring0, data, rw */
    .byte 0x00                                       /* flags/limit high */
    .byte 0x00                                       /* base 24..31 */
gdt_dst:
    .word 0xFFFF                                     /* limit 0..15 */
    .word 0x0000                                     /* base 0..15 (patched) */
    .byte 0x00                                       /* base 16..23 (patched) */
    .byte 0x93                                       /* access */
    .byte 0x00                                       /* flags */
    .byte 0x00                                       /* base 24..31 (patched) */
    .quad 0                                          /* 0x20: BIOS CS */
    .quad 0                                          /* 0x28: BIOS SS */

.align 4
dap:
    .byte 0x10, 0x00
dap_count:
    .word 1
dap_buf_off:
    .word 0
dap_buf_seg:
    .word 0
dap_lba_lo:
    .long 0
dap_lba_hi:
    .long 0

fat_start_lba:    .long 0
data_start_lba:   .long 0
root_cluster:     .long 0
cur_cluster:      .long 0
cached_fat_lba:   .long 0xFFFFFFFF
kern_cluster:     .long 0
kern_size:        .long 0
initrd_size:      .long 0
file_sects_left:  .long 0
ext_dest_addr:    .long 0
setup_total_sects:.word 0
setup_sects_left: .word 0
setup_dest_seg:   .word 0
bounce_sects:     .word 0
bounce_sects_done:.word 0
search_name_ptr:  .word 0
boot_drive:       .byte 0
sec_per_clus:     .byte 0
loading_kernel:   .byte 0

cfg_name:         .ascii "BGLINUX CFG"
msg_banner:       .asciz "[beagle] Loading Linux kernel...\r\n"
msg_initrd:       .asciz "[beagle] Loading initrd...\r\n"
msg_boot:         .asciz "[beagle] Booting Linux bzImage!\r\n"
msg_err_cfg:      .asciz "[beagle] Missing/invalid BGLINUX.CFG\r\n"
msg_err_kern:     .asciz "[beagle] Missing Linux kernel\r\n"
msg_err_hdr:      .asciz "[beagle] Invalid bzImage HdrS\r\n"
msg_err_initrd:   .asciz "[beagle] Missing initrd\r\n"
msg_err_extmem:   .asciz "[beagle] INT 15h AH=87h extended mem error\r\n"
msg_err_disk:     .asciz "[beagle] BIOS disk read error\r\n"
