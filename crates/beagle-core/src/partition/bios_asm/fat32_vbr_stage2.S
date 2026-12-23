/*
 * Beagle FAT32 Legacy BIOS VBR Stage-2 (partition sector 2, origin 0x7E00, <= 510 bytes)
 *
 * Searches the FAT32 root directory cluster chain for the 11-byte 8.3 filename
 * embedded at offset 0x04 (0x7E04, e.g. "BOOTMGR    " or "NTLDR      "), loads
 * the entire file cluster-by-cluster directly into 2000:0000 (advancing ES by
 * 0x20 paragraphs per 512-byte sector to safely cross 64 KiB boundaries),
 * restores DL and DS:SI with the FAT32 BPB intact at 0000:7C00, and jumps to
 * 2000:0000.
 */
.code16
.intel_syntax noprefix

/* Pure 16-bit real-mode near call/ret macros (LLVM intel_syntax defaults call/ret to 32-bit). */
.macro call16 target
    .att_syntax
    callw \target
    .intel_syntax noprefix
.endm
.macro ret16
    .byte 0xC3
.endm

/* FAT32 BPB fields at 0000:7C00 */
.equ BPB_SEC_PER_CLUS, 0x7C0D  /* u8 */
.equ BPB_RSVD_SEC,     0x7C0E  /* u16 */
.equ BPB_NUM_FATS,     0x7C10  /* u8 */
.equ BPB_HIDD_SEC,     0x7C1C  /* u32 */
.equ BPB_FAT_SZ32,     0x7C24  /* u32 */
.equ BPB_ROOT_CLUS,    0x7C2C  /* u32 */
.equ BPB_DRV_NUM,      0x7C40  /* u8 */

.equ SAVED_MBR_SI,     0x0500  /* u16 */
.equ SCRATCH_BUF,      0x8000  /* 512-byte sector scratch buffer at 0000:8000 */
.equ LOAD_START_SEG,   0x2000  /* Standard BOOTMGR / NTLDR load segment */

.text
.global _start
_start:
    jmp short stage2_main
    nop
    nop

/* Fixed offset 0x04 (address 0x7E04): 11-byte FAT 8.3 loader filename, patched by Rust */
target_name:
    .ascii "BOOTMGR    "
/* Fixed offset 0x0F (address 0x7E0F): target real-mode load segment (0x2000 for BOOTMGR/NTLDR/BGLINUX, 0x0060 for FreeDOS KERNEL.SYS) */
target_load_seg:
    .word LOAD_START_SEG

stage2_main:
    /* fat_start_lba = BPB_HiddSec + BPB_RsvdSecCnt */
    mov eax, dword ptr [BPB_HIDD_SEC]
    movzx edx, word ptr [BPB_RSVD_SEC]
    add eax, edx
    mov dword ptr [fat_start_lba], eax

    /* data_start_lba = fat_start_lba + (BPB_NumFATs * BPB_FATSz32) */
    movzx ecx, byte ptr [BPB_NUM_FATS]
    mov edx, dword ptr [BPB_FAT_SZ32]
    imul edx, ecx
    add eax, edx
    mov dword ptr [data_start_lba], eax

    /* Walk FAT32 root directory cluster chain starting at BPB_RootClus */
    mov eax, dword ptr [BPB_ROOT_CLUS]

root_cluster_loop:
    and eax, 0x0FFFFFFF
    cmp eax, 2
    jb not_found
    cmp eax, 0x0FFFFFF8
    jae not_found
    mov dword ptr [cur_cluster], eax

    call16 cluster_to_lba           /* returns EAX = first LBA of cluster */
    movzx cx, byte ptr [BPB_SEC_PER_CLUS]

root_sector_loop:
    push cx
    push eax
    /* Read 1 directory sector to 0000:8000 */
    xor bx, bx
    mov dx, SCRATCH_BUF
    call16 read_sector_lba

    /* Scan 16 directory entries (32 bytes each) in 0000:8000 */
    mov di, SCRATCH_BUF
    mov cx, 16
scan_entries:
    mov al, byte ptr [di]
    test al, al
    jz end_of_dir                   /* 0x00 = no more entries */
    cmp al, 0xE5
    je next_entry                   /* deleted entry */
    test byte ptr [di + 11], 0x18   /* skip volume label (0x08), LFN (0x0F), subdir (0x10) */
    jnz next_entry

    /* Compare 11-byte 8.3 filename */
    push cx
    push di
    mov si, offset target_name
    mov cx, 11
    cld
    repe cmpsb
    pop di
    pop cx
    je found_loader

next_entry:
    add di, 32
    loop scan_entries

    pop eax
    pop cx
    inc eax
    loop root_sector_loop

    /* Advance to next root directory cluster */
    mov eax, dword ptr [cur_cluster]
    call16 next_fat32_cluster
    jmp root_cluster_loop

end_of_dir:
    pop eax
    pop cx
not_found:
    mov si, offset msg_missing
    jmp fatal

found_loader:
    /* Clean up saved sector loop registers (eax=4 bytes, cx=2 bytes) */
    add sp, 6

    /* Compute exact number of 512-byte sectors to load: (file_size + 511) >> 9 */
    mov eax, dword ptr [di + 28]
    add eax, 511
    shr eax, 9
    mov word ptr [sectors_left], ax

    /* Extract starting cluster: (dir[20..22] << 16) | dir[26..28] */
    movzx eax, word ptr [di + 20]
    shl eax, 16
    mov ax, word ptr [di + 26]

    mov bx, word ptr [target_load_seg]
    mov word ptr [load_seg], bx

load_cluster_loop:
    and eax, 0x0FFFFFFF
    cmp word ptr [sectors_left], 0
    je load_done
    cmp eax, 2
    jb load_done
    cmp eax, 0x0FFFFFF8
    jae load_done
    mov dword ptr [cur_cluster], eax

    call16 cluster_to_lba
    movzx cx, byte ptr [BPB_SEC_PER_CLUS]

load_sector_loop:
    cmp word ptr [sectors_left], 0
    je load_done
    push cx
    push eax
    mov bx, word ptr [load_seg]
    xor dx, dx                      /* load_seg:0000 */
    call16 read_sector_lba
    add word ptr [load_seg], 0x0020 /* +512 bytes = +0x20 paragraphs */
    dec word ptr [sectors_left]
    pop eax
    pop cx
    inc eax
    loop load_sector_loop

    mov eax, dword ptr [cur_cluster]
    call16 next_fat32_cluster
    jmp load_cluster_loop

load_done:
    /* Restore BIOS boot register contract (Windows BOOTMGR/NTLDR + FreeDOS KERNEL.SYS) */
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov dl, byte ptr [BPB_DRV_NUM]
    mov bl, dl                      /* FreeDOS KERNEL.SYS expects boot drive in BL */
    mov bp, 0x7C00                  /* FreeDOS KERNEL.SYS expects BPB pointer in BP */
    mov si, word ptr [SAVED_MBR_SI]
    push word ptr [target_load_seg]
    push 0
    .byte 0xCB                      /* 16-bit far return -> target_load_seg:0000 */

/*
 * cluster_to_lba:
 *   Input:  EAX = cluster (>= 2)
 *   Output: EAX = data_start_lba + (cluster - 2) * BPB_SecPerClus
 */
cluster_to_lba:
    sub eax, 2
    movzx edx, byte ptr [BPB_SEC_PER_CLUS]
    imul eax, edx
    add eax, dword ptr [data_start_lba]
    ret16

/*
 * next_fat32_cluster:
 *   Input:  EAX = current cluster
 *   Output: EAX = next cluster (& 0x0FFFFFFF)
 */
next_fat32_cluster:
    mov edx, eax
    shr eax, 7                      /* 128 FAT32 entries per 512-byte sector */
    add eax, dword ptr [fat_start_lba]
    push edx
    xor bx, bx
    mov dx, SCRATCH_BUF
    call16 read_sector_lba
    pop edx
    and dx, 0x007F
    shl dx, 2
    mov bx, dx
    mov eax, dword ptr [bx + SCRATCH_BUF]
    ret16

/*
 * read_sector_lba:
 *   Input: EAX = LBA, BX = dest segment, DX = dest offset
 *   Clobbers: SI
 */
read_sector_lba:
    push eax
    mov dword ptr [dap_lba_lo], eax
    mov word ptr [dap_buf_off], dx
    mov word ptr [dap_buf_seg], bx
    mov ah, 0x42
    mov dl, byte ptr [BPB_DRV_NUM]
    mov si, offset dap
    int 0x13
    pop eax
    jc disk_err
    ret16

disk_err:
    mov si, offset msg_disk
fatal:
    lodsb
    test al, al
    jz halt
    mov ah, 0x0E
    xor bx, bx
    int 0x10
    jmp fatal
halt:
    cli
    hlt
    jmp halt

/* Variables & DAP */
fat_start_lba:
    .long 0
data_start_lba:
    .long 0
cur_cluster:
    .long 0
load_seg:
    .word 0
sectors_left:
    .word 0

.align 4
dap:
    .byte 0x10
    .byte 0x00
    .word 1
dap_buf_off:
    .word 0
dap_buf_seg:
    .word 0
dap_lba_lo:
    .long 0
dap_lba_hi:
    .long 0

msg_missing:
    .asciz "No loader"
msg_disk:
    .asciz "Disk err"
