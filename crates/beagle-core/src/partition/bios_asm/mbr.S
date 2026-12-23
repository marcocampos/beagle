/*
 * Beagle Stage-0 Legacy BIOS MBR Bootloader (16-bit x86 real mode, <= 440 bytes)
 *
 * Relocates itself from 0000:7C00 to 0000:0600, locates the active (0x80) MBR
 * partition entry, loads its first sector (VBR) to 0000:7C00 using BIOS INT 13h
 * LBA Extended Read (AH=42h), verifies the 0xAA55 signature, preserves DL (boot
 * drive) and DS:SI (pointer to active partition entry), and jumps to 0000:7C00.
 *
 * Linked/originated at 0x0600.
 */
.code16
.intel_syntax noprefix

.equ MBR_ORIG,       0x7C00
.equ MBR_RELOC,      0x0600
.equ PART_TABLE,     0x07BE   /* 0x0600 + 446 */
.equ VBR_SIG_ADDR,   0x7DFE   /* 0x7C00 + 510 */

.text
.global _start
_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, MBR_ORIG
    sti

    /* Relocate 512 bytes (256 words) from 0000:7C00 -> 0000:0600 */
    mov si, MBR_ORIG
    mov di, MBR_RELOC
    mov cx, 256
    cld
    rep movsw

    /* Far-jump to relocated code at 0000:(relocated) (16-bit ljmp opcode 0xEA) */
    .byte 0xEA
    .word relocated
    .word 0x0000

relocated:
    /* Save BIOS boot drive number */
    mov [boot_drive], dl

    /* Search 4 MBR partition entries for active flag (0x80) */
    mov si, PART_TABLE
    mov cx, 4
find_active:
    test byte ptr [si], 0x80
    jnz found_active
    add si, 16
    loop find_active

    mov si, offset msg_no_active
    jmp fatal_error

found_active:
    /* Save active partition entry pointer for VBR / BOOTMGR / NTLDR */
    mov [active_entry], si

    /* Populate 16-byte INT 13h Disk Address Packet (DAP) */
    mov eax, dword ptr [si + 8]     /* Active partition start_lba */
    mov dword ptr [dap_lba_lo], eax
    mov dword ptr [dap_lba_hi], 0

    /* INT 13h AH=42h: Extended Read Sectors */
    mov ah, 0x42
    mov dl, [boot_drive]
    mov si, offset dap
    int 0x13
    jc disk_error

    /* Verify VBR boot signature 0xAA55 at 0000:7DFE */
    cmp word ptr [VBR_SIG_ADDR], 0xAA55
    jne bad_vbr

    /* Restore register contract expected by Windows/Linux VBRs */
    mov dl, [boot_drive]
    mov si, [active_entry]
    .byte 0xEA
    .word MBR_ORIG
    .word 0x0000

disk_error:
    mov si, offset msg_disk_err
    jmp fatal_error

bad_vbr:
    mov si, offset msg_bad_vbr

fatal_error:
    lodsb
    test al, al
    jz halt_loop
    mov ah, 0x0E
    xor bx, bx
    int 0x10
    jmp fatal_error

halt_loop:
    cli
    hlt
    jmp halt_loop

/* Data */
boot_drive:
    .byte 0
active_entry:
    .word 0

.align 4
dap:
    .byte 0x10              /* Packet size (16 bytes) */
    .byte 0x00              /* Reserved */
    .word 1                 /* Sector count = 1 */
    .word MBR_ORIG          /* Destination offset = 0x7C00 */
    .word 0x0000            /* Destination segment = 0x0000 */
dap_lba_lo:
    .long 0                 /* LBA low 32 bits */
dap_lba_hi:
    .long 0                 /* LBA high 32 bits */

msg_no_active:
    .asciz "Beagle MBR: no active partition"
msg_disk_err:
    .asciz "Beagle MBR: disk read error"
msg_bad_vbr:
    .asciz "Beagle MBR: missing VBR signature"
