/*
 * Beagle FAT32 Legacy BIOS VBR Stage-1 (placed at VBR bytes 90..510, origin 0x7C5A)
 *
 * Preserves the FAT32 BPB at 0x7C00..0x7C5A, records DL into BPB.BS_DrvNum (0x7C40)
 * and active MBR partition pointer SI at 0x0500, loads Stage-2 (partition sector 2)
 * to 0000:7E00 via INT 13h AH=42h, and jumps to 0x7E00.
 */
.code16
.intel_syntax noprefix

.equ BPB_HIDD_SEC,   0x7C1C   /* u32 hidden sectors (partition start_lba) */
.equ BPB_DRV_NUM,    0x7C40   /* u8 BIOS drive number */
.equ SAVED_MBR_SI,   0x0500   /* u16 saved DS:SI pointer from MBR */
.equ STAGE2_ADDR,    0x7E00   /* 0000:7E00 */

.text
.global _start
_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00
    sti

    /* Save boot drive & MBR partition entry pointer */
    mov byte ptr [BPB_DRV_NUM], dl
    mov word ptr [SAVED_MBR_SI], si

    /* Compute Stage-2 absolute LBA = BPB_HiddSec + 2 */
    mov eax, dword ptr [BPB_HIDD_SEC]
    add eax, 2
    mov dword ptr [dap_lba_lo], eax
    mov dword ptr [dap_lba_hi], 0

    /* Load Stage-2 sector (1 sector) to 0000:7E00 */
    mov ah, 0x42
    mov dl, byte ptr [BPB_DRV_NUM]
    mov si, offset dap
    int 0x13
    jc vbr_err

    /* Far-jump into Stage-2 at 0000:7E00 (normalizes CS:IP) */
    .byte 0xEA
    .word STAGE2_ADDR
    .word 0x0000

vbr_err:
    mov si, offset msg_err
print_loop:
    lodsb
    test al, al
    jz halt
    mov ah, 0x0E
    xor bx, bx
    int 0x10
    jmp print_loop
halt:
    cli
    hlt
    jmp halt

.align 4
dap:
    .byte 0x10
    .byte 0x00
    .word 1
    .word STAGE2_ADDR
    .word 0x0000
dap_lba_lo:
    .long 0
dap_lba_hi:
    .long 0

msg_err:
    .asciz "Beagle VBR: stage2 read error"
