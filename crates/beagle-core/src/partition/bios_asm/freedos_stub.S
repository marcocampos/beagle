/*
 * Beagle Minimal DOS-Compatible Utility Shell (`KERNEL.SYS`, origin 0x0000 at segment 0x0060)
 *
 * Loaded by Beagle's Stage-2 FAT32 VBR using the exact FreeDOS KERNEL.SYS boot contract:
 *   CS:IP = 0060:0000, BL = BIOS boot drive (0x80), BP = 0x7C00 (FAT32 BPB).
 *
 * Provides a self-contained real-mode interactive shell (`C:\>`) supporting DIR, VER, MEM,
 * CLS, HELP, REBOOT, and HALT. Users can replace KERNEL.SYS with upstream FreeDOS KERNEL.SYS
 * + COMMAND.COM on the same FAT32 volume without modifying the VBR.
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

.equ KERN_SEG,         0x0060
.equ SCRATCH_BUF,      0x2000
.equ BPB_SEC_PER_CLUS, 0x7C0D
.equ BPB_RSVD_SEC,     0x7C0E
.equ BPB_NUM_FATS,     0x7C10
.equ BPB_HIDD_SEC,     0x7C1C
.equ BPB_FAT_SZ32,     0x7C24
.equ BPB_ROOT_CLUS,    0x7C2C

.text
.global _start
_start:
    cli
    mov ax, KERN_SEG
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7000
    xor ax, ax
    mov fs, ax
    sti

    mov byte ptr [boot_drive], bl

    /* Compute FAT32 geometry from BPB at 0000:7C00 */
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

    mov si, offset msg_banner
    call16 print_str

shell_loop:
    mov si, offset msg_prompt
    call16 print_str

    /* Read command line up to 60 chars into cmd_buf */
    mov di, offset cmd_buf
    xor cx, cx
read_char:
    xor ah, ah
    int 0x16
    cmp al, 0x0D                                     /* Enter */
    je cmd_done
    cmp al, 0x08                                     /* Backspace */
    je handle_bs
    cmp al, 0x20
    jb read_char
    cmp cx, 60
    jae read_char

    /* Uppercase ASCII for case-insensitive DOS commands */
    cmp al, 'a'
    jb store_ch
    cmp al, 'z'
    ja store_ch
    sub al, 32
store_ch:
    mov byte ptr [di], al
    inc di
    inc cx
    mov ah, 0x0E
    xor bx, bx
    int 0x10
    jmp read_char

handle_bs:
    test cx, cx
    jz read_char
    dec di
    dec cx
    mov si, offset msg_bs
    call16 print_str
    jmp read_char

cmd_done:
    mov byte ptr [di], 0
    mov si, offset msg_crlf
    call16 print_str

    test cx, cx
    jz shell_loop

    mov si, offset cmd_help
    call16 cmd_eq
    je do_help

    mov si, offset cmd_ver
    call16 cmd_eq
    je do_ver

    mov si, offset cmd_mem
    call16 cmd_eq
    je do_mem

    mov si, offset cmd_dir
    call16 cmd_eq
    je do_dir

    mov si, offset cmd_cls
    call16 cmd_eq
    je do_cls

    mov si, offset cmd_reboot
    call16 cmd_eq
    je do_reboot

    mov si, offset cmd_halt
    call16 cmd_eq
    je do_halt

    mov si, offset msg_unknown
    call16 print_str
    jmp shell_loop

do_help:
    mov si, offset msg_help
    call16 print_str
    jmp shell_loop

do_ver:
    mov si, offset msg_ver
    call16 print_str
    jmp shell_loop

do_mem:
    mov si, offset msg_mem_pre
    call16 print_str
    int 0x12                                         /* AX = base memory in KiB */
    call16 print_dec_u16
    mov si, offset msg_mem_post
    call16 print_str
    jmp shell_loop

do_cls:
    mov ax, 0x0003
    int 0x10
    jmp shell_loop

do_reboot:
    .byte 0xEA
    .word 0x0000
    .word 0xFFFF

do_halt:
    mov si, offset msg_halt
    call16 print_str
    cli
    hlt
    jmp do_halt

do_dir:
    mov si, offset msg_dir_hdr
    call16 print_str
    mov eax, dword ptr [root_cluster]
    and eax, 0x0FFFFFFF
    sub eax, 2
    movzx edx, byte ptr [sec_per_clus]
    imul eax, edx
    add eax, dword ptr [data_start_lba]
    movzx cx, byte ptr [sec_per_clus]
dir_sec_loop:
    push cx
    push eax
    mov dword ptr [dap_lba_lo], eax
    mov word ptr [dap_buf_off], SCRATCH_BUF
    mov word ptr [dap_buf_seg], KERN_SEG
    mov ah, 0x42
    mov dl, byte ptr [boot_drive]
    mov si, offset dap
    int 0x13
    jc dir_done_pop

    mov di, SCRATCH_BUF
    mov cx, 16
dir_ent_loop:
    mov al, byte ptr [di]
    test al, al
    jz dir_done_pop
    cmp al, 0xE5
    je dir_next_ent
    mov al, byte ptr [di + 11]
    cmp al, 0x0F                                     /* skip LFN */
    je dir_next_ent
    test al, 0x08                                    /* skip volume label */
    jnz dir_next_ent

    /* Print 8.3 name */
    push cx
    mov si, di
    mov cx, 8
dir_p8:
    lodsb
    mov ah, 0x0E
    xor bx, bx
    int 0x10
    loop dir_p8
    mov al, ' '
    mov ah, 0x0E
    int 0x10
    mov cx, 3
dir_p3:
    lodsb
    mov ah, 0x0E
    int 0x10
    loop dir_p3
    mov si, offset msg_crlf
    call16 print_str
    pop cx

dir_next_ent:
    add di, 32
    loop dir_ent_loop

    pop eax
    pop cx
    inc eax
    loop dir_sec_loop
    jmp shell_loop

dir_done_pop:
    pop eax
    pop cx
    jmp shell_loop

/* Compare cmd_buf with DS:SI (NUL-terminated); sets ZF=1 on exact match */
cmd_eq:
    mov di, offset cmd_buf
ce_loop:
    mov al, byte ptr [si]
    cmp al, byte ptr [di]
    jne ce_ret
    test al, al
    jz ce_ret
    inc si
    inc di
    jmp ce_loop
ce_ret:
    ret16

print_dec_u16:
    mov bx, 10
    xor cx, cx
pd_div:
    xor dx, dx
    div bx
    push dx
    inc cx
    test ax, ax
    jnz pd_div
pd_out:
    pop ax
    add al, '0'
    mov ah, 0x0E
    xor bx, bx
    int 0x10
    loop pd_out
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

.align 4
dap:
    .byte 0x10, 0x00
    .word 1
dap_buf_off:   .word 0
dap_buf_seg:   .word 0
dap_lba_lo:    .long 0
dap_lba_hi:    .long 0

fat_start_lba:  .long 0
data_start_lba: .long 0
root_cluster:   .long 0
boot_drive:     .byte 0
sec_per_clus:   .byte 0

cmd_buf:        .space 64

cmd_help:       .asciz "HELP"
cmd_ver:        .asciz "VER"
cmd_mem:        .asciz "MEM"
cmd_dir:        .asciz "DIR"
cmd_cls:        .asciz "CLS"
cmd_reboot:     .asciz "REBOOT"
cmd_halt:       .asciz "HALT"

msg_banner:
    .asciz "Beagle FreeDOS-Compatible Boot Environment v0.1\r\nType HELP for commands (or replace KERNEL.SYS with FreeDOS KERNEL.SYS).\r\n\r\n"
msg_prompt:     .asciz "C:\\>"
msg_bs:         .asciz "\x08 \x08"
msg_crlf:       .asciz "\r\n"
msg_unknown:    .asciz "Bad command or file name\r\n"
msg_help:       .asciz "Commands: DIR  VER  MEM  CLS  HELP  REBOOT  HALT\r\n"
msg_ver:        .asciz "Beagle DOS Shell 0.1 (FreeDOS FAT32 VBR compatible)\r\n"
msg_mem_pre:    .asciz "Conventional memory: "
msg_mem_post:   .asciz " KB\r\n"
msg_dir_hdr:    .asciz " Volume in drive C is BEAGLE_DOS\r\n Directory of C:\\\r\n"
msg_halt:       .asciz "System halted.\r\n"
