#!/usr/bin/env python3
"""Headless QEMU BIOS + UEFI boot regression test suite for Beagle CI.

Runs two deterministic, zero-external-ISO boot tests using real QEMU x86_64 hardware emulation:
  1. Legacy BIOS FreeDOS USB boot (`beagle freedos --virtual-size`):
     Boots Stage-0 MBR -> FAT32 Stage-1/2 VBR -> built-in 16-bit KERNEL.SYS shell,
     reads live VGA text memory (0xB8000) via QMP, sends `DIR<Enter>`, and verifies
     that copied user files (`BIOSUPD`) appear in the live DOS shell listing.
  2. UEFI exFAT Dual-Partition USB boot (`beagle flash --mode iso --fs exfat --virtual-size`):
     Flashes a synthetic ISO9660 image onto GPT exFAT + 2 MiB FAT12 ESP, boots under OVMF,
     and verifies Beagle's pure-Rust `uefi-exfat` driver mounts the exFAT volume and
     attempts to chainload `\\EFI\\BOOT\\BOOTX64.EFI`.
"""

from __future__ import annotations

import argparse
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

OVMF_CODE_CANDIDATES = [
    Path("/opt/homebrew/share/qemu/edk2-x86_64-code.fd"),
    Path("/usr/local/share/qemu/edk2-x86_64-code.fd"),
    Path("/usr/share/OVMF/OVMF_CODE_4M.fd"),
    Path("/usr/share/OVMF/OVMF_CODE.fd"),
    Path("/usr/share/edk2/ovmf/OVMF_CODE.fd"),
    Path("/usr/share/qemu/OVMF.fd"),
]


def find_ovmf_code() -> Path:
    for cand in OVMF_CODE_CANDIDATES:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "Could not locate OVMF x86_64 UEFI firmware (checked: "
        + ", ".join(str(p) for p in OVMF_CODE_CANDIDATES)
        + ")"
    )


class QmpClient:
    def __init__(self, proc: subprocess.Popen[str]):
        assert proc.stdin is not None and proc.stdout is not None
        self.w = proc.stdin
        self.r = proc.stdout
        self._read_reply()  # QMP greeting
        self.cmd("qmp_capabilities")

    def _read_reply(self) -> dict:
        while True:
            line = self.r.readline()
            if not line:
                return {}
            line = line.strip()
            if line.startswith("{"):
                return json.loads(line)

    def cmd(self, execute: str, arguments: dict | None = None) -> dict:
        msg = {"execute": execute}
        if arguments:
            msg["arguments"] = arguments
        self.w.write(json.dumps(msg) + "\n")
        self.w.flush()
        while True:
            rep = self._read_reply()
            if not rep or "return" in rep or "error" in rep:
                return rep


def read_vga_text(qmp: QmpClient, dump_path: Path) -> str:
    qmp.cmd("pmemsave", {"val": 0xB8000, "size": 4000, "filename": str(dump_path)})
    if not dump_path.is_file():
        return ""
    raw = dump_path.read_bytes()
    chars = []
    for row in range(25):
        line = []
        for col in range(80):
            idx = (row * 80 + col) * 2
            ch = raw[idx] if idx < len(raw) else 0x20
            line.append(chr(ch) if 32 <= ch < 127 else " ")
        chars.append("".join(line).rstrip())
    return "\n".join(chars)


def send_keys(qmp: QmpClient, keys: list[str]) -> None:
    for k in keys:
        qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": k}]})
        time.sleep(0.08)


def build_minimal_iso9660(out_path: Path) -> None:
    """Build a minimal valid ISO9660 image containing /EFI/BOOT/BOOTX64.EFI and /README.TXT."""
    SEC = 2048

    def dir_rec(name_bytes: bytes, lba: int, size: int, is_dir: bool) -> bytes:
        rec_len = 33 + len(name_bytes)
        if rec_len % 2 == 1:
            rec_len += 1
        rec = bytearray(rec_len)
        rec[0] = rec_len
        rec[2:6] = struct.pack("<I", lba)
        rec[6:10] = struct.pack(">I", lba)
        rec[10:14] = struct.pack("<I", size)
        rec[14:18] = struct.pack(">I", size)
        rec[25] = 0x02 if is_dir else 0x00
        rec[28:30] = struct.pack("<H", 1)
        rec[30:32] = struct.pack(">H", 1)
        rec[32] = len(name_bytes)
        rec[33 : 33 + len(name_bytes)] = name_bytes
        return bytes(rec)

    # Sector layout:
    # 16: PVD, 17: Terminator, 18: root dir, 19: EFI dir, 20: EFI/BOOT dir,
    # 21: README.TXT, 22: BOOTX64.EFI
    readme = b"Beagle CI UEFI exFAT boot test payload\r\n"
    # Minimal placeholder bytes (uefi-exfat mounts exFAT and calls LoadImage on \EFI\BOOT\BOOTX64.EFI)
    dummy_efi = b"MZ" + b"\x00" * 510

    root_dir = (
        dir_rec(b"\x00", 18, SEC, True)
        + dir_rec(b"\x01", 18, SEC, True)
        + dir_rec(b"EFI", 19, SEC, True)
        + dir_rec(b"README.TXT;1", 21, len(readme), False)
    )
    efi_dir = (
        dir_rec(b"\x00", 19, SEC, True)
        + dir_rec(b"\x01", 18, SEC, True)
        + dir_rec(b"BOOT", 20, SEC, True)
    )
    boot_dir = (
        dir_rec(b"\x00", 20, SEC, True)
        + dir_rec(b"\x01", 19, SEC, True)
        + dir_rec(b"BOOTX64.EFI;1", 22, len(dummy_efi), False)
    )

    total_secs = 26
    img = bytearray(total_secs * SEC)

    # Primary Volume Descriptor at LBA 16
    pvd = img[16 * SEC : 17 * SEC]
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    label = b"BEAGLE_CI_EXFAT"
    pvd[40 : 40 + len(label)] = label
    pvd[80:84] = struct.pack("<I", total_secs)
    pvd[84:88] = struct.pack(">I", total_secs)
    pvd[128:130] = struct.pack("<H", SEC)
    pvd[130:132] = struct.pack(">H", SEC)
    root_entry = dir_rec(b"\x00", 18, SEC, True)
    pvd[156 : 156 + len(root_entry)] = root_entry
    img[16 * SEC : 17 * SEC] = pvd

    # Volume Descriptor Set Terminator at LBA 17
    img[17 * SEC] = 255
    img[17 * SEC + 1 : 17 * SEC + 6] = b"CD001"
    img[17 * SEC + 6] = 1

    img[18 * SEC : 18 * SEC + len(root_dir)] = root_dir
    img[19 * SEC : 19 * SEC + len(efi_dir)] = efi_dir
    img[20 * SEC : 20 * SEC + len(boot_dir)] = boot_dir
    img[21 * SEC : 21 * SEC + len(readme)] = readme
    img[22 * SEC : 22 * SEC + len(dummy_efi)] = dummy_efi

    out_path.write_bytes(bytes(img))


def test_bios_freedos(beagle: Path, tmp: Path, timeout_s: float) -> None:
    print("[1/2] Legacy BIOS FreeDOS USB boot test...")
    marker = tmp / "BIOSUPD.TXT"
    marker.write_text("BEAGLE BIOS MARKER\n", encoding="utf-8")
    disk = tmp / "freedos.img"

    subprocess.run(
        [
            str(beagle),
            "freedos",
            "--yes",
            "--virtual-size",
            "64",
            "--copy",
            str(marker),
            str(disk),
        ],
        check=True,
    )

    qemu_cmd = [
        "qemu-system-x86_64",
        "-m",
        "128",
        "-display",
        "none",
        "-qmp",
        "stdio",
        "-device",
        "usb-ehci,id=ehci",
        "-drive",
        f"if=none,id=usbstick,format=raw,file={disk}",
        "-device",
        "usb-storage,bus=ehci.0,drive=usbstick,bootindex=1",
    ]
    proc = subprocess.Popen(
        qemu_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    dump_path = tmp / "vga.bin"
    try:
        qmp = QmpClient(proc)
        deadline = time.monotonic() + timeout_s
        screen = ""
        while time.monotonic() < deadline:
            screen = read_vga_text(qmp, dump_path)
            if "C:\\>" in screen:
                break
            time.sleep(0.25)

        if "C:\\>" not in screen:
            raise AssertionError(f"FreeDOS shell prompt not reached in BIOS VGA:\n{screen}")

        # Run DIR inside the live 16-bit DOS shell and verify our copied marker file appears!
        send_keys(qmp, ["d", "i", "r", "ret"])
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            screen = read_vga_text(qmp, dump_path)
            if "BIOSUPD" in screen:
                break
            time.sleep(0.25)

        if "BIOSUPD" not in screen:
            raise AssertionError(f"DIR output did not show BIOSUPD in BIOS VGA:\n{screen}")

        qmp.cmd("quit")
        proc.wait(timeout=5)
        print("  PASS: Legacy BIOS SeaBIOS booted Beagle FreeDOS USB and executed DIR (BIOSUPD found)")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_uefi_exfat(beagle: Path, tmp: Path, timeout_s: float) -> None:
    print("[2/2] UEFI exFAT + pure-Rust UEFI:EXFAT chainloader boot test...")
    ovmf_code = find_ovmf_code()
    iso_path = tmp / "synthetic.iso"
    build_minimal_iso9660(iso_path)
    disk = tmp / "uefi_exfat.img"

    subprocess.run(
        [
            str(beagle),
            "flash",
            "--yes",
            "--mode",
            "iso",
            "--fs",
            "exfat",
            "--virtual-size",
            "64",
            str(iso_path),
            str(disk),
        ],
        check=True,
    )

    serial_log = tmp / "uefi_serial.log"
    qemu_cmd = [
        "qemu-system-x86_64",
        "-m",
        "512",
        "-display",
        "none",
        "-no-reboot",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-device",
        "qemu-xhci,id=xhci",
        "-drive",
        f"if=none,id=usbstick,format=raw,file={disk}",
        "-device",
        "usb-storage,bus=xhci.0,drive=usbstick,bootindex=1",
        "-serial",
        f"file:{serial_log}",
    ]
    proc = subprocess.Popen(
        qemu_cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        expected = "[beagle] Mounted exFAT volume; chainloading \\EFI\\BOOT\\BOOTX64.EFI"
        deadline = time.monotonic() + timeout_s
        log_text = ""
        while time.monotonic() < deadline:
            if serial_log.is_file():
                log_text = serial_log.read_text(encoding="utf-8", errors="replace")
                if expected in log_text:
                    break
            time.sleep(0.3)

        if expected not in log_text:
            raise AssertionError(
                f"Expected UEFI exFAT chainloader log not observed on serial console.\n"
                f"Expected: {expected}\nSerial output:\n{log_text}"
            )
        print("  PASS: OVMF booted Beagle UEFI:EXFAT ESP driver, mounted exFAT volume, and chainloaded BOOTX64.EFI")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run headless QEMU BIOS + UEFI boot tests for Beagle.")
    parser.add_argument(
        "--beagle",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "target" / "release" / "beagle",
        help="Path to the compiled beagle CLI binary",
    )
    parser.add_argument("--timeout", type=float, default=25.0, help="Per-test timeout in seconds")
    args = parser.parse_args()

    if not args.beagle.is_file():
        print(f"Error: beagle binary not found at {args.beagle}", file=sys.stderr)
        return 2
    if not shutil.which("qemu-system-x86_64"):
        print("Error: qemu-system-x86_64 not found on PATH", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="beagle-ci-qemu-") as td:
        tmp = Path(td)
        test_bios_freedos(args.beagle, tmp, args.timeout)
        test_uefi_exfat(args.beagle, tmp, args.timeout)

    print("All QEMU BIOS & UEFI boot regression tests PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
