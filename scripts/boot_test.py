#!/usr/bin/env python3
"""
Automated QEMU x86_64 Legacy BIOS & UEFI boot-test harness for Beagle.

Flashes an ISO into a sparse virtual USB disk image using `beagle flash --virtual-size`
and boots it headless in `qemu-system-x86_64`, capturing VGA screenshots (PNG),
firmware debug logs (SeaBIOS / OVMF debugcon), and CPU register snapshots via QMP.
"""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

QEMU_SHARE_CANDIDATES = [
    Path("/opt/homebrew/share/qemu"),
    Path("/usr/local/share/qemu"),
    Path("/usr/share/qemu"),
    Path("/usr/share/OVMF"),
]


def find_ovmf_firmware() -> tuple[Path, Path | None]:
    for base in QEMU_SHARE_CANDIDATES:
        code = base / "edk2-x86_64-code.fd"
        if code.exists():
            vars_fd = base / "edk2-i386-vars.fd"
            return code, (vars_fd if vars_fd.exists() else None)
    raise FileNotFoundError(
        "Could not locate EDK2/OVMF x86_64 firmware (edk2-x86_64-code.fd)"
    )


class QmpStdioClient:
    def __init__(self, proc: subprocess.Popen):
        assert proc.stdin is not None and proc.stdout is not None
        self.wfile = proc.stdin
        self.rfile = proc.stdout
        # Read QMP greeting
        self._read_msg()
        self.cmd("qmp_capabilities")

    def _read_msg(self) -> dict:
        while True:
            line = self.rfile.readline()
            if not line:
                return {}
            line = line.strip()
            if line.startswith("{"):
                return json.loads(line)

    def cmd(self, execute: str, arguments: dict | None = None) -> dict:
        payload = {"execute": execute}
        if arguments:
            payload["arguments"] = arguments
        self.wfile.write(json.dumps(payload) + "\n")
        self.wfile.flush()
        while True:
            msg = self._read_msg()
            if not msg or "return" in msg or "error" in msg:
                return msg


def convert_ppm_to_png(ppm_path: Path, png_path: Path) -> Path:
    if shutil.which("sips"):
        subprocess.run(
            ["sips", "-s", "format", "png", str(ppm_path), "--out", str(png_path)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        ppm_path.unlink(missing_ok=True)
        return png_path
    return ppm_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Boot-test a Beagle-flashed ISO in QEMU x86_64")
    parser.add_argument("--iso", type=Path, help="Source ISO to flash into a virtual USB disk")
    parser.add_argument("--disk", type=Path, help="Existing virtual USB .img to boot (skips flashing)")
    parser.add_argument(
        "--beagle",
        type=Path,
        default=Path("/Users/marco/Code/beagle/target/release/beagle"),
        help="Path to beagle binary",
    )
    parser.add_argument("--firmware", choices=["bios", "uefi"], default="bios")
    parser.add_argument("--bios-flag", action="store_true", help="Pass --bios to beagle flash")
    parser.add_argument("--scheme", choices=["gpt", "mbr"], default=None)
    parser.add_argument("--size-mib", type=int, default=4096, help="Virtual USB size in MiB")
    parser.add_argument("--memory", default="2048", help="QEMU RAM in MiB")
    parser.add_argument(
        "--snapshots",
        default="5,15,30",
        help="Comma-separated seconds at which to capture VGA screenshots",
    )
    parser.add_argument(
        "--bus",
        choices=["usb", "ide"],
        default="usb",
        help="Attach virtual disk as USB storage (usb-ehci/xhci) or IDE disk",
    )
    parser.add_argument("--out-dir", type=Path, required=True, help="Directory for image, logs, and PNGs")
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    disk_img = args.disk if args.disk else (args.out_dir / "usb.img")

    if not args.disk:
        if not args.iso:
            parser.error("either --iso or --disk is required")
        flash_cmd = [
            str(args.beagle),
            "flash",
            "--yes",
            "--virtual-size",
            str(args.size_mib),
        ]
        if args.bios_flag:
            flash_cmd.append("--bios")
        if args.scheme:
            flash_cmd.extend(["--scheme", args.scheme])
        flash_cmd.extend([str(args.iso), str(disk_img)])
        print("Running:", " ".join(flash_cmd))
        subprocess.run(flash_cmd, check=True)

    fw_log = args.out_dir / "firmware.log"
    fw_log.unlink(missing_ok=True)

    qemu_cmd = [
        "qemu-system-x86_64",
        "-machine",
        "q35" if args.firmware == "uefi" else "pc",
        "-cpu",
        "max",
        "-smp",
        "2",
        "-m",
        str(args.memory),
        "-display",
        "none",
        "-vga",
        "std",
        "-qmp",
        "stdio",
        "-debugcon",
        f"file:{fw_log}",
        "-global",
        "isa-debugcon.iobase=0x402",
        "-no-reboot",
    ]

    if args.firmware == "uefi":
        ovmf_code, ovmf_vars_src = find_ovmf_firmware()
        qemu_cmd.extend([
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        ])
        if ovmf_vars_src is not None:
            ovmf_vars = args.out_dir / "ovmf_vars.fd"
            shutil.copyfile(ovmf_vars_src, ovmf_vars)
            qemu_cmd.extend([
                "-drive",
                f"if=pflash,format=raw,file={ovmf_vars}",
            ])

    if args.bus == "usb":
        controller = "qemu-xhci" if args.firmware == "uefi" else "usb-ehci"
        qemu_cmd.extend([
            "-device",
            f"{controller},id=usbctrl",
            "-drive",
            f"id=usb0,if=none,format=raw,snapshot=on,file={disk_img}",
            "-device",
            "usb-storage,bus=usbctrl.0,drive=usb0,bootindex=1",
        ])
    else:
        qemu_cmd.extend([
            "-drive",
            f"format=raw,snapshot=on,file={disk_img},if=ide,index=0,media=disk",
            "-boot",
            "order=c",
        ])

    print(f"Booting QEMU ({args.firmware.upper()}, bus={args.bus})...")
    proc = subprocess.Popen(
        qemu_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        qmp = QmpStdioClient(proc)
        snaps = sorted(int(s.strip()) for s in args.snapshots.split(",") if s.strip())
        start = time.time()

        for sec in snaps:
            delay = sec - (time.time() - start)
            if delay > 0:
                time.sleep(delay)
            if proc.poll() is not None:
                print(f"QEMU exited early at t={time.time() - start:.1f}s with code {proc.returncode}")
                break
            ppm = args.out_dir / f"screen_{sec:03d}s.ppm"
            png = args.out_dir / f"screen_{sec:03d}s.png"
            qmp.cmd("screendump", {"filename": str(ppm)})
            time.sleep(0.2)
            if ppm.exists():
                out = convert_ppm_to_png(ppm, png)
                print(f"Captured screenshot: {out}")

        # Capture CPU registers for diagnostics (if QEMU is still running)
        if proc.poll() is None:
            regs = qmp.cmd("human-monitor-command", {"command-line": "info registers"})
            if "return" in regs:
                (args.out_dir / "registers.txt").write_text(regs["return"], encoding="utf-8")
            qmp.cmd("quit")
    finally:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    stderr = proc.stderr.read() if proc.stderr else ""
    if stderr.strip():
        print("QEMU stderr:\n" + stderr.strip())

    if fw_log.exists():
        lines = fw_log.read_text(errors="replace").splitlines()
        print(f"Firmware log ({len(lines)} lines) saved to {fw_log}")
        for line in lines[-20:]:
            print("  ", line)

    return 0


if __name__ == "__main__":
    sys.exit(main())
