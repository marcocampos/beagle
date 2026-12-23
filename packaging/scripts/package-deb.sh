#!/usr/bin/env bash
set -euo pipefail

# Build a Debian/Ubuntu .deb package for Beagle (CLI + GUI + desktop/Polkit/completions/man).
#
# Usage:
#   packaging/scripts/package-deb.sh [--version 0.1.0] [--arch amd64|arm64]
#                                    [--bin-dir target/release] [--out-dir dist]
#                                    [--completions-bin target/release/beagle]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

VERSION=""
ARCH=""
BIN_DIR="${ROOT_DIR}/target/release"
COMPLETIONS_BIN=""
OUT_DIR="${ROOT_DIR}/dist"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --completions-bin) COMPLETIONS_BIN="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${VERSION}" ]]; then
  VERSION="$(awk -F'"' '/^version = /{print $2; exit}' "${ROOT_DIR}/Cargo.toml")"
fi

if [[ -z "${ARCH}" ]]; then
  case "$(uname -m)" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) ARCH="$(uname -m)" ;;
  esac
fi

if [[ -z "${COMPLETIONS_BIN}" ]]; then
  COMPLETIONS_BIN="${BIN_DIR}/beagle"
fi

mkdir -p "${OUT_DIR}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/beagle-deb-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

PKG_ROOT="${WORK_DIR}/pkg"
mkdir -p \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/share/applications" \
  "${PKG_ROOT}/usr/share/icons/hicolor/scalable/apps" \
  "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps" \
  "${PKG_ROOT}/usr/share/metainfo" \
  "${PKG_ROOT}/usr/share/polkit-1/actions" \
  "${PKG_ROOT}/usr/share/bash-completion/completions" \
  "${PKG_ROOT}/usr/share/zsh/site-functions" \
  "${PKG_ROOT}/usr/share/fish/vendor_completions.d" \
  "${PKG_ROOT}/usr/share/man/man1"

install -m 0755 "${BIN_DIR}/beagle" "${PKG_ROOT}/usr/bin/beagle"
install -m 0755 "${BIN_DIR}/beagle-gui" "${PKG_ROOT}/usr/bin/beagle-gui"
install -m 0644 "${ROOT_DIR}/packaging/linux/beagle-gui.desktop" \
  "${PKG_ROOT}/usr/share/applications/beagle-gui.desktop"
install -m 0644 "${ROOT_DIR}/packaging/assets/beagle.svg" \
  "${PKG_ROOT}/usr/share/icons/hicolor/scalable/apps/beagle.svg"
python3 "${ROOT_DIR}/packaging/scripts/generate_icons.py" \
  --png "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps/beagle.png" --size 256
chmod 0644 "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps/beagle.png"
install -m 0644 "${ROOT_DIR}/packaging/linux/io.github.beagle.Beagle.metainfo.xml" \
  "${PKG_ROOT}/usr/share/metainfo/io.github.beagle.Beagle.metainfo.xml"
install -m 0644 "${ROOT_DIR}/packaging/linux/io.github.beagle.policy" \
  "${PKG_ROOT}/usr/share/polkit-1/actions/io.github.beagle.policy"

gzip -n -9 -c "${ROOT_DIR}/packaging/man/beagle.1" > "${PKG_ROOT}/usr/share/man/man1/beagle.1.gz"
chmod 0644 "${PKG_ROOT}/usr/share/man/man1/beagle.1.gz"

"${COMPLETIONS_BIN}" completions bash > "${PKG_ROOT}/usr/share/bash-completion/completions/beagle"
"${COMPLETIONS_BIN}" completions zsh  > "${PKG_ROOT}/usr/share/zsh/site-functions/_beagle"
"${COMPLETIONS_BIN}" completions fish > "${PKG_ROOT}/usr/share/fish/vendor_completions.d/beagle.fish"
chmod 0644 \
  "${PKG_ROOT}/usr/share/bash-completion/completions/beagle" \
  "${PKG_ROOT}/usr/share/zsh/site-functions/_beagle" \
  "${PKG_ROOT}/usr/share/fish/vendor_completions.d/beagle.fish"

INSTALLED_SIZE="$(du -sk "${PKG_ROOT}/usr" | awk '{print $1}')"

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: beagle
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6, libgl1, libxkbcommon0
Recommends: polkitd | policykit-1, xdg-desktop-portal
Maintainer: Beagle Maintainers <maintainers@beagle.invalid>
Description: Cross-platform Rufus-inspired bootable USB creator
 Beagle creates bootable Windows, Linux, and FreeDOS USB drives from ISO and
 raw disk images, and tests USB flash drives for fake capacity or bad blocks.
 Includes both the beagle CLI and the native beagle-gui desktop application.
EOF
chmod 0644 "${PKG_ROOT}/DEBIAN/control"

DEB_PATH="${OUT_DIR}/beagle_${VERSION}_${ARCH}.deb"
if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --build --root-owner-group "${PKG_ROOT}" "${DEB_PATH}"
else
  # Pure-Python fallback (produces a valid Debian binary ar archive without dpkg-deb)
  python3 - "${PKG_ROOT}" "${DEB_PATH}" <<'PY'
import io
import os
import pathlib
import sys
import tarfile

pkg_root = pathlib.Path(sys.argv[1])
deb_path = pathlib.Path(sys.argv[2])

def tar_dir(base: pathlib.Path, skip_debian: bool) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        for root, dirs, files in os.walk(base):
            dirs.sort()
            files.sort()
            rel_root = pathlib.Path(root).relative_to(base)
            if skip_debian and (rel_root == pathlib.Path("DEBIAN") or (rel_root.parts and rel_root.parts[0] == "DEBIAN")):
                continue
            for name in dirs + files:
                full = pathlib.Path(root) / name
                rel = full.relative_to(base)
                if skip_debian and rel.parts and rel.parts[0] == "DEBIAN":
                    continue
                ti = tf.gettarinfo(str(full), arcname="./" + rel.as_posix())
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                if full.is_file():
                    with full.open("rb") as f:
                        tf.addfile(ti, f)
                else:
                    tf.addfile(ti)
    return buf.getvalue()

def ar_member(name: str, data: bytes) -> bytes:
    header = f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode("ascii")
    assert len(header) == 60
    pad = b"\n" if (len(data) % 2 == 1) else b""
    return header + data + pad

control_tar = tar_dir(pkg_root / "DEBIAN", skip_debian=False)
data_tar = tar_dir(pkg_root, skip_debian=True)

with deb_path.open("wb") as out:
    out.write(b"!<arch>\n")
    out.write(ar_member("debian-binary", b"2.0\n"))
    out.write(ar_member("control.tar.gz", control_tar))
    out.write(ar_member("data.tar.gz", data_tar))
PY
fi

echo "Created ${DEB_PATH}"
