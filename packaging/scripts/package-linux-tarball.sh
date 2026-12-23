#!/usr/bin/env bash
set -euo pipefail

# Build a Linux release tarball (beagle-<version>-linux-<arch>.tar.gz).
#
# Usage:
#   packaging/scripts/package-linux-tarball.sh [--version 0.1.0] [--arch x86_64|aarch64]
#                                              [--bin-dir target/release] [--out-dir dist]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

VERSION=""
ARCH="$(uname -m)"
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

if [[ -z "${COMPLETIONS_BIN}" ]]; then
  COMPLETIONS_BIN="${BIN_DIR}/beagle"
fi

mkdir -p "${OUT_DIR}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/beagle-linux-tar.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE_NAME="beagle-${VERSION}-linux-${ARCH}"
STAGE="${WORK_DIR}/${STAGE_NAME}"
mkdir -p \
  "${STAGE}/bin" \
  "${STAGE}/completions" \
  "${STAGE}/share/man/man1" \
  "${STAGE}/share/applications" \
  "${STAGE}/share/icons/hicolor/scalable/apps" \
  "${STAGE}/share/polkit-1/actions" \
  "${STAGE}/include" \
  "${STAGE}/lib"

install -m 0755 "${BIN_DIR}/beagle" "${STAGE}/bin/beagle"
install -m 0755 "${BIN_DIR}/beagle-gui" "${STAGE}/bin/beagle-gui"
"${COMPLETIONS_BIN}" completions bash > "${STAGE}/completions/beagle.bash"
"${COMPLETIONS_BIN}" completions zsh  > "${STAGE}/completions/_beagle"
"${COMPLETIONS_BIN}" completions fish > "${STAGE}/completions/beagle.fish"
cp "${ROOT_DIR}/packaging/man/beagle.1" "${STAGE}/share/man/man1/beagle.1"
cp "${ROOT_DIR}/packaging/linux/beagle-gui.desktop" "${STAGE}/share/applications/"
cp "${ROOT_DIR}/packaging/assets/beagle.svg" "${STAGE}/share/icons/hicolor/scalable/apps/"
cp "${ROOT_DIR}/packaging/linux/io.github.beagle.policy" "${STAGE}/share/polkit-1/actions/"
cp "${ROOT_DIR}/crates/beagle-ffi/include/beagle.h" "${STAGE}/include/beagle.h"
if [[ -f "${BIN_DIR}/libbeagle_ffi.so" ]]; then
  cp "${BIN_DIR}/libbeagle_ffi.so" "${STAGE}/lib/"
fi
cp "${ROOT_DIR}/README.md" "${STAGE}/README.md"

OUT_PATH="${OUT_DIR}/${STAGE_NAME}.tar.gz"
tar -C "${WORK_DIR}" -czf "${OUT_PATH}" "${STAGE_NAME}"
echo "Created ${OUT_PATH}"
