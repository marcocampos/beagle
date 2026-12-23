#!/usr/bin/env bash
set -euo pipefail

# Build macOS Beagle.app bundle, DMG disk image, and release tarball.
#
# Usage:
#   packaging/scripts/package-macos.sh [--version 0.1.0] [--arch arm64|x86_64|universal]
#                                      [--bin-dir target/release] [--out-dir dist]
#                                      [--arm64-bin-dir ...] [--x86_64-bin-dir ...]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

VERSION=""
ARCH="$(uname -m)"
BIN_DIR="${ROOT_DIR}/target/release"
COMPLETIONS_BIN=""
ARM64_BIN_DIR=""
X86_64_BIN_DIR=""
OUT_DIR="${ROOT_DIR}/dist"
SKIP_DMG=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --completions-bin) COMPLETIONS_BIN="$2"; shift 2 ;;
    --arm64-bin-dir) ARM64_BIN_DIR="$2"; shift 2 ;;
    --x86_64-bin-dir) X86_64_BIN_DIR="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --skip-dmg) SKIP_DMG=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${VERSION}" ]]; then
  VERSION="$(awk -F'"' '/^version = /{print $2; exit}' "${ROOT_DIR}/Cargo.toml")"
fi

mkdir -p "${OUT_DIR}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/beagle-macos-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE_BIN="${WORK_DIR}/bin"
mkdir -p "${STAGE_BIN}"

if [[ "${ARCH}" == "universal" ]]; then
  if [[ -z "${ARM64_BIN_DIR}" || -z "${X86_64_BIN_DIR}" ]]; then
    echo "Error: --arch universal requires --arm64-bin-dir and --x86_64-bin-dir" >&2
    exit 1
  fi
  lipo -create -output "${STAGE_BIN}/beagle" "${ARM64_BIN_DIR}/beagle" "${X86_64_BIN_DIR}/beagle"
  lipo -create -output "${STAGE_BIN}/beagle-gui" "${ARM64_BIN_DIR}/beagle-gui" "${X86_64_BIN_DIR}/beagle-gui"
  if [[ -f "${ARM64_BIN_DIR}/libbeagle_ffi.dylib" && -f "${X86_64_BIN_DIR}/libbeagle_ffi.dylib" ]]; then
    lipo -create -output "${STAGE_BIN}/libbeagle_ffi.dylib" \
      "${ARM64_BIN_DIR}/libbeagle_ffi.dylib" "${X86_64_BIN_DIR}/libbeagle_ffi.dylib"
  fi
else
  cp "${BIN_DIR}/beagle" "${STAGE_BIN}/beagle"
  cp "${BIN_DIR}/beagle-gui" "${STAGE_BIN}/beagle-gui"
  if [[ -f "${BIN_DIR}/libbeagle_ffi.dylib" ]]; then
    cp "${BIN_DIR}/libbeagle_ffi.dylib" "${STAGE_BIN}/libbeagle_ffi.dylib"
  fi
fi

chmod 0755 "${STAGE_BIN}/beagle" "${STAGE_BIN}/beagle-gui"

# Generate shell completions using the host-executable CLI binary
if [[ -z "${COMPLETIONS_BIN}" ]]; then
  COMPLETIONS_BIN="${STAGE_BIN}/beagle"
fi
COMP_DIR="${WORK_DIR}/completions"
mkdir -p "${COMP_DIR}"
"${COMPLETIONS_BIN}" completions bash > "${COMP_DIR}/beagle.bash"
"${COMPLETIONS_BIN}" completions zsh  > "${COMP_DIR}/_beagle"
"${COMPLETIONS_BIN}" completions fish > "${COMP_DIR}/beagle.fish"

# Assemble Beagle.app bundle
APP_DIR="${WORK_DIR}/Beagle.app"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"
cp "${STAGE_BIN}/beagle-gui" "${APP_DIR}/Contents/MacOS/beagle-gui"
cp "${STAGE_BIN}/beagle" "${APP_DIR}/Contents/MacOS/beagle"
sed "s/@VERSION@/${VERSION}/g" "${ROOT_DIR}/packaging/macos/Info.plist.in" > "${APP_DIR}/Contents/Info.plist"
python3 "${ROOT_DIR}/packaging/scripts/generate_icons.py" --icns "${APP_DIR}/Contents/Resources/Beagle.icns"

# Sign the bundle (Developer ID if configured, otherwise ad-hoc so Gatekeeper/arm64 runs cleanly)
CODESIGN_ID="${CODESIGN_IDENTITY:--}"
if command -v codesign >/dev/null 2>&1; then
  if [[ "${CODESIGN_ID}" == "-" ]]; then
    codesign --force --deep --sign - "${APP_DIR}"
  else
    codesign --force --deep --options runtime --timestamp --sign "${CODESIGN_ID}" "${APP_DIR}"
  fi
fi

# 1) Create CLI+GUI+FFI release tarball
TAR_ROOT="${WORK_DIR}/beagle-${VERSION}-macos-${ARCH}"
mkdir -p "${TAR_ROOT}/bin" "${TAR_ROOT}/completions" "${TAR_ROOT}/share/man/man1" "${TAR_ROOT}/include" "${TAR_ROOT}/lib"
cp "${STAGE_BIN}/beagle" "${STAGE_BIN}/beagle-gui" "${TAR_ROOT}/bin/"
cp "${COMP_DIR}/"* "${TAR_ROOT}/completions/"
cp "${ROOT_DIR}/packaging/man/beagle.1" "${TAR_ROOT}/share/man/man1/beagle.1"
cp "${ROOT_DIR}/crates/beagle-ffi/include/beagle.h" "${TAR_ROOT}/include/beagle.h"
if [[ -f "${STAGE_BIN}/libbeagle_ffi.dylib" ]]; then
  cp "${STAGE_BIN}/libbeagle_ffi.dylib" "${TAR_ROOT}/lib/"
fi
cp "${ROOT_DIR}/README.md" "${TAR_ROOT}/README.md"

TAR_PATH="${OUT_DIR}/beagle-${VERSION}-macos-${ARCH}.tar.gz"
tar -C "${WORK_DIR}" -czf "${TAR_PATH}" "beagle-${VERSION}-macos-${ARCH}"
echo "Created ${TAR_PATH}"

# 2) Create macOS .dmg with Beagle.app + /Applications drag-install link
if [[ "${SKIP_DMG}" -eq 0 ]]; then
  DMG_STAGE="${WORK_DIR}/dmg-stage"
  mkdir -p "${DMG_STAGE}"
  cp -R "${APP_DIR}" "${DMG_STAGE}/Beagle.app"
  ln -s /Applications "${DMG_STAGE}/Applications"

  DMG_PATH="${OUT_DIR}/Beagle-${VERSION}-macos-${ARCH}.dmg"
  rm -f "${DMG_PATH}"
  hdiutil create \
    -volname "Beagle ${VERSION}" \
    -srcfolder "${DMG_STAGE}" \
    -ov \
    -format UDZO \
    "${DMG_PATH}"
  echo "Created ${DMG_PATH}"
fi
