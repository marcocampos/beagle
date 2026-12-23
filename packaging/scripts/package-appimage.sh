#!/usr/bin/env bash
set -euo pipefail

# Build a Linux AppImage (Beagle-<version>-<arch>.AppImage) containing beagle-gui + beagle CLI.
#
# Usage:
#   packaging/scripts/package-appimage.sh [--version 0.1.0] [--arch x86_64|aarch64]
#                                         [--bin-dir target/release] [--out-dir dist]
#                                         [--appimagetool /path/to/appimagetool] [--stage-only]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

VERSION=""
ARCH="$(uname -m)"
BIN_DIR="${ROOT_DIR}/target/release"
OUT_DIR="${ROOT_DIR}/dist"
APPIMAGETOOL="${APPIMAGETOOL:-appimagetool}"
STAGE_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --appimagetool) APPIMAGETOOL="$2"; shift 2 ;;
    --stage-only) STAGE_ONLY=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${VERSION}" ]]; then
  VERSION="$(awk -F'"' '/^version = /{print $2; exit}' "${ROOT_DIR}/Cargo.toml")"
fi

mkdir -p "${OUT_DIR}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/beagle-appimage-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

APPDIR="${WORK_DIR}/Beagle.AppDir"
mkdir -p \
  "${APPDIR}/usr/bin" \
  "${APPDIR}/usr/share/applications" \
  "${APPDIR}/usr/share/icons/hicolor/scalable/apps" \
  "${APPDIR}/usr/share/icons/hicolor/256x256/apps" \
  "${APPDIR}/usr/share/metainfo"

install -m 0755 "${BIN_DIR}/beagle" "${APPDIR}/usr/bin/beagle"
install -m 0755 "${BIN_DIR}/beagle-gui" "${APPDIR}/usr/bin/beagle-gui"
install -m 0644 "${ROOT_DIR}/packaging/linux/beagle-gui.desktop" "${APPDIR}/beagle-gui.desktop"
install -m 0644 "${ROOT_DIR}/packaging/linux/beagle-gui.desktop" \
  "${APPDIR}/usr/share/applications/beagle-gui.desktop"
install -m 0644 "${ROOT_DIR}/packaging/assets/beagle.svg" \
  "${APPDIR}/usr/share/icons/hicolor/scalable/apps/beagle.svg"
python3 "${ROOT_DIR}/packaging/scripts/generate_icons.py" \
  --png "${APPDIR}/beagle.png" --size 256
chmod 0644 "${APPDIR}/beagle.png"
install -m 0644 "${APPDIR}/beagle.png" \
  "${APPDIR}/usr/share/icons/hicolor/256x256/apps/beagle.png"
ln -sf beagle.png "${APPDIR}/.DirIcon"
install -m 0644 "${ROOT_DIR}/packaging/linux/io.github.beagle.Beagle.metainfo.xml" \
  "${APPDIR}/usr/share/metainfo/io.github.beagle.Beagle.metainfo.xml"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env sh
set -eu
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="${HERE}/usr/bin:${PATH}"
if [ "${1:-}" = "--cli" ]; then
  shift
  exec "${HERE}/usr/bin/beagle" "$@"
fi
exec "${HERE}/usr/bin/beagle-gui" "$@"
EOF
chmod 0755 "${APPDIR}/AppRun"

if [[ "${STAGE_ONLY}" -eq 1 ]]; then
  STAGE_OUT="${OUT_DIR}/Beagle-${VERSION}-${ARCH}.AppDir"
  rm -rf "${STAGE_OUT}"
  cp -R "${APPDIR}" "${STAGE_OUT}"
  echo "Staged ${STAGE_OUT}"
  exit 0
fi

if ! command -v "${APPIMAGETOOL}" >/dev/null 2>&1 && [[ ! -x "${APPIMAGETOOL}" ]]; then
  echo "Error: appimagetool not found (set --appimagetool or APPIMAGETOOL)." >&2
  exit 1
fi

OUT_PATH="${OUT_DIR}/Beagle-${VERSION}-${ARCH}.AppImage"
ARCH="${ARCH}" APPIMAGE_EXTRACT_AND_RUN=1 "${APPIMAGETOOL}" --no-appstream "${APPDIR}" "${OUT_PATH}"
chmod 0755 "${OUT_PATH}"
echo "Created ${OUT_PATH}"
