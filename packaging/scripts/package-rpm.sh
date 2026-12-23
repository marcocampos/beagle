#!/usr/bin/env bash
set -euo pipefail

# Build an RPM package for Beagle using rpmbuild.
#
# Usage:
#   packaging/scripts/package-rpm.sh [--version 0.1.0] [--arch x86_64|aarch64]
#                                    [--bin-dir target/release] [--out-dir dist]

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

if ! command -v rpmbuild >/dev/null 2>&1; then
  echo "Error: rpmbuild is required (install the 'rpm' package on Ubuntu/Debian or 'rpm-build' on Fedora)." >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/beagle-rpm-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE_DIR="${WORK_DIR}/stage"
RPMBUILD_DIR="${WORK_DIR}/rpmbuild"
mkdir -p "${STAGE_DIR}" "${RPMBUILD_DIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

cp "${BIN_DIR}/beagle" "${STAGE_DIR}/beagle"
cp "${BIN_DIR}/beagle-gui" "${STAGE_DIR}/beagle-gui"
cp "${ROOT_DIR}/packaging/linux/beagle-gui.desktop" "${STAGE_DIR}/"
cp "${ROOT_DIR}/packaging/assets/beagle.svg" "${STAGE_DIR}/"
python3 "${ROOT_DIR}/packaging/scripts/generate_icons.py" --png "${STAGE_DIR}/beagle.png" --size 256
cp "${ROOT_DIR}/packaging/linux/io.github.beagle.Beagle.metainfo.xml" "${STAGE_DIR}/"
cp "${ROOT_DIR}/packaging/linux/io.github.beagle.policy" "${STAGE_DIR}/"
cp "${ROOT_DIR}/packaging/man/beagle.1" "${STAGE_DIR}/"
"${COMPLETIONS_BIN}" completions bash > "${STAGE_DIR}/beagle.bash"
"${COMPLETIONS_BIN}" completions zsh  > "${STAGE_DIR}/_beagle"
"${COMPLETIONS_BIN}" completions fish > "${STAGE_DIR}/beagle.fish"

rpmbuild -bb \
  --target "${ARCH}" \
  --define "_topdir ${RPMBUILD_DIR}" \
  --define "_beagle_version ${VERSION}" \
  --define "_stage_dir ${STAGE_DIR}" \
  --define "dist %{nil}" \
  "${ROOT_DIR}/packaging/linux/beagle.spec"

RPM_FILE="$(find "${RPMBUILD_DIR}/RPMS" -name "*.rpm" | head -n 1)"
if [[ -z "${RPM_FILE}" ]]; then
  echo "Error: rpmbuild did not produce an .rpm file" >&2
  exit 1
fi

DEST_PATH="${OUT_DIR}/beagle-${VERSION}-1.${ARCH}.rpm"
cp "${RPM_FILE}" "${DEST_PATH}"
echo "Created ${DEST_PATH}"
