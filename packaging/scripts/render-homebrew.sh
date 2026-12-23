#!/usr/bin/env bash
set -euo pipefail

# Render ready-to-publish Homebrew Formula (beagle.rb) and Cask (beagle-gui.rb)
# populated with exact release version and SHA-256 digests.
#
# Usage:
#   packaging/scripts/render-homebrew.sh --version 0.1.0 --repo marcocampos/beagle \
#     --source-sha256 <hex> --dmg-sha256 <hex> --out-dir dist

VERSION=""
REPO="marcocampos/beagle"
SOURCE_SHA256=""
DMG_SHA256=""
OUT_DIR="dist"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --source-sha256) SOURCE_SHA256="$2"; shift 2 ;;
    --dmg-sha256) DMG_SHA256="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${VERSION}" || -z "${SOURCE_SHA256}" || -z "${DMG_SHA256}" ]]; then
  echo "Usage: $0 --version VER --source-sha256 HEX --dmg-sha256 HEX [--repo OWNER/REPO] [--out-dir DIR]" >&2
  exit 2
fi

mkdir -p "${OUT_DIR}"

cat > "${OUT_DIR}/beagle.rb" <<EOF
class Beagle < Formula
  desc "Cross-platform Rufus-inspired bootable USB creator (CLI + native GUI)"
  homepage "https://github.com/${REPO}"
  url "https://github.com/${REPO}/archive/refs/tags/v${VERSION}.tar.gz"
  sha256 "${SOURCE_SHA256}"
  license any_of: ["MIT", "Apache-2.0"]
  head "https://github.com/${REPO}.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/beagle-cli")
    system "cargo", "install", *std_cargo_args(path: "crates/beagle-gui")

    generate_completions_from_executable(bin/"beagle", "completions")
    man1.install "packaging/man/beagle.1"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/beagle --version")
    json_out = shell_output("#{bin}/beagle list --all --json")
    assert_match(/^\[/, json_out)
  end
end
EOF

cat > "${OUT_DIR}/beagle-gui.rb" <<EOF
cask "beagle-gui" do
  version "${VERSION}"
  sha256 "${DMG_SHA256}"

  url "https://github.com/${REPO}/releases/download/v#{version}/Beagle-#{version}-macos-universal.dmg"
  name "Beagle"
  desc "Cross-platform Rufus-inspired bootable USB creator"
  homepage "https://github.com/${REPO}"

  depends_on macos: ">= :monterey"

  app "Beagle.app"
  binary "#{appdir}/Beagle.app/Contents/MacOS/beagle"

  zap trash: [
    "~/Library/Application Support/beagle-gui",
    "~/Library/Preferences/io.github.beagle.Beagle.plist",
  ]
end
EOF

echo "Rendered ${OUT_DIR}/beagle.rb and ${OUT_DIR}/beagle-gui.rb for v${VERSION}"
