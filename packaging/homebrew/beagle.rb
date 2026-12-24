class Beagle < Formula
  desc "Cross-platform Rufus-inspired bootable USB creator (CLI + native GUI)"
  homepage "https://github.com/marcocampos/beagle"
  url "https://github.com/marcocampos/beagle/archive/refs/tags/v0.5.1.tar.gz"
  sha256 "REPLACE_WITH_SOURCE_TARBALL_SHA256"
  license any_of: ["MIT", "Apache-2.0"]
  head "https://github.com/marcocampos/beagle.git", branch: "main"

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
