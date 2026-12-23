cask "beagle-gui" do
  version "0.1.0"
  sha256 "0c28e97027bfe2471c8f974943aca2d24992496a720b2015e6f87461aa99cd64"

  url "https://github.com/marcocampos/beagle/releases/download/v#{version}/Beagle-#{version}-macos-universal.dmg"
  name "Beagle"
  desc "Cross-platform Rufus-inspired bootable USB creator"
  homepage "https://github.com/marcocampos/beagle"

  depends_on macos: ">= :monterey"

  app "Beagle.app"
  binary "#{appdir}/Beagle.app/Contents/MacOS/beagle"

  zap trash: [
    "~/Library/Application Support/beagle-gui",
    "~/Library/Preferences/io.github.beagle.Beagle.plist",
  ]
end
