cask "beagle-gui" do
  version "0.2.0"
  sha256 "REPLACE_WITH_UNIVERSAL_DMG_SHA256"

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
