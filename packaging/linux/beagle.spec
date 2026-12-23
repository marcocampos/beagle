%global debug_package %{nil}

Name:           beagle
Version:        %{_beagle_version}
Release:        1%{?dist}
Summary:        Cross-platform Rufus-inspired bootable USB creator (CLI + GUI)
License:        MIT OR Apache-2.0
URL:            https://github.com/marcocampos/beagle

Requires:       glibc
Requires:       libxkbcommon
Recommends:     polkit
Recommends:     xdg-desktop-portal

%description
Beagle creates bootable Windows, Linux, and FreeDOS USB drives from ISO and
raw disk images, and tests USB flash drives for counterfeit capacity or bad
blocks. Includes both the beagle CLI and native beagle-gui desktop app.

%install
mkdir -p %{buildroot}%{_bindir}
mkdir -p %{buildroot}%{_datadir}/applications
mkdir -p %{buildroot}%{_datadir}/icons/hicolor/scalable/apps
mkdir -p %{buildroot}%{_datadir}/icons/hicolor/256x256/apps
mkdir -p %{buildroot}%{_datadir}/metainfo
mkdir -p %{buildroot}%{_datadir}/polkit-1/actions
mkdir -p %{buildroot}%{_datadir}/bash-completion/completions
mkdir -p %{buildroot}%{_datadir}/zsh/site-functions
mkdir -p %{buildroot}%{_datadir}/fish/vendor_completions.d
mkdir -p %{buildroot}%{_mandir}/man1

install -m 0755 "%{_stage_dir}/beagle" "%{buildroot}%{_bindir}/beagle"
install -m 0755 "%{_stage_dir}/beagle-gui" "%{buildroot}%{_bindir}/beagle-gui"
install -m 0644 "%{_stage_dir}/beagle-gui.desktop" "%{buildroot}%{_datadir}/applications/beagle-gui.desktop"
install -m 0644 "%{_stage_dir}/beagle.svg" "%{buildroot}%{_datadir}/icons/hicolor/scalable/apps/beagle.svg"
install -m 0644 "%{_stage_dir}/beagle.png" "%{buildroot}%{_datadir}/icons/hicolor/256x256/apps/beagle.png"
install -m 0644 "%{_stage_dir}/io.github.beagle.Beagle.metainfo.xml" "%{buildroot}%{_datadir}/metainfo/io.github.beagle.Beagle.metainfo.xml"
install -m 0644 "%{_stage_dir}/io.github.beagle.policy" "%{buildroot}%{_datadir}/polkit-1/actions/io.github.beagle.policy"
install -m 0644 "%{_stage_dir}/beagle.bash" "%{buildroot}%{_datadir}/bash-completion/completions/beagle"
install -m 0644 "%{_stage_dir}/_beagle" "%{buildroot}%{_datadir}/zsh/site-functions/_beagle"
install -m 0644 "%{_stage_dir}/beagle.fish" "%{buildroot}%{_datadir}/fish/vendor_completions.d/beagle.fish"
install -m 0644 "%{_stage_dir}/beagle.1" "%{buildroot}%{_mandir}/man1/beagle.1"

%files
%{_bindir}/beagle
%{_bindir}/beagle-gui
%{_datadir}/applications/beagle-gui.desktop
%{_datadir}/icons/hicolor/scalable/apps/beagle.svg
%{_datadir}/icons/hicolor/256x256/apps/beagle.png
%{_datadir}/metainfo/io.github.beagle.Beagle.metainfo.xml
%{_datadir}/polkit-1/actions/io.github.beagle.policy
%{_datadir}/bash-completion/completions/beagle
%{_datadir}/zsh/site-functions/_beagle
%{_datadir}/fish/vendor_completions.d/beagle.fish
%{_mandir}/man1/beagle.1*
