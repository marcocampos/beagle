use crate::{BeagleError, Result};
use serde::{Deserialize, Serialize};

/// Rufus-style Windows 10/11 unattended installation and OOBE bypass options.
///
/// When any option is enabled, `beagle-core` generates a valid `autounattend.xml`
/// at the root of the FAT32 USB volume during ISO flashing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsUnattendOptions {
    /// Bypass TPM 2.0, Secure Boot, CPU, RAM, and Storage hardware checks (`LabConfig`).
    pub bypass_hardware_checks: bool,
    /// Bypass mandatory Microsoft Account (MSA) / internet requirement during OOBE (`BypassNRO`).
    pub bypass_msa: bool,
    /// Pre-create a local Administrator account with the given username (blank password).
    pub local_account: Option<String>,
    /// Skip OOBE privacy / telemetry prompts (`ProtectYourPC = 3`, hide EULA & OEM registration).
    pub disable_privacy_questions: bool,
    /// Disable automatic BitLocker device encryption (`PreventDeviceEncryption = 1`).
    pub disable_bitlocker: bool,
    /// Optional 1-based Windows edition index inside `install.wim` / `install.esd` to pre-select
    /// automatically in Windows Setup (`<InstallFrom><MetaData><Key>/IMAGE/INDEX</Key>...`).
    #[serde(default)]
    pub image_index: Option<u32>,
}

impl WindowsUnattendOptions {
    /// Preset enabling the most common Windows 11 bypasses (hardware checks, MSA, privacy, BitLocker).
    pub fn recommended_bypasses() -> Self {
        Self {
            bypass_hardware_checks: true,
            bypass_msa: true,
            local_account: None,
            disable_privacy_questions: true,
            disable_bitlocker: true,
            image_index: None,
        }
    }

    /// Returns `true` if at least one unattended/bypass option is enabled.
    pub fn is_enabled(&self) -> bool {
        self.bypass_hardware_checks
            || self.bypass_msa
            || self
                .local_account
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self.disable_privacy_questions
            || self.disable_bitlocker
            || self.image_index.is_some()
    }

    /// Validates user-supplied fields (e.g., local account username) before writing.
    pub fn validate(&self) -> Result<()> {
        if let Some(idx) = self.image_index
            && idx == 0
        {
            return Err(BeagleError::PlatformError(
                "Windows edition image index must be >= 1".into(),
            ));
        }
        if let Some(ref name) = self.local_account {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(BeagleError::PlatformError(
                    "Windows local account username cannot be blank".into(),
                ));
            }
            if trimmed.len() > 20 {
                return Err(BeagleError::PlatformError(
                    "Windows local account username must be 20 characters or fewer".into(),
                ));
            }
            // Disallow Windows forbidden username characters
            const FORBIDDEN: &[char] = &[
                '"', '/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '@',
            ];
            if trimmed
                .chars()
                .any(|c| c.is_control() || FORBIDDEN.contains(&c))
            {
                return Err(BeagleError::PlatformError(format!(
                    "Windows local account username '{trimmed}' contains invalid characters"
                )));
            }
        }
        Ok(())
    }

    /// Generates an `autounattend.xml` document for the specified architecture (`"amd64"` or `"arm64"`).
    /// Returns `Ok(None)` when no options are enabled.
    pub fn generate_xml(&self, arch: &str) -> Result<Option<String>> {
        self.validate()?;
        if !self.is_enabled() {
            return Ok(None);
        }

        let arch = if arch.eq_ignore_ascii_case("arm64") {
            "arm64"
        } else {
            "amd64"
        };

        let mut xml = String::with_capacity(2048);
        xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n");
        xml.push_str("<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">\r\n");

        // 1. windowsPE pass: hardware requirement bypasses (LabConfig) and optional edition pre-selection
        if self.bypass_hardware_checks || self.image_index.is_some() {
            xml.push_str("  <settings pass=\"windowsPE\">\r\n");
            xml.push_str(&format!(
                "    <component name=\"Microsoft-Windows-Setup\" processorArchitecture=\"{arch}\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
            ));
            if let Some(idx) = self.image_index {
                xml.push_str("      <ImageInstall>\r\n");
                xml.push_str("        <OSImage>\r\n");
                xml.push_str("          <InstallFrom>\r\n");
                xml.push_str("            <MetaData wcm:action=\"add\">\r\n");
                xml.push_str("              <Key>/IMAGE/INDEX</Key>\r\n");
                xml.push_str(&format!("              <Value>{idx}</Value>\r\n"));
                xml.push_str("            </MetaData>\r\n");
                xml.push_str("          </InstallFrom>\r\n");
                xml.push_str("        </OSImage>\r\n");
                xml.push_str("      </ImageInstall>\r\n");
            }
            if self.bypass_hardware_checks {
                xml.push_str("      <RunSynchronous>\r\n");
                let lab_keys = [
                    ("BypassTPMCheck", "Bypass TPM 2.0 check"),
                    ("BypassSecureBootCheck", "Bypass Secure Boot check"),
                    ("BypassRAMCheck", "Bypass 4 GiB RAM check"),
                    ("BypassCPUCheck", "Bypass CPU check"),
                    ("BypassStorageCheck", "Bypass Storage check"),
                ];
                for (idx, (val_name, desc)) in lab_keys.iter().enumerate() {
                    let order = idx + 1;
                    xml.push_str("        <RunSynchronousCommand wcm:action=\"add\">\r\n");
                    xml.push_str(&format!("          <Order>{order}</Order>\r\n"));
                    xml.push_str(&format!("          <Description>{desc}</Description>\r\n"));
                    xml.push_str(&format!(
                        "          <Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v {val_name} /t REG_DWORD /d 1 /f</Path>\r\n"
                    ));
                    xml.push_str("        </RunSynchronousCommand>\r\n");
                }
                xml.push_str("      </RunSynchronous>\r\n");
            }
            xml.push_str("    </component>\r\n");
            xml.push_str("  </settings>\r\n");
        }

        // 2. specialize pass: BypassNRO (MSA) and BitLocker device encryption disable
        if self.bypass_msa || self.disable_bitlocker {
            xml.push_str("  <settings pass=\"specialize\">\r\n");
            xml.push_str(&format!(
                "    <component name=\"Microsoft-Windows-Deployment\" processorArchitecture=\"{arch}\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
            ));
            xml.push_str("      <RunSynchronous>\r\n");
            let mut order = 1usize;
            if self.bypass_msa {
                xml.push_str("        <RunSynchronousCommand wcm:action=\"add\">\r\n");
                xml.push_str(&format!("          <Order>{order}</Order>\r\n"));
                xml.push_str("          <Description>Bypass Microsoft Account online requirement</Description>\r\n");
                xml.push_str("          <Path>reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path>\r\n");
                xml.push_str("        </RunSynchronousCommand>\r\n");
                order += 1;
            }
            if self.disable_bitlocker {
                xml.push_str("        <RunSynchronousCommand wcm:action=\"add\">\r\n");
                xml.push_str(&format!("          <Order>{order}</Order>\r\n"));
                xml.push_str("          <Description>Disable automatic BitLocker device encryption</Description>\r\n");
                xml.push_str("          <Path>reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\BitLocker /v PreventDeviceEncryption /t REG_DWORD /d 1 /f</Path>\r\n");
                xml.push_str("        </RunSynchronousCommand>\r\n");
            }
            xml.push_str("      </RunSynchronous>\r\n");
            xml.push_str("    </component>\r\n");
            xml.push_str("  </settings>\r\n");
        }

        // 3. oobeSystem pass: privacy skip, online account screen suppression, and local admin user
        let local_user = self
            .local_account
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if self.disable_privacy_questions || self.bypass_msa || local_user.is_some() {
            xml.push_str("  <settings pass=\"oobeSystem\">\r\n");
            xml.push_str(&format!(
                "    <component name=\"Microsoft-Windows-Shell-Setup\" processorArchitecture=\"{arch}\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
            ));

            if self.disable_privacy_questions || self.bypass_msa {
                xml.push_str("      <OOBE>\r\n");
                if self.disable_privacy_questions {
                    xml.push_str("        <HideEULAPage>true</HideEULAPage>\r\n");
                    xml.push_str(
                        "        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>\r\n",
                    );
                    xml.push_str("        <ProtectYourPC>3</ProtectYourPC>\r\n");
                }
                if self.bypass_msa {
                    xml.push_str(
                        "        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>\r\n",
                    );
                    xml.push_str(
                        "        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>\r\n",
                    );
                }
                xml.push_str("      </OOBE>\r\n");
            }

            if let Some(user) = local_user {
                let escaped = xml_escape(user);
                xml.push_str("      <UserAccounts>\r\n");
                xml.push_str("        <LocalAccounts>\r\n");
                xml.push_str("          <LocalAccount wcm:action=\"add\">\r\n");
                xml.push_str(&format!("            <Name>{escaped}</Name>\r\n"));
                xml.push_str(&format!(
                    "            <DisplayName>{escaped}</DisplayName>\r\n"
                ));
                xml.push_str("            <Group>Administrators</Group>\r\n");
                xml.push_str("            <Password>\r\n");
                xml.push_str("              <Value></Value>\r\n");
                xml.push_str("              <PlainText>true</PlainText>\r\n");
                xml.push_str("            </Password>\r\n");
                xml.push_str("          </LocalAccount>\r\n");
                xml.push_str("        </LocalAccounts>\r\n");
                xml.push_str("      </UserAccounts>\r\n");
            }

            xml.push_str("    </component>\r\n");
            xml.push_str("  </settings>\r\n");
        }

        xml.push_str("</unattend>\r\n");
        Ok(Some(xml))
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}
