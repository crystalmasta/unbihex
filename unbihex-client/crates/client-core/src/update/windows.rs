//! Windows x64: installs a verified release after the app has exited, and starts it
//! again. The file is checked against `SHA256SUMS.txt` by [`super::download`], kept in a
//! fresh folder of the profile, and checked once more by the helper (a read handle is held
//! from that check until the install is done). The helper is a fixed PowerShell script: the
//! command line carries only a short fixed loader (`-EncodedCommand`), the script itself goes
//! in an environment variable (a command line is limited to 32 767 characters and the
//! encoded script alone is longer); everything else it needs goes through environment
//! variables too, nothing is pasted into the script or the command line. For a setup the helper does not
//! elevate the downloaded file: it starts the system PowerShell elevated with a fixed script
//! that copies the setup into a new folder only Administrators and SYSTEM can write, hashes
//! the copy and runs it from there.

use std::path::{Path, PathBuf};

use base64::Engine;

use super::{Package, Release};
use crate::error::{ClientError, Result};

/// Where the helper leaves the reason when the install failed; the next start shows it once.
const ERROR_FILE: &str = "update-error.txt";
const SCRIPT: &str = include_str!("windows-update.ps1");
/// Reads the script from `UNBIHEX_UPDATE_SCRIPT` (base64 of UTF-8), drops the variable so
/// the elevated stage does not inherit it, defines the functions and runs the update.
const LOADER: &str = "$s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:UNBIHEX_UPDATE_SCRIPT)); Remove-Item Env:UNBIHEX_UPDATE_SCRIPT; . ([ScriptBlock]::Create($s)); Invoke-UnbihexUpdate";
/// A command line may not be longer than this (`CreateProcessW`).
const MAX_COMMAND_LINE: usize = 32_767;

/// `-EncodedCommand` takes base64 of UTF-16LE.
fn encode_command(script: &str) -> String {
    base64::engine::general_purpose::STANDARD
        .encode(script.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>())
}

/// How this copy was installed: by the setup program (registered in `HKLM`), or
/// unpacked from the portable archive. A developer build is neither.
pub(super) fn installed_package() -> Option<Package> {
    // The release has Windows files for x64 only.
    if !cfg!(target_arch = "x86_64") {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    if !exe
        .file_name()?
        .to_str()?
        .eq_ignore_ascii_case("Unbihex.exe")
    {
        return None;
    }
    let dir = exe.parent()?;
    if registered_install(dir) {
        Some(Package::WindowsSetup)
    } else if dir.join("wintun.dll").is_file() {
        Some(Package::WindowsPortable)
    } else {
        None
    }
}

fn registered_install(dir: &Path) -> bool {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    use winreg::RegKey;

    if !dir.join("uninstall.exe").is_file() {
        return false;
    }
    let install_dir: std::io::Result<String> = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"Software\Unbihex", KEY_READ | KEY_WOW64_64KEY)
        .and_then(|key| key.get_value("InstallDir"));
    install_dir
        .and_then(std::fs::canonicalize)
        .is_ok_and(|installed| dir.canonicalize().is_ok_and(|dir| installed == dir))
}

/// A verified update file in its own folder under the profile.
pub struct Staged {
    dir: tempfile::TempDir,
    package: Package,
    sha256: [u8; 32],
}

/// Downloads and verifies `package` of `release` into a new folder of `profile`.
pub async fn download(release: &Release, package: Package, profile: &Path) -> Result<Staged> {
    let name = match package {
        Package::WindowsSetup => "update.exe",
        Package::WindowsPortable => "update.zip",
        _ => return Err(ClientError::Update("это не пакет для Windows".into())),
    };
    let dir = tempfile::Builder::new()
        .prefix("unbihex-update-")
        .tempdir_in(profile)
        .map_err(|e| ClientError::Update(format!("папка обновления: {e}")))?;
    let got = super::download(release, package, dir.path()).await?;
    // A fixed name: the helper does not accept anything else.
    std::fs::rename(&got.path, dir.path().join(name))
        .map_err(|e| ClientError::Update(format!("файл не сохранён: {e}")))?;
    Ok(Staged {
        dir,
        package,
        sha256: got.sha256,
    })
}

impl Staged {
    /// Starts the helper. It waits for this process to exit, then installs and
    /// restarts the app; on failure it restarts the old one and leaves a note.
    pub fn launch(self, profile: &Path) -> Result<()> {
        let encoded = encode_command(LOADER);
        let script = base64::engine::general_purpose::STANDARD.encode(SCRIPT);
        if script.len() >= MAX_COMMAND_LINE {
            return Err(ClientError::Update("помощник обновления слишком велик".into()));
        }
        let exe = std::env::current_exe().map_err(|e| ClientError::Update(e.to_string()))?;
        let mode = match self.package {
            Package::WindowsSetup => "setup",
            _ => "portable",
        };
        let mut command =
            std::process::Command::new(crate::platform::system_program("powershell")?);
        crate::platform::hide_window(&mut command);
        command
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &encoded,
            ])
            .env("UNBIHEX_UPDATE_SCRIPT", script)
            .env("UNBIHEX_UPDATE_PID", std::process::id().to_string())
            .env("UNBIHEX_UPDATE_MODE", mode)
            .env("UNBIHEX_UPDATE_EXE", exe)
            .env("UNBIHEX_UPDATE_STAGE", self.dir.path())
            .env("UNBIHEX_UPDATE_PROFILE", profile)
            .env("UNBIHEX_UPDATE_SHA256", hex(&self.sha256))
            .spawn()
            .map_err(|e| ClientError::Update(format!("помощник обновления не запустился: {e}")))?;
        // The helper owns the folder from now on and removes it.
        let _ = self.dir.keep();
        Ok(())
    }
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// The reason the last install failed, shown once at the next start.
pub fn take_install_error(profile: &Path) -> Option<String> {
    let path: PathBuf = profile.join(ERROR_FILE);
    let message = std::fs::read_to_string(&path).ok()?;
    let _ = std::fs::remove_file(path);
    Some(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_digest_goes_out_as_upper_case_hex() {
        let mut d = [0u8; 32];
        d[0] = 0xab;
        d[31] = 0x01;
        let s = hex(&d);
        assert_eq!(s.len(), 64);
        assert!(s.starts_with("AB") && s.ends_with("01"));
    }

    /// The whole script encoded on the command line was longer than `CreateProcessW` takes
    /// (os error 206 in 0.2.13 and 0.2.14): only the loader goes there now.
    #[test]
    fn the_command_line_fits_and_the_script_goes_in_the_environment() {
        let line = format!("-NoLogo -NoProfile -NonInteractive -EncodedCommand {}", encode_command(LOADER));
        assert!(line.len() < 2_048, "{}", line.len());
        assert!(encode_command(&format!("{SCRIPT}\nInvoke-UnbihexUpdate\n")).len() > MAX_COMMAND_LINE);
        // One environment variable may hold up to 32 767 characters as well.
        assert!(base64::engine::general_purpose::STANDARD.encode(SCRIPT).len() < MAX_COMMAND_LINE);
    }

    /// The loader really defines the functions from the variable and drops the variable.
    #[test]
    fn the_loader_runs_the_script_from_the_environment() {
        let probe = "function Invoke-UnbihexUpdate { if (Test-Path Env:UNBIHEX_UPDATE_SCRIPT) { 'leak' } else { 'loaded' } }";
        let out = std::process::Command::new(crate::platform::system_program("powershell").unwrap())
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", &encode_command(LOADER)])
            .env("UNBIHEX_UPDATE_SCRIPT", base64::engine::general_purpose::STANDARD.encode(probe))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "loaded", "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn the_install_error_is_taken_once() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(take_install_error(dir.path()), None);
        std::fs::write(dir.path().join(ERROR_FILE), "failed").unwrap();
        assert_eq!(take_install_error(dir.path()).as_deref(), Some("failed"));
        assert_eq!(take_install_error(dir.path()), None);
    }
}
