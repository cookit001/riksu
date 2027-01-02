use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
#[cfg(unix)]
use zeroize::Zeroize;
use zeroize::Zeroizing;

use crate::crypto::{random_bytes, PILLAR_FLAG_KEYFILE, PILLAR_FLAG_OS_KEYSTORE};
use crate::error::VaultError;
use crate::fs_atomic::atomic_write_owner_only;

const RECOVERY_PREFIX: &str = "rkv1-rec-";

/// Pillar 2 anchor storage backend.
#[derive(Debug, Clone)]
pub enum AnchorBackend {
    /// OS native keystore:
    /// - Windows: DPAPI current-user scope stored in `<vault_dir>/anchor.<vault_id_hex>.dpapi`
    /// - macOS: Keychain (`security add-generic-password` / `find-generic-password`)
    /// - Linux: Secret Service (`secret-tool store` / `lookup`)
    OsKeystore,
    /// Explicit offline keyfile (recommended for headless Linux / CI / reproducible tests).
    Keyfile(PathBuf),
}

impl AnchorBackend {
    pub fn pillar_flag(&self) -> u16 {
        match self {
            AnchorBackend::OsKeystore => PILLAR_FLAG_OS_KEYSTORE,
            AnchorBackend::Keyfile(_) => PILLAR_FLAG_KEYFILE,
        }
    }
}

/// Generates a fresh 32-byte random Pillar 2 anchor using OS CSPRNG (`getrandom`).
pub fn generate_pillar2_anchor() -> Result<Zeroizing<[u8; 32]>, VaultError> {
    random_bytes::<32>()
}

/// Formats a Pillar 2 anchor as a one-time recovery key string (`rkv1-rec-<base64url>`).
pub fn format_recovery_key(anchor: &[u8; 32]) -> Zeroizing<String> {
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(anchor));
    Zeroizing::new(format!("{}{}", RECOVERY_PREFIX, encoded.as_str()))
}

/// Parses a one-time recovery key back into the 32-byte Pillar 2 anchor.
pub fn parse_recovery_key(raw: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let trimmed = raw.trim();
    let payload = trimmed
        .strip_prefix(RECOVERY_PREFIX)
        .ok_or(VaultError::InvalidRecoveryKey)?;
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(payload.as_bytes())
            .map_err(|_| VaultError::InvalidRecoveryKey)?,
    );
    if decoded.len() != 32 {
        return Err(VaultError::InvalidRecoveryKey);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Validates that a `vault_id_hex` string is exactly 32 lowercase ASCII hex characters.
pub fn is_valid_vault_id_hex(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns the scoped Windows DPAPI anchor file path (`<vault_dir>/anchor.<vault_id_hex>.dpapi`).
pub fn dpapi_anchor_file_path(vault_path: &Path, vault_id_hex: &str) -> PathBuf {
    let parent = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join(format!("anchor.{}.dpapi", vault_id_hex))
}

pub fn save_anchor(
    backend: &AnchorBackend,
    vault_path: &Path,
    vault_id_hex: &str,
    anchor: &[u8; 32],
) -> Result<(), VaultError> {
    match backend {
        AnchorBackend::Keyfile(kf_path) => {
            let encoded = Zeroizing::new(hex_encode(anchor));
            atomic_write_owner_only(kf_path, encoded.as_bytes())
        }
        AnchorBackend::OsKeystore => {
            if !is_valid_vault_id_hex(vault_id_hex) {
                return Err(VaultError::InvalidHeader(
                    "invalid vault_id hex for OS keystore anchor".to_string(),
                ));
            }
            save_os_keystore(vault_path, vault_id_hex, anchor)
        }
    }
}

pub fn load_anchor(
    backend: &AnchorBackend,
    vault_path: &Path,
    vault_id_hex: &str,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    match backend {
        AnchorBackend::Keyfile(kf_path) => {
            let raw = Zeroizing::new(
                fs::read_to_string(kf_path)
                    .map_err(|e| VaultError::Io(format!("failed reading keyfile `{}`: {}", kf_path.display(), e)))?,
            );
            let trimmed = raw.trim();
            if trimmed.starts_with(RECOVERY_PREFIX) {
                return parse_recovery_key(trimmed);
            }
            hex_decode_32(trimmed).map_err(|_| VaultError::InvalidHeader("invalid keyfile contents (expected 64-hex or recovery key)".to_string()))
        }
        AnchorBackend::OsKeystore => {
            if !is_valid_vault_id_hex(vault_id_hex) {
                return Err(VaultError::InvalidHeader(
                    "invalid vault_id hex for OS keystore anchor".to_string(),
                ));
            }
            load_os_keystore(vault_path, vault_id_hex)
        }
    }
}

pub fn remove_anchor(backend: &AnchorBackend, vault_path: &Path, vault_id_hex: &str) {
    match backend {
        AnchorBackend::Keyfile(kf_path) => {
            let _ = fs::remove_file(kf_path);
        }
        AnchorBackend::OsKeystore => {
            if is_valid_vault_id_hex(vault_id_hex) {
                remove_os_keystore(vault_path, vault_id_hex);
            }
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn hex_decode_32(s: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if s.len() != 64 {
        return Err(VaultError::InvalidRecoveryKey);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let b = s.as_bytes();
    for i in 0..32 {
        let hi = from_hex_nibble(b[i * 2]).ok_or(VaultError::InvalidRecoveryKey)?;
        let lo = from_hex_nibble(b[i * 2 + 1]).ok_or(VaultError::InvalidRecoveryKey)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn from_hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(windows)]
fn dpapi_anchor_path(vault_path: &Path, vault_id_hex: &str) -> PathBuf {
    dpapi_anchor_file_path(vault_path, vault_id_hex)
}

#[cfg(windows)]
fn save_os_keystore(vault_path: &Path, vault_id_hex: &str, anchor: &[u8; 32]) -> Result<(), VaultError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let mut plain = Zeroizing::new(anchor.to_vec());
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let desc: Vec<u16> = "riksu-rkv1-anchor\0".encode_utf16().collect();
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            desc.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(VaultError::KeystoreUnavailable(format!(
            "Windows DPAPI CryptProtectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let protected = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
    };
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    let path = dpapi_anchor_path(vault_path, vault_id_hex);
    atomic_write_owner_only(&path, &protected)
}

#[cfg(windows)]
fn load_os_keystore(vault_path: &Path, vault_id_hex: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let path = dpapi_anchor_path(vault_path, vault_id_hex);
    let mut protected = fs::read(&path).map_err(|e| {
        VaultError::KeystoreUnavailable(format!(
            "failed reading Windows DPAPI anchor `{}` (pass --keyfile or recovery key): {}",
            path.display(),
            e
        ))
    })?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: protected.len() as u32,
        pbData: protected.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(VaultError::KeystoreUnavailable(format!(
            "Windows DPAPI CryptUnprotectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let plain_slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let res = if plain_slice.len() == 32 {
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(plain_slice);
        Ok(arr)
    } else {
        Err(VaultError::InvalidHeader("DPAPI anchor had unexpected length".to_string()))
    };
    unsafe {
        // Best-effort wipe before freeing DPAPI allocation.
        for b in std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize) {
            std::ptr::write_volatile(b, 0);
        }
        LocalFree(out_blob.pbData as _);
    }
    res
}

#[cfg(windows)]
fn remove_os_keystore(vault_path: &Path, vault_id_hex: &str) {
    let _ = fs::remove_file(dpapi_anchor_path(vault_path, vault_id_hex));
}

#[cfg(target_os = "macos")]
fn save_os_keystore(_vault_path: &Path, vault_id_hex: &str, anchor: &[u8; 32]) -> Result<(), VaultError> {
    let encoded = Zeroizing::new(hex_encode(anchor));
    let out = std::process::Command::new("/usr/bin/security")
        .args([
            "add-generic-password",
            "-U",
            "-s",
            "riksu.rkv1.anchor",
            "-a",
            vault_id_hex,
            "-w",
            encoded.as_str(),
        ])
        .output()
        .map_err(|e| VaultError::KeystoreUnavailable(format!("macOS Keychain command failed: {}", e)))?;
    if !out.status.success() {
        return Err(VaultError::KeystoreUnavailable(
            "failed storing anchor in macOS Keychain; use --keyfile instead".to_string(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn load_os_keystore(_vault_path: &Path, vault_id_hex: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut out = std::process::Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            "riksu.rkv1.anchor",
            "-a",
            vault_id_hex,
            "-w",
        ])
        .output()
        .map_err(|e| VaultError::KeystoreUnavailable(format!("macOS Keychain lookup failed: {}", e)))?;
    if !out.status.success() {
        out.stdout.zeroize();
        return Err(VaultError::KeystoreUnavailable(
            "anchor not found in macOS Keychain; use --keyfile or recovery key".to_string(),
        ));
    }
    let s = Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_string());
    out.stdout.zeroize();
    hex_decode_32(s.as_str()).map_err(|_| VaultError::InvalidHeader("corrupt Keychain anchor".to_string()))
}

#[cfg(target_os = "macos")]
fn remove_os_keystore(_vault_path: &Path, vault_id_hex: &str) {
    let _ = std::process::Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", "riksu.rkv1.anchor", "-a", vault_id_hex])
        .output();
}

#[cfg(all(unix, not(target_os = "macos")))]
fn save_os_keystore(_vault_path: &Path, vault_id_hex: &str, anchor: &[u8; 32]) -> Result<(), VaultError> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let encoded = Zeroizing::new(hex_encode(anchor));
    let mut child = Command::new("secret-tool")
        .args([
            "store",
            "--label=Riksu RKV1 Anchor",
            "service",
            "riksu.rkv1.anchor",
            "vault_id",
            vault_id_hex,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| {
            VaultError::KeystoreUnavailable(
                "Linux Secret Service (`secret-tool`) unavailable; pass --keyfile <path> on headless systems".to_string(),
            )
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(encoded.as_bytes());
    }
    let status = child
        .wait()
        .map_err(|e| VaultError::KeystoreUnavailable(format!("secret-tool wait failed: {}", e)))?;
    if !status.success() {
        return Err(VaultError::KeystoreUnavailable(
            "secret-tool failed to save anchor; pass --keyfile <path> on headless Linux/CI".to_string(),
        ));
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn load_os_keystore(_vault_path: &Path, vault_id_hex: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut out = std::process::Command::new("secret-tool")
        .args([
            "lookup",
            "service",
            "riksu.rkv1.anchor",
            "vault_id",
            vault_id_hex,
        ])
        .output()
        .map_err(|_| {
            VaultError::KeystoreUnavailable(
                "Linux Secret Service (`secret-tool`) unavailable; pass --keyfile <path> or recovery key".to_string(),
            )
        })?;
    if !out.status.success() {
        out.stdout.zeroize();
        return Err(VaultError::KeystoreUnavailable(
            "anchor not found in Linux Secret Service; pass --keyfile <path> or recovery key".to_string(),
        ));
    }
    let s = Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_string());
    out.stdout.zeroize();
    hex_decode_32(s.as_str()).map_err(|_| VaultError::InvalidHeader("corrupt Secret Service anchor".to_string()))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn remove_os_keystore(_vault_path: &Path, vault_id_hex: &str) {
    let _ = std::process::Command::new("secret-tool")
        .args(["clear", "service", "riksu.rkv1.anchor", "vault_id", vault_id_hex])
        .output();
}
