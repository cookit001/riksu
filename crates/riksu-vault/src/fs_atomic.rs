use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::VaultError;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically writes `bytes` to `target` with owner-only permissions:
/// - Unix: directory `0700`, temp file `0600` -> `sync_all()` -> `rename()` -> parent dir `sync_all()`.
/// - Windows: unique sibling temp file -> owner-only DACL -> `sync_all()` -> `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`.
pub fn atomic_write_owner_only(target: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    create_dir_owner_only(parent)?;

    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| VaultError::Io("target path has no valid file name".to_string()))?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path: PathBuf = parent.join(format!(".{}.tmp.{}.{}.{}", file_name, std::process::id(), ts, seq));

    let write_res = (|| -> Result<(), VaultError> {
        let mut file = open_temp_owner_only(&tmp_path)?;
        file.write_all(bytes)
            .map_err(|e| VaultError::Io(format!("failed writing temp file: {}", e)))?;
        file.sync_all()
            .map_err(|e| VaultError::Io(format!("failed fsyncing temp file: {}", e)))?;
        drop(file);
        apply_owner_only_acl(&tmp_path)?;
        atomic_replace(&tmp_path, target)?;
        sync_parent_dir(parent);
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn create_dir_owner_only(dir: &Path) -> Result<(), VaultError> {
    if dir.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| VaultError::Io(format!("failed creating directory `{}`: {}", dir.display(), e)))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .map_err(|e| VaultError::Io(format!("failed creating directory `{}`: {}", dir.display(), e)))?;
    }
    Ok(())
}

fn open_temp_owner_only(path: &Path) -> Result<fs::File, VaultError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| VaultError::Io(format!("failed creating temp file `{}`: {}", path.display(), e)))
}

#[cfg(unix)]
fn apply_owner_only_acl(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| VaultError::Io(format!("failed setting 0600 permissions: {}", e)))
}

#[cfg(windows)]
fn apply_owner_only_acl(path: &Path) -> Result<(), VaultError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };

    // Protected DACL granting Full Access strictly to Owner Rights (OW).
    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)\0".encode_utf16().collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1, // SDDL_REVISION_1
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(VaultError::Io("failed constructing owner-only Windows security descriptor".to_string()));
    }

    let mut dacl_present = 0i32;
    let mut dacl_defaulted = 0i32;
    let mut dacl = std::ptr::null_mut();
    let dacl_ok = unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
    if dacl_ok == 0 || dacl_present == 0 {
        unsafe { LocalFree(sd) };
        return Err(VaultError::Io("failed extracting DACL from security descriptor".to_string()));
    }

    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide_path.push(0);
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    unsafe { LocalFree(sd) };
    if status != ERROR_SUCCESS {
        return Err(VaultError::Io(format!("SetNamedSecurityInfoW failed with error {}", status)));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn apply_owner_only_acl(_path: &Path) -> Result<(), VaultError> {
    Ok(())
}

#[cfg(windows)]
fn atomic_replace(tmp: &Path, target: &Path) -> Result<(), VaultError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let mut from: Vec<u16> = tmp.as_os_str().encode_wide().collect();
    from.push(0);
    let mut to: Vec<u16> = target.as_os_str().encode_wide().collect();
    to.push(0);
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(VaultError::Io(format!(
            "MoveFileExW atomic replace failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_replace(tmp: &Path, target: &Path) -> Result<(), VaultError> {
    fs::rename(tmp, target)
        .map_err(|e| VaultError::Io(format!("atomic rename failed: {}", e)))
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) {
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) {}
