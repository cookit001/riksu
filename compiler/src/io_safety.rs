//! Bounded file reading and cross-platform CLI workspace containment guards.
//!
//! Size limit constants are unconditional so `wasm32-unknown-unknown` builds can
//! enforce the same bounds at the WASM ABI boundary, while all `std::fs` and
//! path-containment helpers are gated behind `#[cfg(not(target_arch = "wasm32"))]`
//! to keep the WASM binary free of dead filesystem code.

/// Maximum accepted `.rk` source input size (1 MiB).
pub const MAX_SOURCE_FILE_BYTES: usize = 1_048_576;

/// Maximum accepted JSON document size (`riksu.lock`, `.attest.json`, `.rktrace`,
/// `package.json`, and `json::parse_json` inputs) (4 MiB).
pub const MAX_JSON_FILE_BYTES: usize = 4_194_304;

/// Maximum accepted `riksu run --args-file` JSON payload size (1 MiB).
pub const MAX_ARGS_FILE_BYTES: usize = 1_048_576;

/// Maximum accepted attested artifact / emitted JS size read during verification
/// or `riksu run` import rewriting (4 MiB).
pub const MAX_ATTESTED_ARTIFACT_BYTES: usize = 4_194_304;

#[cfg(not(target_arch = "wasm32"))]
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{ErrorKind, Read};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Component, Path, PathBuf};

#[cfg(not(target_arch = "wasm32"))]
use crate::diagnostics::{Diagnostic, Span, ERR_IO_SAFETY};

#[cfg(not(target_arch = "wasm32"))]
const RESERVED_WINDOWS_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Strips Windows verbatim prefixes (`\\?\` and `\\?\UNC\`) ONLY from
/// canonicalized OS paths returned by `std::fs::canonicalize`. Never call this
/// on raw user input.
#[cfg(not(target_arch = "wasm32"))]
pub fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix("\\\\?\\UNC\\") {
        PathBuf::from(format!("\\\\{}", unc))
    } else if let Some(local) = raw.strip_prefix("\\\\?\\") {
        PathBuf::from(local)
    } else {
        path.to_path_buf()
    }
}

/// Reads a regular file up to `max_bytes` using a pre-open metadata check, a
/// post-open `File::metadata` check, a capped `Vec` pre-allocation, and
/// `File::take(max_bytes + 1)`. Defends against untrusted oversized/special
/// files and accidental FIFO hangs without OOMing.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_file_bounded_bytes(
    path: &Path,
    max_bytes: usize,
    label: &str,
    err_code: &str,
) -> Result<Vec<u8>, Diagnostic> {
    let path_str = path.to_string_lossy().to_string();
    let meta = fs::metadata(path).map_err(|err| {
        Diagnostic::error(
            err_code,
            format!("failed to read {} `{}`: {}", label, path.display(), err),
            &path_str,
            Span::point(1, 1),
        )
    })?;

    if !meta.is_file() {
        return Err(Diagnostic::error(
            err_code,
            format!("{} `{}` must be a regular file", label, path.display()),
            &path_str,
            Span::point(1, 1),
        ));
    }

    let limit_u64 = max_bytes as u64;
    if meta.len() > limit_u64 {
        return Err(Diagnostic::error(
            err_code,
            format!(
                "{} `{}` exceeds maximum size of {} bytes",
                label,
                path.display(),
                max_bytes
            ),
            &path_str,
            Span::point(1, 1),
        ));
    }

    let file = fs::File::open(path).map_err(|err| {
        Diagnostic::error(
            err_code,
            format!("failed to read {} `{}`: {}", label, path.display(), err),
            &path_str,
            Span::point(1, 1),
        )
    })?;

    let opened_meta = file.metadata().map_err(|err| {
        Diagnostic::error(
            err_code,
            format!("failed to read {} `{}`: {}", label, path.display(), err),
            &path_str,
            Span::point(1, 1),
        )
    })?;

    if !opened_meta.is_file() {
        return Err(Diagnostic::error(
            err_code,
            format!("{} `{}` must be a regular file", label, path.display()),
            &path_str,
            Span::point(1, 1),
        ));
    }

    if opened_meta.len() > limit_u64 {
        return Err(Diagnostic::error(
            err_code,
            format!(
                "{} `{}` exceeds maximum size of {} bytes",
                label,
                path.display(),
                max_bytes
            ),
            &path_str,
            Span::point(1, 1),
        ));
    }

    let initial_cap = (opened_meta.len().min(limit_u64) as usize).saturating_add(1);
    let mut buf = Vec::with_capacity(initial_cap);
    file.take(limit_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            Diagnostic::error(
                err_code,
                format!("failed to read {} `{}`: {}", label, path.display(), err),
                &path_str,
                Span::point(1, 1),
            )
        })?;

    if buf.len() > max_bytes {
        return Err(Diagnostic::error(
            err_code,
            format!(
                "{} `{}` exceeds maximum size of {} bytes",
                label,
                path.display(),
                max_bytes
            ),
            &path_str,
            Span::point(1, 1),
        ));
    }

    Ok(buf)
}

/// Reads a regular UTF-8 file up to `max_bytes`.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_file_bounded_utf8(
    path: &Path,
    max_bytes: usize,
    label: &str,
    err_code: &str,
) -> Result<String, Diagnostic> {
    let bytes = read_file_bounded_bytes(path, max_bytes, label, err_code)?;
    let path_str = path.to_string_lossy().to_string();
    String::from_utf8(bytes).map_err(|err| {
        Diagnostic::error(
            err_code,
            format!("{} `{}` is not valid UTF-8: {}", label, path.display(), err),
            &path_str,
            Span::point(1, 1),
        )
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub fn has_unc_or_device_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && matches!(bytes[0], b'\\' | b'/') && matches!(bytes[1], b'\\' | b'/') {
        return true;
    }
    raw.starts_with("\\??\\")
        || raw.starts_with("/??/")
        || raw.starts_with("\\??/")
        || raw.starts_with("/??\\")
}

/// Validates Windows-specific path hygiene rules BEFORE any filesystem stat or
/// canonicalization call (prevents SMB NTLM leaks, device access, ADS writes,
/// trailing dot/space ambiguities, and reserved DOS device names).
/// Exposed unconditionally on non-WASM targets so unit tests verify it everywhere.
#[cfg(not(target_arch = "wasm32"))]
pub fn validate_windows_path_hygiene(raw: &str, file_label: &str) -> Result<(), Diagnostic> {
    if raw.is_empty() {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            "output path must not be empty",
            file_label,
            Span::point(1, 1),
        ));
    }
    if raw.contains('\0') {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!("output path `{}` contains forbidden NUL byte", raw),
            file_label,
            Span::point(1, 1),
        ));
    }

    // Reject device and UNC prefixes (including mixed-slash `\/`, `/\`, and `\??\`) before touching the OS filesystem.
    if has_unc_or_device_prefix(raw) {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!(
                "refusing device or UNC output path `{}` before filesystem resolution",
                raw
            ),
            file_label,
            Span::point(1, 1),
        )
        .with_hint("Use a normal path inside the workspace or pass `--allow-outside-workspace`."));
    }

    let bytes = raw.as_bytes();
    let rest = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() == 2 || (bytes[2] != b'/' && bytes[2] != b'\\') {
            return Err(Diagnostic::error(
                ERR_IO_SAFETY,
                format!("refusing drive-relative Windows output path `{}`", raw),
                file_label,
                Span::point(1, 1),
            )
            .with_hint(
                "Use a normal path inside the workspace or pass `--allow-outside-workspace`.",
            ));
        }
        &raw[3..]
    } else {
        raw
    };

    for seg in rest.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        if seg.contains(':') {
            return Err(Diagnostic::error(
                ERR_IO_SAFETY,
                format!(
                    "refusing output path `{}` containing NTFS alternate data stream or colon in segment `{}`",
                    raw, seg
                ),
                file_label,
                Span::point(1, 1),
            )
            .with_hint(
                "Remove `:` from path segments or pass `--allow-outside-workspace` if intentional.",
            ));
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(Diagnostic::error(
                ERR_IO_SAFETY,
                format!(
                    "refusing output path `{}` with trailing dot or space in segment `{}`",
                    raw, seg
                ),
                file_label,
                Span::point(1, 1),
            ));
        }
        let stem = seg
            .split('.')
            .next()
            .unwrap_or(seg)
            .trim_end_matches([' ', '.']);
        let upper = stem.to_ascii_uppercase();
        if RESERVED_WINDOWS_DEVICES.contains(&upper.as_str()) {
            return Err(Diagnostic::error(
                ERR_IO_SAFETY,
                format!(
                    "refusing reserved Windows device name `{}` in output path `{}`",
                    seg, raw
                ),
                file_label,
                Span::point(1, 1),
            ));
        }
    }

    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn validate_raw_write_target(target: &Path) -> Result<(), Diagnostic> {
    let raw = target.to_string_lossy();
    if raw.is_empty() {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            "output path must not be empty",
            "",
            Span::point(1, 1),
        ));
    }
    if raw.contains('\0') {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!("output path `{}` contains forbidden NUL byte", raw),
            raw.as_ref(),
            Span::point(1, 1),
        ));
    }
    // Always reject UNC/device prefixes (including mixed-slash `\/`, `/\`, `\??\`) before stat/canonicalize across platforms.
    if has_unc_or_device_prefix(raw.as_ref()) {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!(
                "refusing device or UNC output path `{}` before filesystem resolution",
                raw
            ),
            raw.as_ref(),
            Span::point(1, 1),
        )
        .with_hint("Use a normal path inside the workspace or pass `--allow-outside-workspace`."));
    }

    if cfg!(windows) {
        validate_windows_path_hygiene(raw.as_ref(), raw.as_ref())?;
    }

    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn outside_workspace_err(target: &Path, msg: String) -> Diagnostic {
    let label = target.to_string_lossy().to_string();
    Diagnostic::error(ERR_IO_SAFETY, msg, label, Span::point(1, 1)).with_hint(
        "Pass `--allow-outside-workspace` to explicitly permit writes outside the current workspace.",
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn normalize_component_str(comp: Component<'_>) -> String {
    let s = comp.as_os_str().to_string_lossy();
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s.into_owned()
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn path_starts_with_normalized(candidate: &Path, root: &Path) -> bool {
    let root_comps: Vec<String> = root.components().map(normalize_component_str).collect();
    let cand_comps: Vec<String> = candidate.components().map(normalize_component_str).collect();
    if cand_comps.len() < root_comps.len() {
        return false;
    }
    root_comps
        .iter()
        .zip(cand_comps.iter())
        .all(|(r, c)| r == c)
}

#[cfg(not(target_arch = "wasm32"))]
fn lexically_append_suffix(mut base: PathBuf, suffix: &[Component<'_>]) -> PathBuf {
    for comp in suffix {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                base.pop();
            }
            Component::Normal(seg) => {
                base.push(seg);
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    base
}

/// Resolves a CLI write target against `workspace_root` and enforces workspace
/// containment unless `allow_outside` is `true`.
///
/// Walks left-to-right to the deepest existing ancestor (calling `symlink_metadata`
/// and `canonicalize` per segment), rejects dangling symlinks, rejects any `..`
/// components in the uncreated suffix, resolves existing final-file symlinks,
/// and verifies component-wise containment inside `workspace_root`.
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_workspace_write_path(
    target: &Path,
    workspace_root: &Path,
    allow_outside: bool,
) -> Result<PathBuf, Diagnostic> {
    let target_raw = target.to_string_lossy();
    if target_raw.is_empty() {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            "output path must not be empty",
            "",
            Span::point(1, 1),
        ));
    }

    if !allow_outside {
        validate_raw_write_target(target)?;
    }

    let root_canon = fs::canonicalize(workspace_root)
        .map(|p| strip_windows_verbatim_prefix(&p))
        .map_err(|err| {
            Diagnostic::error(
                ERR_IO_SAFETY,
                format!(
                    "failed to canonicalize workspace root `{}`: {}",
                    workspace_root.display(),
                    err
                ),
                workspace_root.to_string_lossy().to_string(),
                Span::point(1, 1),
            )
        })?;

    let all_comps: Vec<Component<'_>> = target.components().collect();
    let mut cur: PathBuf;
    let mut start_idx = 0usize;

    if target.is_absolute() {
        let mut root_buf = PathBuf::new();
        while let Some(comp) = all_comps.get(start_idx).copied() {
            if matches!(comp, Component::Prefix(_) | Component::RootDir) {
                root_buf.push(comp.as_os_str());
                start_idx += 1;
            } else {
                break;
            }
        }
        match fs::canonicalize(&root_buf) {
            Ok(canon) => {
                cur = strip_windows_verbatim_prefix(&canon);
            }
            Err(err) => {
                if allow_outside {
                    return Ok(lexically_append_suffix(root_buf, &all_comps[start_idx..]));
                }
                return Err(outside_workspace_err(
                    target,
                    format!(
                        "refusing to write to unresolvable root path `{}`: {}",
                        target.display(),
                        err
                    ),
                ));
            }
        }
    } else {
        cur = root_canon.clone();
    }

    let mut suffix_start: Option<usize> = None;
    let mut idx = start_idx;
    while idx < all_comps.len() {
        let comp = all_comps[idx];
        match comp {
            Component::CurDir => {
                idx += 1;
            }
            Component::ParentDir => {
                let candidate = cur.join("..");
                match fs::canonicalize(&candidate) {
                    Ok(canon) => {
                        cur = strip_windows_verbatim_prefix(&canon);
                        idx += 1;
                    }
                    Err(err) => {
                        if !allow_outside {
                            return Err(outside_workspace_err(
                                target,
                                format!(
                                    "refusing to traverse parent directory in `{}`: {}",
                                    target.display(),
                                    err
                                ),
                            ));
                        }
                        suffix_start = Some(idx);
                        break;
                    }
                }
            }
            Component::Normal(seg) => {
                let next = cur.join(seg);
                match fs::symlink_metadata(&next) {
                    Ok(meta) => {
                        let is_sym = meta.file_type().is_symlink();
                        match fs::canonicalize(&next) {
                            Ok(canon) => {
                                cur = strip_windows_verbatim_prefix(&canon);
                                idx += 1;
                            }
                            Err(err) => {
                                if !allow_outside {
                                    let msg = if is_sym {
                                        format!(
                                            "refusing to write through dangling symlink `{}`",
                                            target.display()
                                        )
                                    } else {
                                        format!(
                                            "refusing to write to `{}`: failed to canonicalize `{}`: {}",
                                            target.display(),
                                            next.display(),
                                            err
                                        )
                                    };
                                    return Err(outside_workspace_err(target, msg));
                                }
                                suffix_start = Some(idx);
                                break;
                            }
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        suffix_start = Some(idx);
                        break;
                    }
                    Err(err) => {
                        if !allow_outside {
                            return Err(outside_workspace_err(
                                target,
                                format!(
                                    "refusing to write to `{}`: failed to inspect `{}`: {}",
                                    target.display(),
                                    next.display(),
                                    err
                                ),
                            ));
                        }
                        suffix_start = Some(idx);
                        break;
                    }
                }
            }
            Component::Prefix(_) | Component::RootDir => {
                if !allow_outside {
                    return Err(outside_workspace_err(
                        target,
                        format!(
                            "output path `{}` contains unexpected root or drive prefix",
                            target.display()
                        ),
                    ));
                }
                suffix_start = Some(idx);
                break;
            }
        }
    }

    let suffix = match suffix_start {
        Some(pos) => &all_comps[pos..],
        None => &[],
    };

    if allow_outside {
        return Ok(lexically_append_suffix(cur, suffix));
    }

    let mut resolved = cur;
    for comp in suffix {
        match comp {
            Component::Normal(seg) => resolved.push(seg),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(outside_workspace_err(
                    target,
                    format!(
                        "output path `{}` contains `..` traversal in non-existent path suffix",
                        target.display()
                    ),
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(outside_workspace_err(
                    target,
                    format!(
                        "output path `{}` contains unexpected root or drive prefix in suffix",
                        target.display()
                    ),
                ));
            }
        }
    }

    if !path_starts_with_normalized(&resolved, &root_canon) {
        return Err(outside_workspace_err(
            target,
            format!(
                "refusing to write outside workspace `{}`: `{}` resolves to `{}`",
                root_canon.display(),
                target.display(),
                resolved.display()
            ),
        ));
    }

    Ok(resolved)
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("riksu_io_safety_{}_{}_{}", tag, process::id(), ts));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn bounded_read_accepts_exact_limit_and_rejects_oversize() {
        let dir = make_temp_dir("bounded");
        let ok_file = dir.join("ok.txt");
        let big_file = dir.join("big.txt");
        fs::write(&ok_file, vec![b'a'; 64]).expect("write ok file");
        fs::write(&big_file, vec![b'b'; 65]).expect("write big file");

        let ok = read_file_bounded_bytes(&ok_file, 64, "test file", ERR_IO_SAFETY)
            .expect("exact limit must succeed");
        assert_eq!(ok.len(), 64);

        let err = read_file_bounded_bytes(&big_file, 64, "test file", ERR_IO_SAFETY)
            .expect_err("oversize file must fail");
        assert_eq!(err.code, ERR_IO_SAFETY);
        assert!(err.message.contains("exceeds maximum size of 64 bytes"));

        let dir_err = read_file_bounded_bytes(&dir, 64, "test file", ERR_IO_SAFETY)
            .expect_err("directory must fail");
        assert_eq!(dir_err.code, ERR_IO_SAFETY);
        assert!(dir_err.message.contains("must be a regular file"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_path_hygiene_rejects_unc_device_ads_trailing_and_reserved() {
        for bad in [
            "\\\\?\\C:\\temp\\out.ts",
            "\\\\.\\PhysicalDrive0",
            "//?/C:/temp/out.ts",
            "//./COM1",
            "\\\\evil-server\\share\\file.ts",
            "//evil-server/share/file.ts",
            "C:relative.ts",
            "dir/file.ts:stream",
            "dir/foo./out.ts",
            "dir/foo /out.ts",
            "CON",
            "sub/nul.ts",
            "com1",
            "LPT9.txt",
            "aux.lock",
            "CON .txt",
            "NUL .lock",
            "\\/evil-server\\share\\file.ts",
            "/\\evil-server\\share\\file.ts",
            "\\/?\\C:\\temp\\out.ts",
            "/\\.\\COM1",
            "\\??\\C:\\temp\\out.ts",
            "/??/C:/temp/out.ts",
        ] {
            let err = validate_windows_path_hygiene(bad, bad)
                .expect_err(&format!("expected `{}` to be rejected", bad));
            assert_eq!(err.code, ERR_IO_SAFETY, "bad code for `{}`", bad);
        }

        for good in [
            "out/agent.ts",
            "./riksu.lock",
            "sub/console.ts",
            "sub/printer.ts",
            "sub/com10.ts",
        ] {
            assert!(
                validate_windows_path_hygiene(good, good).is_ok(),
                "expected `{}` to be accepted",
                good
            );
        }
    }

    #[test]
    fn workspace_containment_blocks_escapes_and_allows_valid_paths() {
        let root = make_temp_dir("contain");
        let ws = root.join("ws");
        let sibling = root.join("ws_evil");
        fs::create_dir_all(&ws).expect("create ws");
        fs::create_dir_all(&sibling).expect("create sibling");

        let ok = resolve_workspace_write_path(Path::new("nested/out.ts"), &ws, false)
            .expect("nested relative path inside workspace must pass");
        assert!(path_starts_with_normalized(&ok, &canonical_clean(&ws)));

        // Direct parent escape
        let err = resolve_workspace_write_path(Path::new("../escape.ts"), &ws, false)
            .expect_err("parent escape must fail");
        assert_eq!(err.code, ERR_IO_SAFETY);

        // Nested non-existent traversal
        let err = resolve_workspace_write_path(Path::new("sub/../../escape.ts"), &ws, false)
            .expect_err("nested non-existent traversal must fail");
        assert_eq!(err.code, ERR_IO_SAFETY);

        // Sibling prefix collision (`ws_evil` starts with `ws` string prefix)
        let err = resolve_workspace_write_path(&sibling.join("pwn.ts"), &ws, false)
            .expect_err("sibling prefix escape must fail");
        assert_eq!(err.code, ERR_IO_SAFETY);

        // Explicit opt-in allows outside paths
        let allowed = resolve_workspace_write_path(Path::new("sub/../../escape.ts"), &ws, true)
            .expect("allow_outside must permit escape");
        assert!(allowed.to_string_lossy().ends_with("escape.ts"));

        // Existing non-symlink target inside workspace
        let existing_ok = ws.join("existing.lock");
        fs::write(&existing_ok, "{}").expect("write existing file");
        assert!(resolve_workspace_write_path(&existing_ok, &ws, false).is_ok());

        // Symlink tests (directory symlink, final-file symlink, dangling symlink)
        let ext_file = sibling.join("target.lock");
        fs::write(&ext_file, "{}").expect("write ext file");
        let link_dir = ws.join("link_dir");
        let link_file = ws.join("link_file.lock");
        let dangling = ws.join("dangling.lock");

        #[cfg(unix)]
        let sym_ok = std::os::unix::fs::symlink(&sibling, &link_dir).is_ok()
            && std::os::unix::fs::symlink(&ext_file, &link_file).is_ok()
            && std::os::unix::fs::symlink(sibling.join("missing.lock"), &dangling).is_ok();
        #[cfg(windows)]
        let sym_ok = match std::os::windows::fs::symlink_dir(&sibling, &link_dir) {
            Ok(()) => {
                std::os::windows::fs::symlink_file(&ext_file, &link_file).is_ok()
                    && std::os::windows::fs::symlink_file(sibling.join("missing.lock"), &dangling)
                        .is_ok()
            }
            Err(e) if e.raw_os_error() == Some(1314) => false,
            Err(e) => panic!("unexpected symlink error: {}", e),
        };

        if sym_ok {
            assert!(
                resolve_workspace_write_path(&link_dir.join("out.ts"), &ws, false).is_err(),
                "directory symlink escaping workspace must fail"
            );
            assert!(
                resolve_workspace_write_path(&link_file, &ws, false).is_err(),
                "existing final-file symlink escaping workspace must fail"
            );
            assert!(
                resolve_workspace_write_path(&dangling, &ws, false).is_err(),
                "dangling symlink must fail closed"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    fn canonical_clean(p: &Path) -> PathBuf {
        strip_windows_verbatim_prefix(&fs::canonicalize(p).expect("canonicalize"))
    }
}
