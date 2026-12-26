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
use std::io::{ErrorKind, Read, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Component, Path, PathBuf};
#[cfg(all(not(target_arch = "wasm32"), windows))]
use std::os::windows::fs::MetadataExt;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(not(target_arch = "wasm32"))]
use crate::diagnostics::{Diagnostic, Span, ERR_IO_SAFETY};

#[cfg(not(target_arch = "wasm32"))]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(not(target_arch = "wasm32"))]
static INIT_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

/// Returns true if `meta` is a symbolic link OR (on Windows) an NTFS reparse point
/// such as a Junction or mount point (`FILE_ATTRIBUTE_REPARSE_POINT`).
#[cfg(not(target_arch = "wasm32"))]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

#[cfg(not(target_arch = "wasm32"))]
fn is_macos_system_alias(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        return path == Path::new("/tmp") || path == Path::new("/var");
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

/// Validates a single destination path segment unconditionally across all platforms
/// (rejecting empty segments, NUL bytes, path separators, colons/ADS, dot/parent refs,
/// trailing dots/spaces, and Windows reserved device names).
#[cfg(not(target_arch = "wasm32"))]
pub fn validate_strict_init_segment(seg: &str, raw_context: &str) -> Result<(), Diagnostic> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!("refusing invalid path segment `{}` in `{}`", seg, raw_context),
            raw_context,
            Span::point(1, 1),
        ));
    }
    if seg.contains('\0') || seg.contains('/') || seg.contains('\\') {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!("refusing unsafe character in path segment `{}` of `{}`", seg, raw_context),
            raw_context,
            Span::point(1, 1),
        ));
    }
    if seg.contains(':') {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!(
                "refusing path `{}` containing NTFS alternate data stream or colon in segment `{}`",
                raw_context, seg
            ),
            raw_context,
            Span::point(1, 1),
        ));
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!(
                "refusing path `{}` with trailing dot or space in segment `{}`",
                raw_context, seg
            ),
            raw_context,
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
                "refusing reserved Windows device name `{}` in path `{}`",
                seg, raw_context
            ),
            raw_context,
            Span::point(1, 1),
        ));
    }
    Ok(())
}

/// Validates and confines the target root directory for `riksu init --ts`.
/// Runs unconditionally even when `--force` is passed: `--force` NEVER overrides
/// symlink, NTFS junction/reparse-point, traversal, reserved-device, ADS, or UNC refusals.
#[cfg(not(target_arch = "wasm32"))]
pub fn prepare_confined_init_root(
    raw_dir: &Path,
    workspace_root: &Path,
    allow_outside_workspace: bool,
) -> Result<PathBuf, Diagnostic> {
    let raw_str = raw_dir.to_string_lossy();
    if raw_str.is_empty() {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            "target directory must not be empty",
            "",
            Span::point(1, 1),
        ));
    }
    if raw_str.contains('\0') {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!("target directory `{}` contains forbidden NUL byte", raw_str),
            raw_str.as_ref(),
            Span::point(1, 1),
        ));
    }
    if has_unc_or_device_prefix(raw_str.as_ref()) {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!(
                "refusing device or UNC directory path `{}` before filesystem resolution",
                raw_str
            ),
            raw_str.as_ref(),
            Span::point(1, 1),
        ));
    }

    let bytes = raw_str.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() == 2 || (bytes[2] != b'/' && bytes[2] != b'\\') {
            return Err(Diagnostic::error(
                ERR_IO_SAFETY,
                format!("refusing drive-relative Windows directory path `{}`", raw_str),
                raw_str.as_ref(),
                Span::point(1, 1),
            ));
        }
    }

    // Never permit `..` traversal in `init --ts` `--dir` (even with `--force` or `--allow-outside-workspace`).
    // Also reject any raw segment with ADS/colon/trailing dot/space/reserved Windows device name.
    let mut normal_segments: Vec<String> = Vec::new();
    let mut prefix_and_root: Vec<Component<'_>> = Vec::new();
    for comp in raw_dir.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                prefix_and_root.push(comp);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(Diagnostic::error(
                    ERR_IO_SAFETY,
                    format!(
                        "refusing path traversal (`..`) in `--dir` target `{}`",
                        raw_str
                    ),
                    raw_str.as_ref(),
                    Span::point(1, 1),
                ));
            }
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                validate_strict_init_segment(seg_str.as_ref(), raw_str.as_ref())?;
                normal_segments.push(seg_str.into_owned());
            }
        }
    }

    // Enforce workspace containment unless `--allow-outside-workspace` was explicitly passed.
    if !allow_outside_workspace {
        let _ = resolve_workspace_write_path(raw_dir, workspace_root, false)?;
    }

    // Walk left-to-right calling `symlink_metadata` on EVERY existing ancestor and target
    // component so neither symlinks nor Windows NTFS junctions/reparse points are traversed.
    let mut cur = if raw_dir.is_absolute() {
        let mut root_buf = PathBuf::new();
        for comp in &prefix_and_root {
            root_buf.push(comp.as_os_str());
        }
        root_buf
    } else {
        // Also ensure workspace_root itself is not a symlink or junction (except macOS /tmp, /var).
        let ws_meta = fs::symlink_metadata(workspace_root).map_err(|err| {
            Diagnostic::error(
                ERR_IO_SAFETY,
                format!(
                    "failed to inspect workspace root `{}`: {}",
                    workspace_root.display(),
                    err
                ),
                raw_str.as_ref(),
                Span::point(1, 1),
            )
        })?;
        if is_symlink_or_reparse(&ws_meta) && !is_macos_system_alias(workspace_root) {
            return Err(Diagnostic::error(
                ERR_IO_SAFETY,
                format!(
                    "refusing to initialize inside symlink or reparse point `{}`",
                    workspace_root.display()
                ),
                raw_str.as_ref(),
                Span::point(1, 1),
            ));
        }
        if !ws_meta.is_dir() {
            return Err(Diagnostic::error(
                ERR_IO_SAFETY,
                format!(
                    "workspace root `{}` is not a directory",
                    workspace_root.display()
                ),
                raw_str.as_ref(),
                Span::point(1, 1),
            ));
        }
        let canon = fs::canonicalize(workspace_root)
            .map(|p| strip_windows_verbatim_prefix(&p))
            .map_err(|err| {
                Diagnostic::error(
                    ERR_IO_SAFETY,
                    format!(
                        "failed to canonicalize workspace root `{}`: {}",
                        workspace_root.display(),
                        err
                    ),
                    raw_str.as_ref(),
                    Span::point(1, 1),
                )
            })?;
        canon
    };

    let mut missing_mode = false;
    for seg in &normal_segments {
        let next = cur.join(seg);
        if missing_mode {
            cur = next;
            continue;
        }
        match fs::symlink_metadata(&next) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) && !is_macos_system_alias(&next) {
                    return Err(Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!(
                            "refusing to traverse or write through symlink/junction `{}`",
                            next.display()
                        ),
                        raw_str.as_ref(),
                        Span::point(1, 1),
                    ));
                }
                if !meta.is_dir() {
                    return Err(Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!(
                            "target path component `{}` exists and is not a directory",
                            next.display()
                        ),
                        raw_str.as_ref(),
                        Span::point(1, 1),
                    ));
                }
                cur = if is_macos_system_alias(&next) {
                    fs::canonicalize(&next)
                        .map(|p| strip_windows_verbatim_prefix(&p))
                        .unwrap_or(next)
                } else {
                    next
                };
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                missing_mode = true;
                cur = next;
            }
            Err(err) => {
                return Err(Diagnostic::error(
                    ERR_IO_SAFETY,
                    format!(
                        "failed to inspect directory component `{}`: {}",
                        next.display(),
                        err
                    ),
                    raw_str.as_ref(),
                    Span::point(1, 1),
                ));
            }
        }
    }

    // For relative paths when `!allow_outside_workspace`, re-verify component-wise prefix.
    if !allow_outside_workspace {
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
                    raw_str.as_ref(),
                    Span::point(1, 1),
                )
            })?;
        if !path_starts_with_normalized(&cur, &root_canon) {
            return Err(outside_workspace_err(
                raw_dir,
                format!(
                    "refusing to write outside workspace `{}`: `{}` resolves to `{}`",
                    root_canon.display(),
                    raw_dir.display(),
                    cur.display()
                ),
            ));
        }
    }

    Ok(cur)
}

#[cfg(not(target_arch = "wasm32"))]
fn ensure_confined_dir_tree(target_root: &Path, file_label: &str) -> Result<(), Diagnostic> {
    let mut cur = PathBuf::new();
    for comp in target_root.components() {
        match comp {
            Component::Prefix(p) => {
                cur.push(p.as_os_str());
            }
            Component::RootDir => {
                cur.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(Diagnostic::error(
                    ERR_IO_SAFETY,
                    format!("refusing `..` while creating `{}`", target_root.display()),
                    file_label,
                    Span::point(1, 1),
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::create_dir(&cur) {
                    Ok(()) => {}
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                    Err(err) => {
                        return Err(Diagnostic::error(
                            ERR_IO_SAFETY,
                            format!("failed to create directory `{}`: {}", cur.display(), err),
                            file_label,
                            Span::point(1, 1),
                        ));
                    }
                }
                let meta = fs::symlink_metadata(&cur).map_err(|err| {
                    Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!("failed to verify directory `{}`: {}", cur.display(), err),
                        file_label,
                        Span::point(1, 1),
                    )
                })?;
                if is_symlink_or_reparse(&meta) && !is_macos_system_alias(&cur) {
                    return Err(Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!(
                            "refusing to enter symlink or junction `{}`",
                            cur.display()
                        ),
                        file_label,
                        Span::point(1, 1),
                    ));
                }
                if !meta.is_dir() {
                    return Err(Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!("path `{}` exists and is not a directory", cur.display()),
                        file_label,
                        Span::point(1, 1),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Pre-flights and atomically writes `files` under a strictly confined target directory.
///
/// Guarantees:
/// - Rejects path traversal, UNC/device prefixes, ADS, trailing dots/spaces, and Windows
///   reserved device names unconditionally (even with `--force`).
/// - Rejects symlinks and Windows NTFS junctions/reparse points on the target root, any
///   intermediate directory, and any leaf file path unconditionally (even with `--force`).
/// - Performs a full pre-flight check on every target path before creating any directory or
///   writing any file; on conflict without `--force`, fails closed listing all conflicts.
/// - Uses `OpenOptions::create_new(true)` when `--force` is false, and writes to a
///   create-exclusive sibling temp file + `fs::rename` when `--force` is true (never
///   opening a pre-existing target path with truncate).
#[cfg(not(target_arch = "wasm32"))]
pub fn write_confined_init_files(
    raw_dir: &Path,
    workspace_root: &Path,
    allow_outside_workspace: bool,
    force: bool,
    files: &[(&str, &str)],
) -> Result<PathBuf, Diagnostic> {
    let raw_label = raw_dir.to_string_lossy().to_string();
    let target_root = prepare_confined_init_root(raw_dir, workspace_root, allow_outside_workspace)?;

    let mut conflicts: Vec<&str> = Vec::new();
    let mut validated_rel_paths: Vec<(PathBuf, &str, &str)> = Vec::with_capacity(files.len());

    // Step A: Pre-flight validation across ALL targets (writes nothing on error).
    for (rel_str, body) in files {
        let rel_path = Path::new(rel_str);
        if rel_path.is_absolute() {
            return Err(Diagnostic::error(
                ERR_IO_SAFETY,
                format!("internal error: init target `{}` must be relative", rel_str),
                &raw_label,
                Span::point(1, 1),
            ));
        }
        let mut rel_segs: Vec<String> = Vec::new();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(s) => {
                    let s_str = s.to_string_lossy();
                    validate_strict_init_segment(s_str.as_ref(), rel_str)?;
                    rel_segs.push(s_str.into_owned());
                }
                _ => {
                    return Err(Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!("refusing unsafe relative init target `{}`", rel_str),
                        &raw_label,
                        Span::point(1, 1),
                    ));
                }
            }
        }
        if rel_segs.is_empty() {
            return Err(Diagnostic::error(
                ERR_IO_SAFETY,
                format!("refusing empty relative init target `{}`", rel_str),
                &raw_label,
                Span::point(1, 1),
            ));
        }

        // Check intermediate directories under target_root
        let mut walk = target_root.clone();
        for seg in &rel_segs[..rel_segs.len() - 1] {
            walk.push(seg);
            match fs::symlink_metadata(&walk) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return Err(Diagnostic::error(
                            ERR_IO_SAFETY,
                            format!(
                                "refusing to traverse intermediate symlink/junction `{}`",
                                walk.display()
                            ),
                            &raw_label,
                            Span::point(1, 1),
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(Diagnostic::error(
                            ERR_IO_SAFETY,
                            format!(
                                "intermediate path `{}` exists and is not a directory",
                                walk.display()
                            ),
                            &raw_label,
                            Span::point(1, 1),
                        ));
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => break,
                Err(err) => {
                    return Err(Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!(
                            "failed to inspect intermediate directory `{}`: {}",
                            walk.display(),
                            err
                        ),
                        &raw_label,
                        Span::point(1, 1),
                    ));
                }
            }
        }

        let dest = target_root.join(rel_path);
        match fs::symlink_metadata(&dest) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!(
                            "refusing to write through symlink or junction `{}` (`--force` never overrides symlink/junction refusal)",
                            dest.display()
                        ),
                        &raw_label,
                        Span::point(1, 1),
                    ));
                }
                if !meta.is_file() {
                    return Err(Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!(
                            "refusing to overwrite non-regular file `{}`",
                            dest.display()
                        ),
                        &raw_label,
                        Span::point(1, 1),
                    ));
                }
                if !force {
                    conflicts.push(*rel_str);
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(Diagnostic::error(
                    ERR_IO_SAFETY,
                    format!("failed to inspect target `{}`: {}", dest.display(), err),
                    &raw_label,
                    Span::point(1, 1),
                ));
            }
        }

        validated_rel_paths.push((rel_path.to_path_buf(), *rel_str, *body));
    }

    if !conflicts.is_empty() {
        return Err(Diagnostic::error(
            ERR_IO_SAFETY,
            format!(
                "refusing to overwrite existing file(s) in `{}`: {} (pass `--force` to overwrite regular files)",
                target_root.display(),
                conflicts.join(", ")
            ),
            &raw_label,
            Span::point(1, 1),
        ));
    }

    // Step B: Create target_root and any intermediate parent directories safely.
    ensure_confined_dir_tree(&target_root, &raw_label)?;
    for (rel_path, _, _) in &validated_rel_paths {
        if let Some(parent_rel) = rel_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let parent_abs = target_root.join(parent_rel);
            ensure_confined_dir_tree(&parent_abs, &raw_label)?;
        }
    }

    // Step C: Write each file atomically without ever following symlinks/junctions.
    for (rel_path, rel_str, body) in &validated_rel_paths {
        let dest = target_root.join(rel_path);
        if !force {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)
                .map_err(|err| {
                    Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!(
                            "refusing atomic create-exclusive write to `{}`: {}",
                            dest.display(),
                            err
                        ),
                        &raw_label,
                        Span::point(1, 1),
                    )
                })?;
            file.write_all(body.as_bytes()).map_err(|err| {
                Diagnostic::error(
                    ERR_IO_SAFETY,
                    format!("failed to write `{}`: {}", dest.display(), err),
                    &raw_label,
                    Span::point(1, 1),
                )
            })?;
            file.flush().map_err(|err| {
                Diagnostic::error(
                    ERR_IO_SAFETY,
                    format!("failed to flush `{}`: {}", dest.display(), err),
                    &raw_label,
                    Span::point(1, 1),
                )
            })?;
        } else {
            // Re-check destination immediately before staging temp file.
            if let Ok(meta) = fs::symlink_metadata(&dest) {
                if is_symlink_or_reparse(&meta) || !meta.is_file() {
                    return Err(Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!(
                            "refusing to replace symlink, junction, or non-regular file `{}`",
                            dest.display()
                        ),
                        &raw_label,
                        Span::point(1, 1),
                    ));
                }
            }
            let parent = dest.parent().unwrap_or(&target_root);
            let seq = INIT_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let tmp_name = format!(
                ".{}.riksu-tmp-{}-{}-{}",
                dest.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(rel_str),
                std::process::id(),
                ts,
                seq
            );
            let tmp_path = parent.join(tmp_name);
            let mut tmp_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|err| {
                    Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!("failed to stage temp file `{}`: {}", tmp_path.display(), err),
                        &raw_label,
                        Span::point(1, 1),
                    )
                })?;
            if let Err(err) = tmp_file.write_all(body.as_bytes()).and_then(|()| tmp_file.flush()) {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_path);
                return Err(Diagnostic::error(
                    ERR_IO_SAFETY,
                    format!("failed to write staged file `{}`: {}", tmp_path.display(), err),
                    &raw_label,
                    Span::point(1, 1),
                ));
            }
            drop(tmp_file);

            // Re-verify destination is still not a symlink/junction before atomic rename.
            if let Ok(meta) = fs::symlink_metadata(&dest) {
                if is_symlink_or_reparse(&meta) || !meta.is_file() {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(Diagnostic::error(
                        ERR_IO_SAFETY,
                        format!(
                            "refusing to replace symlink, junction, or non-regular file `{}`",
                            dest.display()
                        ),
                        &raw_label,
                        Span::point(1, 1),
                    ));
                }
            }

            if let Err(err) = fs::rename(&tmp_path, &dest) {
                let _ = fs::remove_file(&tmp_path);
                return Err(Diagnostic::error(
                    ERR_IO_SAFETY,
                    format!(
                        "failed to atomically replace `{}`: {}",
                        dest.display(),
                        err
                    ),
                    &raw_label,
                    Span::point(1, 1),
                ));
            }
        }
    }

    Ok(target_root)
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
