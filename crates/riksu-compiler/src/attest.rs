#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeMap;
use std::env;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Component;
use std::path::{Path, PathBuf};

use crate::checker::{AgentProof, CheckedProgram};
#[cfg(not(target_arch = "wasm32"))]
use crate::diagnostics::{Diagnostic, Span, ERR_ATTEST};
#[cfg(not(target_arch = "wasm32"))]
use crate::io_safety::{
    read_file_bounded_bytes, read_file_bounded_utf8, MAX_ATTESTED_ARTIFACT_BYTES,
    MAX_JSON_FILE_BYTES,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::json::parse_json;
use crate::json::{canonical_json, pretty_json, JsonVal};
#[cfg(not(target_arch = "wasm32"))]
use crate::sha256::constant_time_eq_bytes;
use crate::sha256::{hmac_sha256_hex, sha256_hex};

pub const ATTESTATION_VERSION: u64 = 1;
pub const COMPILER_VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct AttestInputs<'a> {
    pub checked: &'a CheckedProgram,
    pub source_path: &'a Path,
    pub source_bytes: &'a [u8],
    pub ts_path: &'a Path,
    pub ts_bytes: &'a [u8],
    pub manifest_path: &'a Path,
    pub manifest_bytes: &'a [u8],
    pub lockfile: Option<(&'a Path, &'a [u8])>,
    pub attest_dir: &'a Path,
    pub signing_key: Option<(&'a str, &'a [u8])>,
}

#[derive(Debug, Clone)]
pub struct AttestResult {
    pub json: String,
    pub payload_sha256: String,
    pub signed: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub payload_sha256: String,
    pub source_sha256: String,
    pub signed: bool,
    pub signature_mode: String,
    pub verified_artifacts: usize,
    pub agent_count: usize,
}

pub fn is_absolute_or_drive_path(path_str: &str) -> bool {
    if path_str.starts_with('/') || path_str.starts_with('\\') {
        return true;
    }
    let bytes = path_str.as_bytes();
    if let (Some(first), Some(second)) = (bytes.first().copied(), bytes.get(1).copied()) {
        if first.is_ascii_alphabetic() && second == b':' {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LexicalParts {
    prefix: Option<String>,
    has_root: bool,
    segments: Vec<String>,
}

fn to_lexical_parts(path: &Path, cwd: Option<&Path>) -> LexicalParts {
    let joined: PathBuf = if path.is_relative() {
        if let Some(base) = cwd {
            base.join(path)
        } else {
            path.to_path_buf()
        }
    } else {
        path.to_path_buf()
    };

    let mut prefix: Option<String> = None;
    let mut has_root = false;
    let mut segments: Vec<String> = Vec::new();

    for comp in joined.components() {
        match comp {
            std::path::Component::Prefix(p) => {
                prefix = Some(p.as_os_str().to_string_lossy().to_ascii_uppercase());
            }
            std::path::Component::RootDir => {
                has_root = true;
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if let Some(last) = segments.last() {
                    if last != ".." {
                        segments.pop();
                        continue;
                    }
                }
                if !has_root {
                    segments.push("..".to_string());
                }
            }
            std::path::Component::Normal(seg) => {
                segments.push(seg.to_string_lossy().to_string());
            }
        }
    }

    LexicalParts {
        prefix,
        has_root,
        segments,
    }
}

pub fn normalize_rel_posix_path(base_dir: &Path, target: &Path) -> (String, bool) {
    let cwd = env::current_dir().ok();
    normalize_rel_posix_path_with_cwd(base_dir, target, cwd.as_deref())
}

pub fn normalize_rel_posix_path_with_cwd(
    base_dir: &Path,
    target: &Path,
    cwd: Option<&Path>,
) -> (String, bool) {
    let base = to_lexical_parts(base_dir, cwd);
    let tgt = to_lexical_parts(target, cwd);

    // Cross-drive or mismatched root (e.g. C:\out vs D:\repo\agent.rk) -> fallback without panic.
    if base.prefix != tgt.prefix || base.has_root != tgt.has_root {
        let mut fallback = String::new();
        if let Some(pref) = &tgt.prefix {
            fallback.push_str(pref);
        }
        if tgt.has_root {
            fallback.push('/');
        }
        fallback.push_str(&tgt.segments.join("/"));
        return (fallback, false);
    }

    let mut common = 0usize;
    while common < base.segments.len() && common < tgt.segments.len() {
        if base.segments.get(common) == tgt.segments.get(common) {
            common += 1;
        } else {
            break;
        }
    }

    let mut rel_parts = Vec::new();
    for _ in common..base.segments.len() {
        rel_parts.push("..".to_string());
    }
    for seg in tgt.segments.iter().skip(common) {
        rel_parts.push(seg.clone());
    }

    if rel_parts.is_empty() {
        (".".to_string(), true)
    } else {
        (rel_parts.join("/"), true)
    }
}

fn proof_to_json(proof: &AgentProof) -> JsonVal {
    let caps = proof
        .law1_capabilities
        .iter()
        .map(|c| {
            JsonVal::obj(vec![
                ("tool", JsonVal::String(c.tool.clone())),
                ("function", JsonVal::String(c.function.clone())),
                ("mcpUrl", JsonVal::String(c.mcp_url.clone())),
                ("riskTier", JsonVal::String(c.risk_tier.clone())),
            ])
        })
        .collect();

    let gates = proof
        .law3_destructive_gates
        .iter()
        .map(|g| {
            JsonVal::obj(vec![
                ("method", JsonVal::String(g.method.clone())),
                ("tool", JsonVal::String(g.tool.clone())),
                ("function", JsonVal::String(g.function.clone())),
                ("callLine", JsonVal::Number(g.call_line as f64)),
                ("callCol", JsonVal::Number(g.call_col as f64)),
                ("gateLine", JsonVal::Number(g.gate_line as f64)),
                ("gateCol", JsonVal::Number(g.gate_col as f64)),
            ])
        })
        .collect();

    let untrusted_params = proof
        .law4_taint_isolation
        .untrusted_params
        .iter()
        .map(|p| {
            JsonVal::obj(vec![
                ("method", JsonVal::String(p.method.clone())),
                ("param", JsonVal::String(p.param.clone())),
                ("type", JsonVal::String(p.ty.clone())),
            ])
        })
        .collect();

    let sanitize_calls = proof
        .law4_taint_isolation
        .sanitize_calls
        .iter()
        .map(|s| {
            JsonVal::obj(vec![
                ("method", JsonVal::String(s.method.clone())),
                ("line", JsonVal::Number(s.line as f64)),
                ("col", JsonVal::Number(s.col as f64)),
                ("validator", JsonVal::String(s.validator.clone())),
            ])
        })
        .collect();

    let secret_params = proof
        .law5_secret_containment
        .secret_params
        .iter()
        .map(|p| {
            JsonVal::obj(vec![
                ("method", JsonVal::String(p.method.clone())),
                ("param", JsonVal::String(p.param.clone())),
                ("type", JsonVal::String(p.ty.clone())),
            ])
        })
        .collect();

    JsonVal::obj(vec![
        ("agentName", JsonVal::String(proof.agent_name.clone())),
        ("law1_capabilities", JsonVal::arr(caps)),
        (
            "law2_budget",
            JsonVal::obj(vec![
                ("maxCost", JsonVal::Number(proof.law2_budget.max_cost)),
                ("maxSteps", JsonVal::Number(proof.law2_budget.max_steps as f64)),
            ]),
        ),
        ("law3_destructive_gates", JsonVal::arr(gates)),
        (
            "law4_taint_isolation",
            JsonVal::obj(vec![
                ("untrustedParams", JsonVal::arr(untrusted_params)),
                ("sanitizeCalls", JsonVal::arr(sanitize_calls)),
                (
                    "wrappedPromptInterpolations",
                    JsonVal::Number(proof.law4_taint_isolation.wrapped_prompt_interpolations as f64),
                ),
                (
                    "llmTaintLaunderingChecked",
                    JsonVal::Bool(proof.law4_taint_isolation.llm_taint_laundering_checked),
                ),
            ]),
        ),
        (
            "law5_secret_containment",
            JsonVal::obj(vec![
                ("secretParams", JsonVal::arr(secret_params)),
                (
                    "promptLeaks",
                    JsonVal::Number(proof.law5_secret_containment.prompt_leaks as f64),
                ),
                (
                    "logLeaks",
                    JsonVal::Number(proof.law5_secret_containment.log_leaks as f64),
                ),
                (
                    "returnLeaks",
                    JsonVal::Number(proof.law5_secret_containment.return_leaks as f64),
                ),
                (
                    "externalToolLeaks",
                    JsonVal::Number(proof.law5_secret_containment.external_tool_leaks as f64),
                ),
            ]),
        ),
    ])
}

pub fn generate_attestation(inputs: &AttestInputs<'_>) -> AttestResult {
    let mut warnings = Vec::new();

    let (source_rel, source_portable) =
        normalize_rel_posix_path(inputs.attest_dir, inputs.source_path);
    if !source_portable {
        warnings.push(format!(
            "cross-drive source path `{}` emitted in non-portable form `{}`",
            inputs.source_path.display(),
            source_rel
        ));
    }

    let (ts_rel, ts_portable) = normalize_rel_posix_path(inputs.attest_dir, inputs.ts_path);
    if !ts_portable {
        warnings.push(format!(
            "cross-drive TypeScript path `{}` emitted in non-portable form `{}`",
            inputs.ts_path.display(),
            ts_rel
        ));
    }

    let (manifest_rel, manifest_portable) =
        normalize_rel_posix_path(inputs.attest_dir, inputs.manifest_path);
    if !manifest_portable {
        warnings.push(format!(
            "cross-drive manifest path `{}` emitted in non-portable form `{}`",
            inputs.manifest_path.display(),
            manifest_rel
        ));
    }

    let (lockfile_rel_val, lockfile_hash_val) = match inputs.lockfile {
        Some((lock_path, lock_bytes)) => {
            let (l_rel, l_portable) = normalize_rel_posix_path(inputs.attest_dir, lock_path);
            if !l_portable {
                warnings.push(format!(
                    "cross-drive lockfile path `{}` emitted in non-portable form `{}`",
                    lock_path.display(),
                    l_rel
                ));
            }
            (
                JsonVal::String(l_rel),
                JsonVal::String(sha256_hex(lock_bytes)),
            )
        }
        None => (JsonVal::Null, JsonVal::Null),
    };

    let artifacts_val = JsonVal::obj(vec![
        ("sourcePath", JsonVal::String(source_rel)),
        ("sourceSha256", JsonVal::String(sha256_hex(inputs.source_bytes))),
        ("typescriptPath", JsonVal::String(ts_rel)),
        ("compiledTsSha256", JsonVal::String(sha256_hex(inputs.ts_bytes))),
        ("manifestPath", JsonVal::String(manifest_rel)),
        ("manifestSha256", JsonVal::String(sha256_hex(inputs.manifest_bytes))),
        ("lockfilePath", lockfile_rel_val),
        ("lockfileSha256", lockfile_hash_val),
    ]);

    let agent_proofs: Vec<JsonVal> = inputs.checked.proofs.iter().map(proof_to_json).collect();
    let proofs_val = JsonVal::obj(vec![("agents", JsonVal::arr(agent_proofs))]);

    let payload_val = JsonVal::obj(vec![
        ("attestationVersion", JsonVal::Number(ATTESTATION_VERSION as f64)),
        ("compilerVersion", JsonVal::String(COMPILER_VERSION.to_string())),
        ("artifacts", artifacts_val.clone()),
        ("proofs", proofs_val.clone()),
    ]);

    let canonical_payload = canonical_json(&payload_val);
    let payload_sha256 = sha256_hex(canonical_payload.as_bytes());

    let (signed, integrity_val) = match inputs.signing_key {
        Some((env_var, key_bytes)) => {
            let sig = hmac_sha256_hex(key_bytes, canonical_payload.as_bytes());
            (
                true,
                JsonVal::obj(vec![
                    ("payloadSha256", JsonVal::String(payload_sha256.clone())),
                    ("signed", JsonVal::Bool(true)),
                    (
                        "signatureMode",
                        JsonVal::String("hmac-sha256-symmetric".to_string()),
                    ),
                    ("algorithm", JsonVal::String("HMAC-SHA256".to_string())),
                    ("keyId", JsonVal::String(format!("env:{}", env_var))),
                    ("signature", JsonVal::String(sig)),
                ]),
            )
        }
        None => (
            false,
            JsonVal::obj(vec![
                ("payloadSha256", JsonVal::String(payload_sha256.clone())),
                ("signed", JsonVal::Bool(false)),
                ("signatureMode", JsonVal::String("unsigned".to_string())),
                ("algorithm", JsonVal::Null),
                ("keyId", JsonVal::Null),
                ("signature", JsonVal::Null),
            ]),
        ),
    };

    let root = JsonVal::obj(vec![
        ("attestationVersion", JsonVal::Number(ATTESTATION_VERSION as f64)),
        ("compilerVersion", JsonVal::String(COMPILER_VERSION.to_string())),
        ("artifacts", artifacts_val),
        ("proofs", proofs_val),
        ("integrity", integrity_val),
    ]);

    AttestResult {
        json: pretty_json(&root),
        payload_sha256,
        signed,
        warnings,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn get_obj_field<'a>(
    obj: &'a BTreeMap<String, (JsonVal, Span)>,
    key: &str,
    file: &str,
    parent_span: Span,
) -> Result<&'a (JsonVal, Span), Diagnostic> {
    obj.get(key).ok_or_else(|| {
        Diagnostic::error(
            ERR_ATTEST,
            format!("missing required `{}` field in attestation JSON", key),
            file,
            parent_span,
        )
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn expect_str<'a>(
    val: &'a JsonVal,
    span: Span,
    field: &str,
    file: &str,
) -> Result<&'a str, Diagnostic> {
    match val {
        JsonVal::String(s) => Ok(s.as_str()),
        _ => Err(Diagnostic::error(
            ERR_ATTEST,
            format!("field `{}` must be a string", field),
            file,
            span,
        )),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_artifact_path(
    base_dir: &Path,
    raw_posix: &str,
    allow_absolute_paths: bool,
    allow_parent_escape: bool,
    file: &str,
    span: Span,
) -> Result<PathBuf, Diagnostic> {
    if is_absolute_or_drive_path(raw_posix) {
        if !allow_absolute_paths {
            return Err(Diagnostic::error(
                ERR_ATTEST,
                format!(
                    "attestation artifact path `{}` is absolute or drive-prefixed (pass `--allow-absolute-paths` to permit)",
                    raw_posix
                ),
                file,
                span,
            ));
        }
        return Ok(PathBuf::from(raw_posix));
    }

    if !allow_absolute_paths {
        if raw_posix.contains('\\') {
            return Err(Diagnostic::error(
                ERR_ATTEST,
                format!(
                    "attestation artifact path `{}` contains forbidden backslash `\\`",
                    raw_posix
                ),
                file,
                span,
            ));
        }
        if raw_posix.contains(':') {
            return Err(Diagnostic::error(
                ERR_ATTEST,
                format!(
                    "attestation artifact path `{}` contains forbidden drive/colon character `:`",
                    raw_posix
                ),
                file,
                span,
            ));
        }
    }

    let mut resolved = base_dir.to_path_buf();
    let mut rel_depth: usize = 0;
    for seg in raw_posix.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if rel_depth == 0 {
                if !allow_absolute_paths && !allow_parent_escape {
                    return Err(Diagnostic::error(
                        ERR_ATTEST,
                        format!(
                            "attestation artifact path `{}` escapes the attestation directory",
                            raw_posix
                        ),
                        file,
                        span,
                    ));
                }
                resolved.push("..");
            } else {
                rel_depth -= 1;
                resolved.pop();
            }
        } else {
            if !allow_absolute_paths {
                let comps: Vec<Component<'_>> = Path::new(seg).components().collect();
                if comps.len() != 1 || !matches!(comps.first(), Some(Component::Normal(_))) {
                    return Err(Diagnostic::error(
                        ERR_ATTEST,
                        format!(
                            "attestation artifact path `{}` contains invalid path component `{}`",
                            raw_posix, seg
                        ),
                        file,
                        span,
                    ));
                }
            }
            rel_depth += 1;
            resolved.push(seg);
        }
    }
    Ok(resolved)
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
fn verify_artifact_hash(
    base_dir: &Path,
    raw_path: &str,
    expected_hash: &str,
    label: &str,
    allow_absolute_paths: bool,
    allow_parent_escape: bool,
    file: &str,
    span: Span,
) -> Result<(), Diagnostic> {
    let target = resolve_artifact_path(
        base_dir,
        raw_path,
        allow_absolute_paths,
        allow_parent_escape,
        file,
        span,
    )?;
    let bytes = read_file_bounded_bytes(
        &target,
        MAX_ATTESTED_ARTIFACT_BYTES,
        &format!("attested {}", label),
        ERR_ATTEST,
    )
    .map_err(|d| Diagnostic::error(ERR_ATTEST, d.message, file, span))?;
    let actual_hash = sha256_hex(&bytes);
    if !constant_time_eq_bytes(actual_hash.as_bytes(), expected_hash.as_bytes()) {
        return Err(Diagnostic::error(
            ERR_ATTEST,
            format!(
                "tampered {}: `{}` SHA-256 mismatch (expected {}, got {})",
                label, raw_path, expected_hash, actual_hash
            ),
            file,
            span,
        ));
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn verify_attestation(
    attest_path: &Path,
    signing_key: Option<(&str, &[u8])>,
    allow_absolute_paths: bool,
) -> Result<VerifyReport, Vec<Diagnostic>> {
    let file_label = attest_path.to_string_lossy().to_string();
    let raw = read_file_bounded_utf8(
        attest_path,
        MAX_JSON_FILE_BYTES,
        "attestation",
        ERR_ATTEST,
    )
    .map_err(|d| vec![d])?;

    let (root_val, root_span) =
        parse_json(&file_label, &raw, ERR_ATTEST).map_err(|d| vec![d])?;
    let root_obj = match root_val {
        JsonVal::Object(m) => m,
        _ => {
            return Err(vec![Diagnostic::error(
                ERR_ATTEST,
                "attestation root must be a JSON object",
                &file_label,
                root_span,
            )]);
        }
    };

    let (ver_val, ver_span) =
        get_obj_field(&root_obj, "attestationVersion", &file_label, root_span)
            .map_err(|d| vec![d])?;
    match ver_val {
        JsonVal::Number(n) if *n == ATTESTATION_VERSION as f64 => {}
        _ => {
            return Err(vec![Diagnostic::error(
                ERR_ATTEST,
                "unsupported or invalid `attestationVersion` (expected 1)",
                &file_label,
                *ver_span,
            )]);
        }
    }

    let (comp_val, comp_span) =
        get_obj_field(&root_obj, "compilerVersion", &file_label, root_span)
            .map_err(|d| vec![d])?;
    let _compiler_ver =
        expect_str(comp_val, *comp_span, "compilerVersion", &file_label).map_err(|d| vec![d])?;

    let (artifacts_val, artifacts_span) =
        get_obj_field(&root_obj, "artifacts", &file_label, root_span).map_err(|d| vec![d])?;
    let artifacts_obj = match artifacts_val {
        JsonVal::Object(m) => m,
        _ => {
            return Err(vec![Diagnostic::error(
                ERR_ATTEST,
                "`artifacts` must be a JSON object",
                &file_label,
                *artifacts_span,
            )]);
        }
    };

    let (proofs_val, proofs_span) =
        get_obj_field(&root_obj, "proofs", &file_label, root_span).map_err(|d| vec![d])?;
    let proofs_obj = match proofs_val {
        JsonVal::Object(m) => m,
        _ => {
            return Err(vec![Diagnostic::error(
                ERR_ATTEST,
                "`proofs` must be a JSON object",
                &file_label,
                *proofs_span,
            )]);
        }
    };
    let agent_count = match proofs_obj.get("agents") {
        Some((JsonVal::Array(arr), _)) => arr.len(),
        _ => {
            return Err(vec![Diagnostic::error(
                ERR_ATTEST,
                "`proofs.agents` must be an array",
                &file_label,
                *proofs_span,
            )]);
        }
    };

    let (integrity_val, integrity_span) =
        get_obj_field(&root_obj, "integrity", &file_label, root_span).map_err(|d| vec![d])?;
    let integrity_obj = match integrity_val {
        JsonVal::Object(m) => m,
        _ => {
            return Err(vec![Diagnostic::error(
                ERR_ATTEST,
                "`integrity` must be a JSON object",
                &file_label,
                *integrity_span,
            )]);
        }
    };

    // Recompute canonical payload digest
    let payload_val = JsonVal::obj(vec![
        ("attestationVersion", ver_val.clone()),
        ("compilerVersion", comp_val.clone()),
        ("artifacts", artifacts_val.clone()),
        ("proofs", proofs_val.clone()),
    ]);
    let canonical_payload = canonical_json(&payload_val);
    let actual_payload_sha = sha256_hex(canonical_payload.as_bytes());

    let (rec_payload_val, rec_payload_span) =
        get_obj_field(integrity_obj, "payloadSha256", &file_label, *integrity_span)
            .map_err(|d| vec![d])?;
    let rec_payload_sha = expect_str(
        rec_payload_val,
        *rec_payload_span,
        "integrity.payloadSha256",
        &file_label,
    )
    .map_err(|d| vec![d])?;

    if !constant_time_eq_bytes(actual_payload_sha.as_bytes(), rec_payload_sha.as_bytes()) {
        return Err(vec![Diagnostic::error(
            ERR_ATTEST,
            format!(
                "attestation payload tampered: `payloadSha256` mismatch (expected {}, got {})",
                rec_payload_sha, actual_payload_sha
            ),
            &file_label,
            *rec_payload_span,
        )]);
    }

    // Verify signature mode & HMAC
    let (signed_val, signed_span) =
        get_obj_field(integrity_obj, "signed", &file_label, *integrity_span)
            .map_err(|d| vec![d])?;
    let is_signed = match signed_val {
        JsonVal::Bool(b) => *b,
        _ => {
            return Err(vec![Diagnostic::error(
                ERR_ATTEST,
                "`integrity.signed` must be a boolean",
                &file_label,
                *signed_span,
            )]);
        }
    };

    let (mode_val, mode_span) =
        get_obj_field(integrity_obj, "signatureMode", &file_label, *integrity_span)
            .map_err(|d| vec![d])?;
    let signature_mode = expect_str(
        mode_val,
        *mode_span,
        "integrity.signatureMode",
        &file_label,
    )
    .map_err(|d| vec![d])?
    .to_string();

    if is_signed {
        if signature_mode != "hmac-sha256-symmetric" {
            return Err(vec![Diagnostic::error(
                ERR_ATTEST,
                format!("unsupported `signatureMode`: `{}`", signature_mode),
                &file_label,
                *mode_span,
            )]);
        }
        let (alg_val, alg_span) =
            get_obj_field(integrity_obj, "algorithm", &file_label, *integrity_span)
                .map_err(|d| vec![d])?;
        let alg = expect_str(alg_val, *alg_span, "integrity.algorithm", &file_label)
            .map_err(|d| vec![d])?;
        if alg != "HMAC-SHA256" {
            return Err(vec![Diagnostic::error(
                ERR_ATTEST,
                format!("unsupported `algorithm`: `{}`", alg),
                &file_label,
                *alg_span,
            )]);
        }

        let (sig_val, sig_span) =
            get_obj_field(integrity_obj, "signature", &file_label, *integrity_span)
                .map_err(|d| vec![d])?;
        let recorded_sig = expect_str(sig_val, *sig_span, "integrity.signature", &file_label)
            .map_err(|d| vec![d])?;

        let (_, key_bytes) = signing_key.ok_or_else(|| {
            vec![Diagnostic::error(
                ERR_ATTEST,
                "attestation is HMAC-signed; pass `--signing-key <ENV_VAR>` to verify signature",
                &file_label,
                *signed_span,
            )]
        })?;

        let expected_sig = hmac_sha256_hex(key_bytes, canonical_payload.as_bytes());
        if !constant_time_eq_bytes(expected_sig.as_bytes(), recorded_sig.as_bytes()) {
            return Err(vec![Diagnostic::error(
                ERR_ATTEST,
                "attestation HMAC-SHA256 signature verification failed",
                &file_label,
                *sig_span,
            )]);
        }
    } else if signing_key.is_some() {
        return Err(vec![Diagnostic::error(
            ERR_ATTEST,
            "attestation is unsigned (`signed: false`) while `--signing-key` verification was requested",
            &file_label,
            *signed_span,
        )]);
    }

    // Verify all artifact hashes on disk relative to attest_path's parent directory
    let base_dir = attest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let required_artifacts = [
        ("sourcePath", "sourceSha256", "source file", true),
        ("typescriptPath", "compiledTsSha256", "compiled TypeScript", false),
        ("manifestPath", "manifestSha256", "A2A manifest", false),
    ];

    let mut verified_artifacts = 0usize;
    let mut verified_source_sha256 = String::new();
    for (path_key, hash_key, label, allow_parent_escape) in required_artifacts {
        let (p_val, p_span) = get_obj_field(artifacts_obj, path_key, &file_label, *artifacts_span)
            .map_err(|d| vec![d])?;
        let p_str = expect_str(p_val, *p_span, path_key, &file_label).map_err(|d| vec![d])?;

        let (h_val, h_span) = get_obj_field(artifacts_obj, hash_key, &file_label, *artifacts_span)
            .map_err(|d| vec![d])?;
        let h_str = expect_str(h_val, *h_span, hash_key, &file_label).map_err(|d| vec![d])?;

        verify_artifact_hash(
            base_dir,
            p_str,
            h_str,
            label,
            allow_absolute_paths,
            allow_parent_escape,
            &file_label,
            *p_span,
        )
        .map_err(|d| vec![d])?;
        if hash_key == "sourceSha256" {
            verified_source_sha256 = h_str.to_string();
        }
        verified_artifacts += 1;
    }

    if let (Some((lp_val, lp_span)), Some((lh_val, lh_span))) = (
        artifacts_obj.get("lockfilePath"),
        artifacts_obj.get("lockfileSha256"),
    ) {
        match (lp_val, lh_val) {
            (JsonVal::Null, JsonVal::Null) => {}
            (JsonVal::String(lp), JsonVal::String(lh)) => {
                verify_artifact_hash(
                    base_dir,
                    lp,
                    lh,
                    "MCP lockfile",
                    allow_absolute_paths,
                    true,
                    &file_label,
                    *lp_span,
                )
                .map_err(|d| vec![d])?;
                verified_artifacts += 1;
            }
            _ => {
                return Err(vec![Diagnostic::error(
                    ERR_ATTEST,
                    "`lockfilePath` and `lockfileSha256` must both be strings or both be null",
                    &file_label,
                    *lh_span,
                )]);
            }
        }
    }

    Ok(VerifyReport {
        payload_sha256: actual_payload_sha,
        source_sha256: verified_source_sha256,
        signed: is_signed,
        signature_mode,
        verified_artifacts,
        agent_count,
    })
}

/// Verifies an attestation bundle's structural integrity, canonical `payloadSha256`,
/// and on-disk artifact hashes strictly to extract a trusted `sourceSha256` for
/// cross-checking a `.rktrace` policy pin (without requiring the attestation itself
/// to share the `.rktrace` HMAC key). Any error is normalized to `ERR_REPLAY` (`E007`).
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_attestation_for_trace(
    attest_path: &Path,
    allow_absolute_paths: bool,
) -> Result<String, Vec<Diagnostic>> {
    let file_label = attest_path.to_string_lossy().to_string();
    let map_err_e007 = |errs: Vec<Diagnostic>| -> Vec<Diagnostic> {
        errs.into_iter()
            .map(|mut d| {
                d.code = crate::diagnostics::ERR_REPLAY.to_string();
                d
            })
            .collect()
    };
    let raw = read_file_bounded_utf8(
        attest_path,
        MAX_JSON_FILE_BYTES,
        "attestation",
        crate::diagnostics::ERR_REPLAY,
    )
    .map_err(|d| vec![d])?;

    let (root_val, root_span) =
        parse_json(&file_label, &raw, crate::diagnostics::ERR_REPLAY).map_err(|d| vec![d])?;
    let root_obj = match root_val {
        JsonVal::Object(m) => m,
        _ => {
            return Err(vec![Diagnostic::error(
                crate::diagnostics::ERR_REPLAY,
                "attestation root must be a JSON object",
                &file_label,
                root_span,
            )]);
        }
    };

    let (ver_val, ver_span) =
        get_obj_field(&root_obj, "attestationVersion", &file_label, root_span)
            .map_err(|d| map_err_e007(vec![d]))?;
    match ver_val {
        JsonVal::Number(n) if *n == ATTESTATION_VERSION as f64 => {}
        _ => {
            return Err(vec![Diagnostic::error(
                crate::diagnostics::ERR_REPLAY,
                "unsupported or invalid `attestationVersion` (expected 1)",
                &file_label,
                *ver_span,
            )]);
        }
    }

    let (comp_val, comp_span) =
        get_obj_field(&root_obj, "compilerVersion", &file_label, root_span)
            .map_err(|d| map_err_e007(vec![d]))?;
    let _ = expect_str(comp_val, *comp_span, "compilerVersion", &file_label)
        .map_err(|d| map_err_e007(vec![d]))?;

    let (artifacts_val, artifacts_span) =
        get_obj_field(&root_obj, "artifacts", &file_label, root_span)
            .map_err(|d| map_err_e007(vec![d]))?;
    let artifacts_obj = match artifacts_val {
        JsonVal::Object(m) => m,
        _ => {
            return Err(vec![Diagnostic::error(
                crate::diagnostics::ERR_REPLAY,
                "`artifacts` must be a JSON object",
                &file_label,
                *artifacts_span,
            )]);
        }
    };

    let (proofs_val, _) = get_obj_field(&root_obj, "proofs", &file_label, root_span)
        .map_err(|d| map_err_e007(vec![d]))?;
    let (integrity_val, integrity_span) =
        get_obj_field(&root_obj, "integrity", &file_label, root_span)
            .map_err(|d| map_err_e007(vec![d]))?;
    let integrity_obj = match integrity_val {
        JsonVal::Object(m) => m,
        _ => {
            return Err(vec![Diagnostic::error(
                crate::diagnostics::ERR_REPLAY,
                "`integrity` must be a JSON object",
                &file_label,
                *integrity_span,
            )]);
        }
    };

    let payload_val = JsonVal::obj(vec![
        ("attestationVersion", ver_val.clone()),
        ("compilerVersion", comp_val.clone()),
        ("artifacts", artifacts_val.clone()),
        ("proofs", proofs_val.clone()),
    ]);
    let canonical_payload = canonical_json(&payload_val);
    let actual_payload_sha = sha256_hex(canonical_payload.as_bytes());
    let (rec_payload_val, rec_payload_span) =
        get_obj_field(integrity_obj, "payloadSha256", &file_label, *integrity_span)
            .map_err(|d| map_err_e007(vec![d]))?;
    let rec_payload_sha = expect_str(
        rec_payload_val,
        *rec_payload_span,
        "integrity.payloadSha256",
        &file_label,
    )
    .map_err(|d| map_err_e007(vec![d]))?;
    if !constant_time_eq_bytes(actual_payload_sha.as_bytes(), rec_payload_sha.as_bytes()) {
        return Err(vec![Diagnostic::error(
            crate::diagnostics::ERR_REPLAY,
            format!(
                "attestation payload tampered: `payloadSha256` mismatch (expected {}, got {})",
                rec_payload_sha, actual_payload_sha
            ),
            &file_label,
            *rec_payload_span,
        )]);
    }

    let base_dir = attest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let required_artifacts = [
        ("sourcePath", "sourceSha256", "source file", true),
        ("typescriptPath", "compiledTsSha256", "compiled TypeScript", false),
        ("manifestPath", "manifestSha256", "A2A manifest", false),
    ];
    let mut source_sha = String::new();
    for (path_key, hash_key, label, allow_parent_escape) in required_artifacts {
        let (p_val, p_span) = get_obj_field(artifacts_obj, path_key, &file_label, *artifacts_span)
            .map_err(|d| map_err_e007(vec![d]))?;
        let p_str = expect_str(p_val, *p_span, path_key, &file_label)
            .map_err(|d| map_err_e007(vec![d]))?;
        let (h_val, h_span) = get_obj_field(artifacts_obj, hash_key, &file_label, *artifacts_span)
            .map_err(|d| map_err_e007(vec![d]))?;
        let h_str = expect_str(h_val, *h_span, hash_key, &file_label)
            .map_err(|d| map_err_e007(vec![d]))?;

        verify_artifact_hash(
            base_dir,
            p_str,
            h_str,
            label,
            allow_absolute_paths,
            allow_parent_escape,
            &file_label,
            *p_span,
        )
        .map_err(|d| map_err_e007(vec![d]))?;
        if hash_key == "sourceSha256" {
            if h_str.len() != 64 || !h_str.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(vec![Diagnostic::error(
                    crate::diagnostics::ERR_REPLAY,
                    "attestation `artifacts.sourceSha256` must be a 64-character lowercase hex string",
                    &file_label,
                    *h_span,
                )]);
            }
            source_sha = h_str.to_string();
        }
    }

    Ok(source_sha)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_posix_paths_and_handles_cross_drive_safely() {
        let cwd = Path::new("/workspace");
        let (rel1, p1) = normalize_rel_posix_path_with_cwd(
            Path::new("/workspace/out"),
            Path::new("/workspace/tests/valid/support_agent.rk"),
            Some(cwd),
        );
        assert!(p1);
        assert_eq!(rel1, "../tests/valid/support_agent.rk");

        #[cfg(windows)]
        {
            let (rel2, p2) = normalize_rel_posix_path_with_cwd(
                Path::new("C:\\repo\\out"),
                Path::new("C:\\repo\\out\\agent.ts"),
                None,
            );
            assert!(p2);
            assert_eq!(rel2, "agent.ts");

            // Cross-drive must not panic and must report is_portable = false
            let (rel_cross, p_cross) = normalize_rel_posix_path_with_cwd(
                Path::new("C:\\repo\\out"),
                Path::new("D:\\external\\agent.rk"),
                None,
            );
            assert!(!p_cross);
            assert_eq!(rel_cross, "D:/external/agent.rk");
            assert!(is_absolute_or_drive_path(&rel_cross));
        }

        #[cfg(not(windows))]
        {
            let (rel2, p2) = normalize_rel_posix_path_with_cwd(
                Path::new("/repo/out"),
                Path::new("/repo/out/agent.ts"),
                None,
            );
            assert!(p2);
            assert_eq!(rel2, "agent.ts");

            // Mismatched root (relative base vs absolute target without cwd) must not panic
            // and must report is_portable = false.
            let (rel_mismatch, p_mismatch) = normalize_rel_posix_path_with_cwd(
                Path::new("repo/out"),
                Path::new("/external/agent.rk"),
                None,
            );
            assert!(!p_mismatch);
            assert_eq!(rel_mismatch, "/external/agent.rk");
            assert!(is_absolute_or_drive_path(&rel_mismatch));
        }

        assert!(is_absolute_or_drive_path("D:/external/agent.rk"));
        assert!(!is_absolute_or_drive_path("../tests/valid/support_agent.rk"));
        assert!(is_absolute_or_drive_path("/etc/passwd"));
    }
}
