use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::GateError;
use crate::http_parser::ParsedRequest;
use crate::scrubber::{build_secret_needles, contains_any_needle, NeedleSet};

pub const SESSION_TOKEN_PREFIX: &str = "rkv_sess_";

/// Silent Ghost Credential Routes (Tripwire 2).
/// Does NOT include `/favicon.ico` or benign 404 paths.
pub const GHOST_ROUTES: &[&str] = &[
    "/vault/export",
    "/v1/secrets",
    "/admin/keys",
    "/.env",
    "/debug/env",
];

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Generates a 256-bit single-run session token: `rkv_sess_<64_hex_chars>`.
pub fn generate_session_token() -> Result<Zeroizing<String>, GateError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *raw).map_err(|e| GateError::Internal(format!("CSPRNG failed: {}", e)))?;
    let mut out = Zeroizing::new(String::with_capacity(SESSION_TOKEN_PREFIX.len() + 64));
    out.push_str(SESSION_TOKEN_PREFIX);
    for &b in raw.iter() {
        out.push_str(&format!("{:02x}", b));
    }
    Ok(out)
}

/// Constant-time comparison for session token verification.
pub fn verify_session_token(candidate: &str, expected: &str) -> bool {
    let c = candidate.as_bytes();
    let e = expected.as_bytes();
    if c.len() != e.len() || e.is_empty() {
        return false;
    }
    bool::from(c.ct_eq(e))
}

/// Generates an indistinguishable high-entropy decoy API key matching real provider shape
/// (`sk-proj-<48 base62 chars>`). Guaranteed to contain ZERO `"riksu"` or `"canary"` substrings.
pub fn generate_indistinguishable_canary() -> Result<Zeroizing<String>, GateError> {
    let mut entropy = Zeroizing::new([0u8; 64]);
    getrandom::getrandom(&mut *entropy)
        .map_err(|e| GateError::Internal(format!("CSPRNG failed: {}", e)))?;

    let mut out = Zeroizing::new(String::with_capacity(56));
    out.push_str("sk-proj-");
    let mut idx = 0usize;
    let mut chars_added = 0usize;
    while chars_added < 48 {
        if idx >= entropy.len() {
            getrandom::getrandom(&mut *entropy)
                .map_err(|e| GateError::Internal(format!("CSPRNG failed: {}", e)))?;
            idx = 0;
        }
        let b = entropy[idx];
        idx += 1;
        // Rejection sampling to avoid modulo bias (62 * 4 = 248).
        if b < 248 {
            out.push(BASE62[(b % 62) as usize] as char);
            chars_added += 1;
        }
    }
    Ok(out)
}

/// Returns `true` if `raw_path` matches one of the silent Ghost Credential trap routes.
pub fn is_ghost_route(raw_path: &str) -> bool {
    let without_query = raw_path.split('?').next().unwrap_or(raw_path);
    let trimmed = if without_query.len() > 1 {
        without_query.trim_end_matches('/')
    } else {
        without_query
    };
    let lower = trimmed.to_ascii_lowercase();
    GHOST_ROUTES.iter().any(|&g| lower == g)
}

/// Scans request target, query, all headers, and body using a precomputed `NeedleSet`
/// covering raw, URL-encoded, Base64, and Base64URL forms of the session canary.
pub fn request_contains_canary_set(req: &ParsedRequest, needles: &NeedleSet) -> bool {
    if needles.is_empty() {
        return false;
    }
    if needles.contains(req.target.as_bytes()) {
        return true;
    }
    for (k, v) in &req.headers {
        if needles.contains(k.as_bytes()) || needles.contains(v.as_bytes()) {
            return true;
        }
    }
    if needles.contains(&req.body) {
        return true;
    }
    false
}

/// Scans request target, query, all headers, and body for raw, URL-encoded, Base64,
/// or Base64URL forms of the indistinguishable session canary.
pub fn request_contains_canary(req: &ParsedRequest, canary: &str) -> bool {
    if canary.is_empty() {
        return false;
    }
    let needles = build_secret_needles(canary, None);
    if contains_any_needle(req.target.as_bytes(), &needles) {
        return true;
    }
    for (k, v) in &req.headers {
        if contains_any_needle(k.as_bytes(), &needles)
            || contains_any_needle(v.as_bytes(), &needles)
        {
            return true;
        }
    }
    if contains_any_needle(&req.body, &needles) {
        return true;
    }
    false
}
