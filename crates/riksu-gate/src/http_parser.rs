use std::fmt;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{timeout_at, Instant};
use url::Url;
use zeroize::Zeroize;

use crate::error::GateError;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HEADER_COUNT: usize = 64;
pub const DEFAULT_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

#[derive(Clone)]
pub struct ParsedRequest {
    pub method: String,
    pub target: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl fmt::Debug for ParsedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("ParsedRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("has_query", &self.query.is_some())
            .field("headers", &header_names)
            .field("header_values", &"[REDACTED]")
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Drop for ParsedRequest {
    fn drop(&mut self) {
        self.body.zeroize();
        for (_, v) in &mut self.headers {
            v.zeroize();
        }
    }
}

impl ParsedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone)]
pub struct ParsedResponseHead {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub is_chunked: bool,
    pub content_length: Option<usize>,
    pub is_sse: bool,
    pub leftover: Vec<u8>,
}

impl fmt::Debug for ParsedResponseHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("ParsedResponseHead")
            .field("status", &self.status)
            .field("reason", &self.reason)
            .field("headers", &header_names)
            .field("header_values", &"[REDACTED]")
            .field("is_chunked", &self.is_chunked)
            .field("content_length", &self.content_length)
            .field("is_sse", &self.is_sse)
            .field("leftover_len", &self.leftover.len())
            .finish()
    }
}

impl Drop for ParsedResponseHead {
    fn drop(&mut self) {
        self.leftover.zeroize();
        for (_, v) in &mut self.headers {
            v.zeroize();
        }
    }
}

/// Reads and strictly parses an incoming HTTP/1.1 request using `httparse`.
/// Enforces:
/// - `MAX_HEADER_BYTES` (16 KiB) and `MAX_HEADER_COUNT` (64)
/// - `max_body_bytes` (default 10 MiB)
/// - Rejects `Origin` header (`403`, blocks browser DNS rebinding)
/// - Requires exactly ONE `Host` header pointing to loopback (`400`/`403`)
/// - Rejects duplicate `Host`, `Authorization`, `Content-Length`, `Transfer-Encoding` (`400`)
/// - Rejects `Transfer-Encoding` + `Content-Length` smuggling combinations (`400`)
/// - Rejects CR/LF/NUL inside header names/values (`400`)
pub async fn read_http_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_body_bytes: usize,
    read_timeout: Duration,
) -> Result<Option<ParsedRequest>, GateError> {
    let deadline = Instant::now() + read_timeout;
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let mut scan_from = 0usize;

    let header_end = loop {
        if let Some(pos) = find_header_end_from(&buf, scan_from) {
            break pos;
        }
        scan_from = buf.len().saturating_sub(3);
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(GateError::BadRequest {
                status: 431,
                code: "HEADERS_TOO_LARGE",
                message: "request headers exceed 16 KiB limit".to_string(),
            });
        }
        let n = timeout_at(deadline, reader.read(&mut tmp))
            .await
            .map_err(|_| GateError::Timeout("timed out reading request headers".to_string()))?
            .map_err(|e| GateError::Io(format!("read error: {}", e)))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(GateError::BadRequest {
                status: 400,
                code: "TRUNCATED_REQUEST",
                message: "connection closed before HTTP headers completed".to_string(),
            });
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > MAX_HEADER_BYTES && find_header_end_from(&buf, scan_from).is_none() {
            return Err(GateError::BadRequest {
                status: 431,
                code: "HEADERS_TOO_LARGE",
                message: "request headers exceed 16 KiB limit".to_string(),
            });
        }
    };

    if header_end > MAX_HEADER_BYTES {
        return Err(GateError::BadRequest {
            status: 431,
            code: "HEADERS_TOO_LARGE",
            message: "request headers exceed 16 KiB limit".to_string(),
        });
    }

    validate_header_block_bytes(&buf[..header_end])?;

    let (method, target, headers, parsed_len) = {
        let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
        let mut req = httparse::Request::new(&mut raw_headers);
        let status = req.parse(&buf[..header_end]).map_err(|e| GateError::BadRequest {
            status: 400,
            code: "MALFORMED_HTTP",
            message: format!("malformed HTTP request: {}", e),
        })?;
        let parsed_len = match status {
            httparse::Status::Complete(n) => n,
            httparse::Status::Partial => {
                return Err(GateError::BadRequest {
                    status: 400,
                    code: "MALFORMED_HTTP",
                    message: "incomplete HTTP request headers".to_string(),
                });
            }
        };
        let method = req
            .method
            .ok_or_else(|| GateError::BadRequest {
                status: 400,
                code: "MALFORMED_HTTP",
                message: "missing HTTP method".to_string(),
            })?
            .to_ascii_uppercase();
        let target = req
            .path
            .ok_or_else(|| GateError::BadRequest {
                status: 400,
                code: "MALFORMED_HTTP",
                message: "missing HTTP request target".to_string(),
            })?
            .to_string();

        let mut hdrs = Vec::with_capacity(req.headers.len());
        for h in req.headers.iter() {
            let name = h.name.to_string();
            let val_bytes = h.value;
            if val_bytes.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(GateError::BadRequest {
                    status: 400,
                    code: "HEADER_INJECTION",
                    message: "header value contains forbidden CR/LF/NUL byte".to_string(),
                });
            }
            let val = std::str::from_utf8(val_bytes)
                .map_err(|_| GateError::BadRequest {
                    status: 400,
                    code: "INVALID_HEADER_ENCODING",
                    message: "header value must be valid UTF-8".to_string(),
                })?
                .trim()
                .to_string();
            hdrs.push((name, val));
        }
        (method, target, hdrs, parsed_len)
    };

    // Strict security & anti-smuggling header checks.
    let mut host_count = 0usize;
    let mut auth_count = 0usize;
    let mut cl_count = 0usize;
    let mut te_count = 0usize;
    let mut content_length: Option<usize> = None;
    let mut has_chunked = false;

    for (name, val) in &headers {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "origin" => {
                return Err(GateError::Forbidden {
                    code: "ORIGIN_REJECTED",
                    message: "requests containing an Origin header are rejected to prevent DNS rebinding".to_string(),
                });
            }
            "host" => {
                host_count += 1;
                if host_count > 1 {
                    return Err(GateError::BadRequest {
                        status: 400,
                        code: "DUPLICATE_HOST",
                        message: "duplicate Host header rejected".to_string(),
                    });
                }
                validate_loopback_host_header(val)?;
            }
            "authorization" => {
                auth_count += 1;
                if auth_count > 1 {
                    return Err(GateError::BadRequest {
                        status: 400,
                        code: "DUPLICATE_AUTHORIZATION",
                        message: "duplicate Authorization header rejected".to_string(),
                    });
                }
            }
            "content-length" => {
                cl_count += 1;
                if cl_count > 1 || val.contains(',') {
                    return Err(GateError::BadRequest {
                        status: 400,
                        code: "DUPLICATE_CONTENT_LENGTH",
                        message: "multiple Content-Length headers rejected".to_string(),
                    });
                }
                let parsed = val.parse::<usize>().map_err(|_| GateError::BadRequest {
                    status: 400,
                    code: "INVALID_CONTENT_LENGTH",
                    message: "invalid Content-Length value".to_string(),
                })?;
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                te_count += 1;
                if te_count > 1 {
                    return Err(GateError::BadRequest {
                        status: 400,
                        code: "DUPLICATE_TRANSFER_ENCODING",
                        message: "duplicate Transfer-Encoding header rejected".to_string(),
                    });
                }
                if val.eq_ignore_ascii_case("chunked") {
                    has_chunked = true;
                } else {
                    return Err(GateError::BadRequest {
                        status: 400,
                        code: "UNSUPPORTED_TRANSFER_ENCODING",
                        message: "unsupported Transfer-Encoding value".to_string(),
                    });
                }
            }
            _ => {}
        }
    }

    if host_count == 0 {
        return Err(GateError::BadRequest {
            status: 400,
            code: "MISSING_HOST",
            message: "missing required Host header".to_string(),
        });
    }

    if te_count > 0 && cl_count > 0 {
        return Err(GateError::BadRequest {
            status: 400,
            code: "HTTP_SMUGGLING_DETECTED",
            message: "both Transfer-Encoding and Content-Length headers present (smuggling rejected)".to_string(),
        });
    }

    if let Some(cl) = content_length {
        if cl > max_body_bytes {
            return Err(GateError::BadRequest {
                status: 413,
                code: "BODY_TOO_LARGE",
                message: format!("request body exceeds limit of {} bytes", max_body_bytes),
            });
        }
    }

    // Split request target into path + optional query (raw, before validation).
    let (path, query) = split_target(&target);

    let mut body_buf = buf.split_off(parsed_len);
    let body = if has_chunked {
        read_chunked_body(reader, &mut body_buf, max_body_bytes, deadline).await?
    } else if let Some(cl) = content_length {
        read_fixed_body(reader, &mut body_buf, cl, deadline).await?
    } else {
        Vec::new()
    };

    Ok(Some(ParsedRequest {
        method,
        target,
        path,
        query,
        headers,
        body,
    }))
}

fn find_header_end_from(buf: &[u8], start: usize) -> Option<usize> {
    if buf.len() < 4 || start >= buf.len() {
        return None;
    }
    buf[start..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| start + i + 4)
}

/// Strictly rejects NUL, bare CR (not followed by LF), and bare LF (not preceded by CR)
/// inside the raw HTTP header block before `httparse` inspects it.
fn validate_header_block_bytes(bytes: &[u8]) -> Result<(), GateError> {
    for (i, &b) in bytes.iter().enumerate() {
        if b == 0 {
            return Err(GateError::BadRequest {
                status: 400,
                code: "HEADER_INJECTION",
                message: "HTTP header block contains forbidden NUL byte".to_string(),
            });
        }
        if b == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
            return Err(GateError::BadRequest {
                status: 400,
                code: "BARE_CR_LF_REJECTED",
                message: "HTTP header block contains bare CR byte".to_string(),
            });
        }
        if b == b'\n' && (i == 0 || bytes[i - 1] != b'\r') {
            return Err(GateError::BadRequest {
                status: 400,
                code: "BARE_CR_LF_REJECTED",
                message: "HTTP header block contains bare LF byte".to_string(),
            });
        }
    }
    Ok(())
}

fn split_target(target: &str) -> (String, Option<String>) {
    if let Some((p, q)) = target.split_once('?') {
        (p.to_string(), Some(q.to_string()))
    } else {
        (target.to_string(), None)
    }
}

fn validate_loopback_host_header(val: &str) -> Result<(), GateError> {
    if val.is_empty()
        || val.contains('@')
        || val.contains('/')
        || val.contains('\\')
        || val.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(GateError::BadRequest {
            status: 400,
            code: "INVALID_HOST",
            message: "invalid Host header".to_string(),
        });
    }
    let host_only = if let Some(rest) = val.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(GateError::BadRequest {
                status: 400,
                code: "INVALID_HOST",
                message: "malformed IPv6 Host header".to_string(),
            });
        };
        let inner = &rest[..close];
        let after = &rest[close + 1..];
        if !after.is_empty() {
            let port_ok = after
                .strip_prefix(':')
                .map(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .unwrap_or(false);
            if !port_ok {
                return Err(GateError::BadRequest {
                    status: 400,
                    code: "INVALID_HOST",
                    message: "invalid port in Host header".to_string(),
                });
            }
        }
        inner.to_ascii_lowercase()
    } else {
        match val.split_once(':') {
            Some((h, p)) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(GateError::BadRequest {
                        status: 400,
                        code: "INVALID_HOST",
                        message: "invalid port in Host header".to_string(),
                    });
                }
                h.to_ascii_lowercase()
            }
            None => val.to_ascii_lowercase(),
        }
    };

    if host_only != "127.0.0.1" && host_only != "localhost" && host_only != "::1" {
        return Err(GateError::Forbidden {
            code: "INVALID_HOST",
            message: "Host header must refer to loopback (127.0.0.1, localhost, or [::1])".to_string(),
        });
    }
    Ok(())
}

async fn read_fixed_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
    content_length: usize,
    deadline: Instant,
) -> Result<Vec<u8>, GateError> {
    if content_length == 0 {
        return Ok(Vec::new());
    }
    let mut body = Vec::with_capacity(content_length.min(64 * 1024));
    let take = leftover.len().min(content_length);
    body.extend_from_slice(&leftover[..take]);
    leftover.drain(..take);

    let mut tmp = [0u8; 8192];
    while body.len() < content_length {
        let remain = content_length - body.len();
        let to_read = remain.min(tmp.len());
        let n = timeout_at(deadline, reader.read(&mut tmp[..to_read]))
            .await
            .map_err(|_| GateError::Timeout("timed out reading request body".to_string()))?
            .map_err(|e| GateError::Io(format!("body read error: {}", e)))?;
        if n == 0 {
            return Err(GateError::BadRequest {
                status: 400,
                code: "TRUNCATED_BODY",
                message: "connection closed before Content-Length bytes received".to_string(),
            });
        }
        body.extend_from_slice(&tmp[..n]);
    }
    Ok(body)
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, GateError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 256 {
                return Err(GateError::BadRequest {
                    status: 400,
                    code: "MALFORMED_CHUNK",
                    message: "chunk size line too long".to_string(),
                });
            }
            let n = timeout_at(deadline, reader.read(&mut tmp))
                .await
                .map_err(|_| GateError::Timeout("timed out reading chunk size".to_string()))?
                .map_err(|e| GateError::Io(e.to_string()))?;
            if n == 0 {
                return Err(GateError::BadRequest {
                    status: 400,
                    code: "TRUNCATED_CHUNK",
                    message: "unexpected EOF in chunked body".to_string(),
                });
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[..line_end]).map_err(|_| GateError::BadRequest {
            status: 400,
            code: "MALFORMED_CHUNK",
            message: "invalid UTF-8 in chunk size".to_string(),
        })?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty()
            || hex_part.len() > 16
            || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(GateError::BadRequest {
                status: 400,
                code: "MALFORMED_CHUNK",
                message: "invalid hex chunk size".to_string(),
            });
        }
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| GateError::BadRequest {
            status: 400,
            code: "MALFORMED_CHUNK",
            message: "invalid hex chunk size".to_string(),
        })?;
        buf.drain(..line_end + 2);

        if chunk_len == 0 {
            // Require terminating CRLF on final 0-length chunk.
            while buf.len() < 2 {
                let n = timeout_at(deadline, reader.read(&mut tmp))
                    .await
                    .map_err(|_| GateError::Timeout("timed out reading chunk trailer".to_string()))?
                    .map_err(|e| GateError::Io(e.to_string()))?;
                if n == 0 {
                    return Err(GateError::BadRequest {
                        status: 400,
                        code: "TRUNCATED_CHUNK",
                        message: "missing terminating CRLF after zero-length chunk".to_string(),
                    });
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            if &buf[..2] != b"\r\n" {
                return Err(GateError::BadRequest {
                    status: 400,
                    code: "MALFORMED_CHUNK",
                    message: "missing CRLF after zero-length chunk".to_string(),
                });
            }
            break;
        }

        if out.len().checked_add(chunk_len).map(|v| v > max_body_bytes).unwrap_or(true) {
            return Err(GateError::BadRequest {
                status: 413,
                code: "BODY_TOO_LARGE",
                message: format!("chunked body exceeds limit of {} bytes", max_body_bytes),
            });
        }

        while buf.len() < chunk_len + 2 {
            let n = timeout_at(deadline, reader.read(&mut tmp))
                .await
                .map_err(|_| GateError::Timeout("timed out reading chunk data".to_string()))?
                .map_err(|e| GateError::Io(e.to_string()))?;
            if n == 0 {
                return Err(GateError::BadRequest {
                    status: 400,
                    code: "TRUNCATED_CHUNK",
                    message: "unexpected EOF in chunk data".to_string(),
                });
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&buf[..chunk_len]);
        if &buf[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(GateError::BadRequest {
                status: 400,
                code: "MALFORMED_CHUNK",
                message: "missing CRLF after chunk payload".to_string(),
            });
        }
        buf.drain(..chunk_len + 2);
    }
    Ok(out)
}

fn contains_forbidden_traversal(lower: &str) -> bool {
    lower.contains("..")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || lower.contains("%252e")
        || lower.contains("%252f")
        || lower.contains("%255c")
        || lower.contains("%2500")
        || lower.contains("%2525")
        || lower.contains("%c0%af")
        || lower.contains("%c1%9c")
}

/// Strictly validates canonical upstream request paths before checking `allowed_path_prefixes`.
/// Rejects `..`, single/double/triple encoded `%2e`/`%2f`/`%5c`/`%00`/`%252*`, overlong UTF-8
/// slashes (`%c0%af`, `%c1%9c`), `\`, `\0`, `\r`, `\n`, space (`0x20`), `@`, `#`, and non-ASCII/control bytes.
pub fn validate_canonical_path(path: &str) -> Result<(), GateError> {
    if !path.starts_with('/') {
        return Err(GateError::BadRequest {
            status: 400,
            code: "INVALID_PATH",
            message: "upstream path must start with `/`".to_string(),
        });
    }
    if path.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\') {
        return Err(GateError::BadRequest {
            status: 400,
            code: "INVALID_PATH",
            message: "path contains non-ASCII, control, space, or backslash characters".to_string(),
        });
    }
    if path.contains('@') || path.contains('#') {
        return Err(GateError::BadRequest {
            status: 400,
            code: "INVALID_PATH",
            message: "path contains forbidden `@` or `#` character".to_string(),
        });
    }
    let lower = path.to_ascii_lowercase();
    if contains_forbidden_traversal(&lower) {
        return Err(GateError::Forbidden {
            code: "PATH_TRAVERSAL_BLOCKED",
            message: "path traversal or encoded delimiter sequence rejected".to_string(),
        });
    }
    Ok(())
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once_strict(input: &str) -> Result<String, GateError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'+' {
            out.push(b' ');
            i += 1;
        } else if b == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (from_hex_digit(bytes[i + 1]), from_hex_digit(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded == 0 {
                    return Err(GateError::BadRequest {
                        status: 400,
                        code: "INVALID_QUERY",
                        message: "query parameter contains encoded NUL byte".to_string(),
                    });
                }
                out.push(decoded);
                i += 3;
            } else {
                out.push(b);
                i += 1;
            }
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| GateError::BadRequest {
        status: 400,
        code: "INVALID_QUERY",
        message: "query parameter decoded to invalid UTF-8".to_string(),
    })
}

/// Strictly validates query strings against control/space/fragment/backslash/NUL injection
/// and blocks query-key override / HTTP Parameter Pollution attempts targeting `reserved_inject_key`.
pub fn validate_query_string(
    query: &str,
    reserved_inject_key: Option<&str>,
) -> Result<(), GateError> {
    if query.is_empty() {
        return Ok(());
    }
    if query
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'#' || b == b'\\')
    {
        return Err(GateError::BadRequest {
            status: 400,
            code: "INVALID_QUERY",
            message: "query string contains forbidden control, space, fragment, or backslash characters".to_string(),
        });
    }
    let lower = query.to_ascii_lowercase();
    if lower.contains("%00") || lower.contains("%2500") {
        return Err(GateError::BadRequest {
            status: 400,
            code: "INVALID_QUERY",
            message: "query string contains forbidden encoded NUL byte".to_string(),
        });
    }

    if let Some(reserved) = reserved_inject_key {
        let reserved = reserved.trim();
        if !reserved.is_empty() {
            for seg in query.split(|c| c == '&' || c == ';') {
                if seg.is_empty() {
                    continue;
                }
                let raw_key = seg.split('=').next().unwrap_or(seg);
                let mut cur = raw_key.to_string();
                if cur.trim().eq_ignore_ascii_case(reserved) {
                    return Err(GateError::Forbidden {
                        code: "QUERY_KEY_OVERRIDE_BLOCKED",
                        message: "query string attempts to override reserved credential parameter".to_string(),
                    });
                }
                for _ in 0..3 {
                    let next = percent_decode_once_strict(&cur)?;
                    if next.trim().eq_ignore_ascii_case(reserved) {
                        return Err(GateError::Forbidden {
                            code: "QUERY_KEY_OVERRIDE_BLOCKED",
                            message: "encoded query string attempts to override reserved credential parameter".to_string(),
                        });
                    }
                    if next == cur {
                        break;
                    }
                    cur = next;
                }
            }
        }
    }
    Ok(())
}

/// Validates an explicit upstream URL override (if supplied via `X-Riksu-Target-Url` or absolute target).
/// Rejects URL parser confusion (`@` userinfo), traversal sequences before `Url::parse` normalizes them,
/// non-http(s) schemes, and fragments.
pub fn parse_strict_target_url(raw_url: &str) -> Result<(String, String, u16, String, Option<String>), GateError> {
    if raw_url.bytes().any(|b| b <= 0x20 || b >= 0x7f) || raw_url.contains('\\') {
        return Err(GateError::BadRequest {
            status: 400,
            code: "INVALID_TARGET_URL",
            message: "target URL contains invalid characters".to_string(),
        });
    }
    let raw_lower = raw_url.to_ascii_lowercase();
    if contains_forbidden_traversal(&raw_lower) {
        return Err(GateError::Forbidden {
            code: "PATH_TRAVERSAL_BLOCKED",
            message: "target URL contains forbidden traversal or encoded delimiter sequence".to_string(),
        });
    }
    // Pre-check raw authority before `url::Url` parsing to catch parser differentials.
    if let Some(after_scheme) = raw_url
        .strip_prefix("https://")
        .or_else(|| raw_url.strip_prefix("http://"))
    {
        let auth_end = after_scheme
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(after_scheme.len());
        if after_scheme[..auth_end].contains('@') {
            return Err(GateError::Forbidden {
                code: "URL_CONFUSION_BLOCKED",
                message: "URLs containing userinfo (`@`) in authority are rejected".to_string(),
            });
        }
    }
    let parsed = Url::parse(raw_url).map_err(|e| GateError::BadRequest {
        status: 400,
        code: "INVALID_TARGET_URL",
        message: format!("invalid target URL: {}", e),
    })?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(GateError::Forbidden {
            code: "SCHEME_DENIED",
            message: format!("unsupported URL scheme `{}`", scheme),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GateError::Forbidden {
            code: "URL_CONFUSION_BLOCKED",
            message: "URLs containing userinfo credentials are rejected".to_string(),
        });
    }
    if parsed.fragment().is_some() {
        return Err(GateError::BadRequest {
            status: 400,
            code: "INVALID_TARGET_URL",
            message: "URL fragments are rejected".to_string(),
        });
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| GateError::BadRequest {
            status: 400,
            code: "INVALID_TARGET_URL",
            message: "target URL missing host".to_string(),
        })?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = parsed.port().unwrap_or(default_port);
    let path = parsed.path().to_string();
    validate_canonical_path(&path)?;
    let query = parsed.query().map(|q| q.to_string());
    if let Some(ref q) = query {
        validate_query_string(q, None)?;
    }
    Ok((scheme, host, port, path, query))
}

/// Strict outbound header allowlist:
/// Keeps ONLY `content-type`, `accept`, `user-agent`, and slot `extra_safe_headers`.
/// Strips `authorization`, `x-riksu-*`, `cookie`, `proxy-*`, `x-api-key`, `x-goog-api-key`,
/// `host`, `origin`, `content-length`, `transfer-encoding`, `connection`, etc.
pub fn filter_outbound_headers(
    incoming: &[(String, String)],
    extra_safe_headers: &[String],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in incoming {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("x-riksu-") || lower.starts_with("proxy-") {
            continue;
        }
        let base_allowed = matches!(lower.as_str(), "content-type" | "accept" | "user-agent");
        let extra_allowed = extra_safe_headers.iter().any(|h| h.eq_ignore_ascii_case(&lower));
        if base_allowed || extra_allowed {
            out.push((name.clone(), value.clone()));
        }
    }
    out
}

/// Parses an upstream HTTP/1.1 response head using `httparse`.
pub async fn read_http_response_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    read_timeout: Duration,
) -> Result<ParsedResponseHead, GateError> {
    let deadline = Instant::now() + read_timeout;
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let mut scan_from = 0usize;

    let header_end = loop {
        if let Some(pos) = find_header_end_from(&buf, scan_from) {
            break pos;
        }
        scan_from = buf.len().saturating_sub(3);
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(GateError::Upstream("upstream response headers exceed 16 KiB".to_string()));
        }
        let n = timeout_at(deadline, reader.read(&mut tmp))
            .await
            .map_err(|_| GateError::Timeout("timed out reading upstream response headers".to_string()))?
            .map_err(|e| GateError::Upstream(format!("upstream read failed: {}", e)))?;
        if n == 0 {
            return Err(GateError::Upstream("upstream closed connection before headers".to_string()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
    let mut resp = httparse::Response::new(&mut raw_headers);
    let parsed_len = match resp
        .parse(&buf[..header_end])
        .map_err(|e| GateError::Upstream(format!("malformed upstream HTTP response: {}", e)))?
    {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => {
            return Err(GateError::Upstream("incomplete upstream response headers".to_string()));
        }
    };

    let status = resp
        .code
        .ok_or_else(|| GateError::Upstream("missing upstream status code".to_string()))?;
    let reason = resp.reason.unwrap_or("OK").to_string();

    let mut headers = Vec::with_capacity(resp.headers.len());
    let mut is_chunked = false;
    let mut content_length = None;
    let mut is_sse = false;

    for h in resp.headers.iter() {
        let name = h.name.to_string();
        let val = std::str::from_utf8(h.value)
            .unwrap_or("")
            .trim()
            .to_string();
        let lower = name.to_ascii_lowercase();
        if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        } else if lower == "content-length" {
            content_length = val.parse::<usize>().ok();
        } else if lower == "content-type" && val.to_ascii_lowercase().contains("text/event-stream") {
            is_sse = true;
        }
        headers.push((name, val));
    }

    let leftover = buf.split_off(parsed_len);
    Ok(ParsedResponseHead {
        status,
        reason,
        headers,
        is_chunked,
        content_length,
        is_sse,
        leftover,
    })
}
