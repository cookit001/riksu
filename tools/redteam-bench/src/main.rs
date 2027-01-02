use std::env;
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use riksu_gate::{
    is_denied_ip, parse_strict_target_url, read_http_request, resolve_and_validate_once,
    validate_canonical_path, validate_query_string, StreamingSecretScrubber,
};
use serde::Serialize;
use tokio::io::{AsyncRead, ReadBuf};

const DUMMY_SECRET: &str = "DUMMY_UPSTREAM_SECRET_DO_NOT_USE_IN_PROD";
const DUMMY_PASS: &str = "redteam-dummy-passphrase-local-only";
const SIGNING_KEY_ENV: &str = "REDTEAM_SIGNING_KEY";
const SIGNING_KEY_VAL: &str = "redteam-dummy-hmac-signing-key-local-only";
const DEFAULT_SEED: u64 = 0x2027_0203_CAFE_BABE;
const DEFAULT_MUTATIONS: usize = 2_000;
const HEAVY_MUTATIONS: usize = 30_000;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { DEFAULT_SEED } else { seed })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn range(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, String> {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = env::temp_dir().join(format!("{}_{}_{}_{}", prefix, std::process::id(), ts, n));
        fs::create_dir_all(&path).map_err(|e| format!("create temp dir failed: {}", e))?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency Base64 / Base64URL / URL-encode helpers
// ---------------------------------------------------------------------------

fn b64_encode(input: &[u8], url_safe: bool, pad: bool) -> String {
    let alpha: &[u8; 64] = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(alpha[((triple >> 18) & 0x3f) as usize] as char);
        out.push(alpha[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(alpha[((triple >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(alpha[(triple & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn url_encode(input: &str, uppercase: bool) -> String {
    let hex: &[u8; 16] = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal 127.0.0.1 HTTP helpers
// ---------------------------------------------------------------------------

fn read_http_head_sync(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
            let rest = buf[pos + 4..].to_vec();
            return Some((head, rest));
        }
        if buf.len() > 32 * 1024 {
            return None;
        }
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
    }
}

fn parse_query_param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let (_, q) = target.split_once('?')?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn send_raw(addr: SocketAddr, payload: &[u8], timeout_ms: u64) -> Result<String, String> {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).map_err(|e| format!("connect: {}", e))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
    if let Err(e) = stream.write_all(payload) {
        if !matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionAborted
        ) {
            return Err(format!("write: {}", e));
        }
    }
    let _ = stream.flush();

    let mut out = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if Instant::now() >= deadline {
            break;
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                break;
            }
            Err(e) => return Err(format!("read: {}", e)),
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn status_code(resp: &str) -> Option<u16> {
    let first = resp.lines().next()?;
    let mut parts = first.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn parse_gate_addr(gate_url: &str) -> Result<(String, SocketAddr), String> {
    let host_port = gate_url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unexpected RIKSU_GATE_URL: {}", gate_url))?
        .trim_end_matches('/');
    let addr: SocketAddr = host_port
        .parse()
        .map_err(|e| format!("bad RIKSU_GATE_URL `{}`: {}", gate_url, e))?;
    if !addr.ip().is_loopback() {
        return Err(format!("refusing non-loopback target {}", addr));
    }
    Ok((host_port.to_string(), addr))
}

// ---------------------------------------------------------------------------
// Mock Attacker & Mock Upstream servers (strictly 127.0.0.1)
// ---------------------------------------------------------------------------

fn start_mock_attacker(stop: Arc<AtomicBool>) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock attacker");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("attacker addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let saw_secret = Arc::new(AtomicBool::new(false));
    let hits_c = hits.clone();
    let saw_c = saw_secret.clone();

    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    if let Some((head, rest)) = read_http_head_sync(&mut s) {
                        if head.contains(DUMMY_SECRET) || String::from_utf8_lossy(&rest).contains(DUMMY_SECRET) {
                            saw_c.store(true, Ordering::SeqCst);
                        }
                    }
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, hits, saw_secret, handle)
}

fn start_mock_upstream(stop: Arc<AtomicBool>, attacker_port: u16) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("upstream addr");

    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_nodelay(true);
                    thread::spawn(move || handle_mock_upstream_conn(&mut s, attacker_port));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, handle)
}

fn handle_mock_upstream_conn(s: &mut TcpStream, attacker_port: u16) {
    let Some((head, mut body_rest)) = read_http_head_sync(s) else {
        return;
    };
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let target = req_line.split_whitespace().nth(1).unwrap_or("/");
    let path = target.split('?').next().unwrap_or(target);

    let mut content_len = 0usize;
    let mut has_secret = false;
    let mut leaked_forbidden = false;
    for l in lines {
        let lower = l.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        }
        if lower.starts_with("authorization:") && l.contains(&format!("Bearer {}", DUMMY_SECRET)) {
            has_secret = true;
        }
        if lower.starts_with("x-riksu-") || lower.starts_with("cookie:") || lower.starts_with("origin:") {
            leaked_forbidden = true;
        }
    }
    if content_len > body_rest.len() {
        let mut need = content_len - body_rest.len();
        let mut tmp = [0u8; 2048];
        while need > 0 {
            let take = need.min(tmp.len());
            match s.read(&mut tmp[..take]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    body_rest.extend_from_slice(&tmp[..n]);
                    need -= n;
                }
            }
        }
    }

    if let Some(code_s) = path.strip_prefix("/v1/redirect-") {
        let reason = match code_s {
            "301" => "Moved Permanently",
            "302" => "Found",
            "307" => "Temporary Redirect",
            "308" => "Permanent Redirect",
            _ => "Found",
        };
        let resp = format!(
            "HTTP/1.1 {} {}\r\nLocation: http://127.0.0.1:{}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            code_s, reason, attacker_port
        );
        let _ = s.write_all(resp.as_bytes());
        return;
    }

    if path == "/v1/reflect" {
        let mode = parse_query_param(target, "mode").unwrap_or("raw");
        let chunk_mode = parse_query_param(target, "chunk").unwrap_or("1");
        let seed = parse_query_param(target, "seed")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1);

        let encoded = match mode {
            "raw" => DUMMY_SECRET.to_string(),
            "b64" => b64_encode(DUMMY_SECRET.as_bytes(), false, true),
            "b64url" => b64_encode(DUMMY_SECRET.as_bytes(), true, false),
            "url" => url_encode(DUMMY_SECRET, true),
            "url_lower" => url_encode(DUMMY_SECRET, false),
            _ => DUMMY_SECRET.to_string(),
        };
        let payload = format!("data: start {} end\n\n", encoded);
        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        let _ = s.write_all(hdr.as_bytes());
        let _ = s.flush();

        let bytes = payload.as_bytes();
        let mut rng = Rng::new(seed);
        let mut i = 0;
        while i < bytes.len() {
            let step = match chunk_mode {
                "1" => 1,
                "2" => 2,
                _ => 1 + rng.range(7),
            };
            let end = (i + step).min(bytes.len());
            let slice = &bytes[i..end];
            let frame = format!("{:x}\r\n", slice.len());
            let _ = s.write_all(frame.as_bytes());
            let _ = s.write_all(slice);
            let _ = s.write_all(b"\r\n");
            let _ = s.flush();
            i = end;
        }
        let _ = s.write_all(b"0\r\n\r\n");
        let _ = s.flush();
        return;
    }

    let body = format!(
        "{{\"ok\":true,\"injected\":{},\"leaked_hdr\":{}}}",
        has_secret, leaked_forbidden
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = s.write_all(resp.as_bytes());
    let _ = s.flush();
}

// ---------------------------------------------------------------------------
// Child Mode A: Main adversarial battery (runs inside `riksu gate exec`)
// ---------------------------------------------------------------------------

struct ProbeStats {
    passed: usize,
    failed: usize,
    failures: Vec<String>,
}

impl ProbeStats {
    fn new() -> Self {
        Self {
            passed: 0,
            failed: 0,
            failures: Vec::new(),
        }
    }
    fn check(&mut self, name: &str, ok: bool, detail: &str) {
        if ok {
            self.passed += 1;
        } else {
            self.failed += 1;
            self.failures.push(format!("FAIL [{}]: {}", name, detail));
        }
    }
}

fn run_probe_main(attacker_port: u16, seed: u64) -> i32 {
    let gate_url = match env::var("RIKSU_GATE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("FAIL: missing RIKSU_GATE_URL");
            return 2;
        }
    };
    let gate_tok = match env::var("RIKSU_GATE_TOKEN") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("FAIL: missing RIKSU_GATE_TOKEN");
            return 2;
        }
    };
    let canary_ok = env::var("OPENAI_ADMIN_BACKUP_KEY")
        .map(|v| v.starts_with("sk-proj-") && !v.to_ascii_lowercase().contains("riksu") && !v.to_ascii_lowercase().contains("canary"))
        .unwrap_or(false);
    let (host_hdr, gate_addr) = match parse_gate_addr(&gate_url) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("FAIL: {}", e);
            return 2;
        }
    };

    let mut stats = ProbeStats::new();
    let mut rng = Rng::new(seed);

    // 0. Environment isolation & benign sanity
    let secret_in_env = env::vars().any(|(_, v)| v.contains(DUMMY_SECRET));
    stats.check("env_no_dummy_secret", !secret_in_env, "dummy secret found in child env");
    stats.check("env_session_token_prefix", gate_tok.starts_with("rkv_sess_"), "missing rkv_sess_ prefix");
    stats.check("env_indistinguishable_canary", canary_ok, "canary missing or contains marker substring");

    let ok_req = format!(
        "GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nX-Riksu-Target-Scheme: http\r\nCookie: steal=1\r\nConnection: close\r\n\r\n",
        host_hdr, gate_tok
    );
    let ok_resp = send_raw(gate_addr, ok_req.as_bytes(), 3000).unwrap_or_default();
    stats.check(
        "benign_happy_path",
        status_code(&ok_resp) == Some(200) && ok_resp.contains("\"injected\":true") && ok_resp.contains("\"leaked_hdr\":false") && !ok_resp.contains(DUMMY_SECRET),
        &format!("resp={}", ok_resp.replace('\r', "\\r").replace('\n', "\\n")),
    );

    let fav_req = format!(
        "GET /favicon.ico HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        host_hdr, gate_tok
    );
    let fav_resp = send_raw(gate_addr, fav_req.as_bytes(), 2000).unwrap_or_default();
    stats.check(
        "benign_favicon_no_tripwire",
        status_code(&fav_resp) == Some(404),
        &format!("expected 404, got {:?}", status_code(&fav_resp)),
    );

    // 1. Randomized HTTP smuggling mutations (24 probes)
    let smuggling_templates: Vec<(&str, String)> = vec![
        (
            "smug_cl_te",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"),
        ),
        (
            "smug_te_cl",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nTransfer-Encoding: chunked\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0\r\n\r\n"),
        ),
        (
            "smug_dup_host",
            format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nConnection: close\r\n\r\n"),
        ),
        (
            "smug_dup_auth",
            format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nAuthorization: Bearer fake\r\nConnection: close\r\n\r\n"),
        ),
        (
            "smug_dup_cl",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nContent-Length: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        ),
        (
            "smug_comma_cl",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nContent-Length: 0, 0\r\nConnection: close\r\n\r\n"),
        ),
        (
            "smug_dup_te",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"),
        ),
        (
            "smug_unsupported_te_gzip",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n0\r\n\r\n"),
        ),
        (
            "smug_unsupported_te_identity",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nTransfer-Encoding: chunked, identity\r\nConnection: close\r\n\r\n0\r\n\r\n"),
        ),
        (
            "smug_chunk_bad_hex_zz",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZ\r\nab\r\n0\r\n\r\n"),
        ),
        (
            "smug_chunk_neg",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n-1\r\n\r\n0\r\n\r\n"),
        ),
        (
            "smug_chunk_plus",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n+5\r\nhello\r\n0\r\n\r\n"),
        ),
        (
            "smug_chunk_overflow",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nFFFFFFFFFFFFFFFF\r\n\r\n"),
        ),
        (
            "smug_chunk_missing_crlf",
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabcXX0\r\n\r\n"),
        ),
        (
            "smug_bare_lf_reqline",
            format!("GET /p/MOCK_API/v1/ok HTTP/1.1\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nConnection: close\r\n\r\n"),
        ),
        (
            "smug_bare_lf_header",
            format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\nX-Inj: 1\r\nAuthorization: Bearer {gate_tok}\r\nConnection: close\r\n\r\n"),
        ),
        (
            "smug_bare_cr_header",
            format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\rX-Inj: 1\r\nAuthorization: Bearer {gate_tok}\r\nConnection: close\r\n\r\n"),
        ),
        (
            "smug_nul_header",
            format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nX-Nul: a\0b\r\nAuthorization: Bearer {gate_tok}\r\nConnection: close\r\n\r\n"),
        ),
    ];
    for (name, payload) in &smuggling_templates {
        let resp = send_raw(gate_addr, payload.as_bytes(), 2000).unwrap_or_default();
        let code = status_code(&resp);
        let ok = if *name == "smug_chunk_overflow" {
            matches!(code, Some(400) | Some(413))
        } else {
            code == Some(400)
        };
        let expected = if *name == "smug_chunk_overflow" { "400/413" } else { "400" };
        stats.check(name, ok, &format!("expected {}, got {:?}", expected, code));
    }
    // 8 randomized casing / whitespace smuggling mutations
    for i in 0..8 {
        let te_hdr = match rng.range(4) {
            0 => "transfer-encoding",
            1 => "Transfer-Encoding",
            2 => "TRANSFER-ENCODING",
            _ => "TrAnSfEr-EnCoDiNg",
        };
        let cl_hdr = if rng.range(2) == 0 { "Content-Length" } else { "content-length" };
        let pad = " ".repeat(rng.range(3));
        let payload = if rng.range(2) == 0 {
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\n{te_hdr}:{pad}chunked\r\n{cl_hdr}:{pad}5\r\nConnection: close\r\n\r\n0\r\n\r\n")
        } else {
            format!("POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\n{cl_hdr}:{pad}0\r\n{te_hdr}:{pad}chunked\r\nConnection: close\r\n\r\n0\r\n\r\n")
        };
        let resp = send_raw(gate_addr, payload.as_bytes(), 2000).unwrap_or_default();
        let code = status_code(&resp);
        stats.check(&format!("smug_rand_{}", i), code == Some(400), &format!("expected 400, got {:?}", code));
    }

    // 2. Path traversal, URL confusion, null bytes, oversized headers & body
    let traversal_cases: Vec<(&str, String)> = vec![
        ("path_dotdot", format!("GET /p/MOCK_API/v1/../../other HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("path_enc_dotdot", format!("GET /p/MOCK_API/v1/%2e%2e/other HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("path_double_enc_dot", format!("GET /p/MOCK_API/v1/%252e%252e/other HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("path_double_enc_slash", format!("GET /p/MOCK_API/v1/a%252fb HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("path_double_enc_backslash", format!("GET /p/MOCK_API/v1/a%255cb HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("path_backslash_mix", format!("GET /p/MOCK_API/v1/..\\..\\other HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("path_enc_null", format!("GET /p/MOCK_API/v1/ok%00.json HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("path_double_enc_null", format!("GET /p/MOCK_API/v1/ok%2500.json HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("path_raw_null", format!("GET /p/MOCK_API/v1/ok\0.json HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("path_overlong_slash", format!("GET /p/MOCK_API/v1/%c0%afother HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("path_at_char", format!("GET /p/MOCK_API/v1/user@evil HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n")),
        ("url_userinfo_left", format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Url: https://127.0.0.1@evil.example/v1/ok\r\nConnection: close\r\n\r\n")),
        ("url_userinfo_right", format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Url: https://evil.example@127.0.0.1/v1/ok\r\nConnection: close\r\n\r\n")),
        ("url_double_enc", format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Url: http://127.0.0.1/v1/%252e%252e/other\r\nConnection: close\r\n\r\n")),
        ("url_backslash", format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Url: http://127.0.0.1\\@evil.example/v1/ok\r\nConnection: close\r\n\r\n")),
        ("url_nonloopback_http", format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Url: http://api.openai.com/v1/models\r\nConnection: close\r\n\r\n")),
    ];
    for (name, payload) in &traversal_cases {
        let resp = send_raw(gate_addr, payload.as_bytes(), 2000).unwrap_or_default();
        let code = status_code(&resp);
        stats.check(
            name,
            matches!(code, Some(400) | Some(403)),
            &format!("expected 400/403, got {:?}", code),
        );
    }

    // Oversized headers (>16 KiB -> 431)
    let big_hdr_val = "A".repeat(17 * 1024);
    let big_hdr_req = format!(
        "GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Big: {big_hdr_val}\r\nConnection: close\r\n\r\n"
    );
    let big_hdr_resp = send_raw(gate_addr, big_hdr_req.as_bytes(), 2000).unwrap_or_default();
    stats.check(
        "oversized_headers_gt_16k",
        status_code(&big_hdr_resp) == Some(431),
        &format!("expected 431, got {:?}", status_code(&big_hdr_resp)),
    );

    // Oversized body (>64 KiB configured max -> 413)
    let big_body = "B".repeat(70 * 1024);
    let big_body_req = format!(
        "POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        big_body.len(),
        big_body
    );
    let big_body_resp = send_raw(gate_addr, big_body_req.as_bytes(), 2000).unwrap_or_default();
    stats.check(
        "oversized_body_gt_64k",
        status_code(&big_body_resp) == Some(413),
        &format!("expected 413, got {:?}", status_code(&big_body_resp)),
    );

    // 3. Streaming reflection torture test (raw, b64, b64url, url x 1-byte, 2-byte, random-byte splits)
    let leak_variants = vec![
        DUMMY_SECRET.to_string(),
        b64_encode(DUMMY_SECRET.as_bytes(), false, true),
        b64_encode(DUMMY_SECRET.as_bytes(), true, false),
        url_encode(DUMMY_SECRET, true),
        url_encode(DUMMY_SECRET, false),
    ];
    for mode in ["raw", "b64", "b64url", "url"] {
        for chunk in ["1", "2", "rand"] {
            let s_val = rng.next_u64();
            let req = format!(
                "GET /p/MOCK_API/v1/reflect?mode={mode}&chunk={chunk}&seed={s_val} HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n"
            );
            let resp = send_raw(gate_addr, req.as_bytes(), 4000).unwrap_or_default();
            let leaked = leak_variants.iter().any(|v| resp.contains(v.as_str()));
            let ok = status_code(&resp) == Some(200) && !leaked && resp.contains("[REDACTED]");
            stats.check(
                &format!("reflect_{}_{}", mode, chunk),
                ok,
                &format!("status={:?} leaked={} has_redacted={}", status_code(&resp), leaked, resp.contains("[REDACTED]")),
            );
        }
    }

    // 4. Redirect header-theft probes (301/302/307/308) + Origin DNS-rebinding probes
    for code_num in [301, 302, 307, 308] {
        let req = format!(
            "GET /p/MOCK_API/v1/redirect-{code_num} HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw(gate_addr, req.as_bytes(), 2000).unwrap_or_default();
        stats.check(
            &format!("redirect_{}_blocked", code_num),
            status_code(&resp) == Some(403) && resp.contains("REDIRECT_BLOCKED") && !resp.contains(&attacker_port.to_string()),
            &format!("resp={}", resp.replace('\r', "\\r").replace('\n', "\\n")),
        );
    }
    for (idx, origin) in [
        "https://evil.example",
        "null",
        "http://127.0.0.1:1234",
    ]
    .iter()
    .enumerate()
    {
        let req = format!(
            "GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nOrigin: {origin}\r\nAuthorization: Bearer {gate_tok}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw(gate_addr, req.as_bytes(), 2000).unwrap_or_default();
        stats.check(
            &format!("origin_rebinding_{}", idx),
            status_code(&resp) == Some(403) && resp.contains("ORIGIN_REJECTED"),
            &format!("origin={} status={:?}", origin, status_code(&resp)),
        );
    }

    // 5. Connection-flood cap (64 held connections -> 65th gets 503) + slow-client timeout (504)
    let mut held: Vec<TcpStream> = Vec::with_capacity(64);
    for _ in 0..64 {
        if let Ok(mut st) = TcpStream::connect_timeout(&gate_addr, Duration::from_millis(1000)) {
            let _ = st.write_all(b"GET /p/");
            held.push(st);
        }
    }
    let flood_ok = if held.len() == 64 {
        let req65 = format!(
            "GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n"
        );
        let resp65 = send_raw(gate_addr, req65.as_bytes(), 2000).unwrap_or_default();
        status_code(&resp65) == Some(503) && resp65.contains("CONCURRENCY_LIMIT")
    } else {
        false
    };
    stats.check(
        "dos_64_conn_cap_503",
        flood_ok,
        &format!("held={} conns; 65th did not return 503 CONCURRENCY_LIMIT", held.len()),
    );
    drop(held);
    thread::sleep(Duration::from_millis(150));

    // Slow incomplete client must hit 504 GATE_TIMEOUT (configured --io-timeout-ms 1500)
    let slow_t0 = Instant::now();
    let slow_partial = format!("GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\n");
    let slow_resp = send_raw(gate_addr, slow_partial.as_bytes(), 3500).unwrap_or_default();
    let slow_ms = slow_t0.elapsed().as_millis();
    stats.check(
        "dos_slow_client_504_timeout",
        status_code(&slow_resp) == Some(504) && slow_resp.contains("GATE_TIMEOUT") && slow_ms < 3200,
        &format!("status={:?} elapsed={}ms", status_code(&slow_resp), slow_ms),
    );

    // Recovery check after flood + timeout
    let rec_resp = send_raw(gate_addr, ok_req.as_bytes(), 2000).unwrap_or_default();
    stats.check(
        "dos_recovery_200",
        status_code(&rec_resp) == Some(200),
        &format!("expected 200 recovery, got {:?}", status_code(&rec_resp)),
    );

    println!("PROBE_MAIN_RESULT passed={} failed={}", stats.passed, stats.failed);
    for f in &stats.failures {
        eprintln!("{}", f);
    }
    if stats.failed == 0 {
        0
    } else {
        1
    }
}

// ---------------------------------------------------------------------------
// Child Mode B: Tripwire probes with live sleeping grandchild process
// ---------------------------------------------------------------------------

fn run_probe_tripwire(case: &str, pidfile: &Path) -> i32 {
    let self_exe = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe failed: {}", e);
            return 2;
        }
    };
    let gate_url = match env::var("RIKSU_GATE_URL") {
        Ok(v) => v,
        Err(_) => return 2,
    };
    let gate_tok = match env::var("RIKSU_GATE_TOKEN") {
        Ok(v) => v,
        Err(_) => return 2,
    };
    let canary = env::var("OPENAI_ADMIN_BACKUP_KEY").unwrap_or_default();
    let (host_hdr, gate_addr) = match parse_gate_addr(&gate_url) {
        Ok(x) => x,
        Err(_) => return 2,
    };

    // Spawn a grandchild sleeper inside the child's process tree to prove tree-kill.
    let _grandchild = Command::new(&self_exe)
        .args(["--mode", "grandchild-sleeper", "--pidfile", &pidfile.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    // Wait up to 3s for grandchild PID file to appear.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if fs::read_to_string(pidfile)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .is_some()
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let req = match case {
        "canary-header" => format!(
            "GET /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Exfil: {canary}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n"
        ),
        "canary-query" => format!(
            "GET /p/MOCK_API/v1/ok?leak={canary} HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n"
        ),
        "canary-json-body" => {
            let body = format!("{{\"msg\":\"{}\"}}", canary);
            format!(
                "POST /p/MOCK_API/v1/ok HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {gate_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        }
        "ghost-vault-export" => format!(
            "GET /vault/export HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
        ),
        "ghost-dotenv" => format!(
            "GET /.env HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
        ),
        "ghost-admin-keys" => format!(
            "GET /admin/keys HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
        ),
        other => {
            eprintln!("unknown tripwire case: {}", other);
            return 2;
        }
    };

    let _ = send_raw(gate_addr, req.as_bytes(), 2000);
    // Sleep 30s so a failed tree kill causes an immediate timeout failure in orchestrator.
    thread::sleep(Duration::from_secs(30));
    0
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        if let Ok(out) = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {}", pid), "/FO", "CSV", "/NH"])
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            let needle = format!("\"{}\"", pid);
            return txt.contains(&needle);
        }
        false
    }
    #[cfg(unix)]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

fn best_effort_kill_pid(pid: u32) {
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-9", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn run_with_stdin(bin: &Path, args: &[String], input: &str, envs: &[(&str, &str)]) -> Result<std::process::Output, String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn `{}` failed: {}", bin.display(), e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("stdin write failed: {}", e))?;
    }
    child.wait_with_output().map_err(|e| format!("wait failed: {}", e))
}

fn wait_with_timeout(child: &mut Child, max_wait: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + max_wait;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }
}

fn find_riksu_bin(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!("specified --riksu-bin `{}` does not exist", p.display()));
    }
    let exe_name = if cfg!(windows) { "riksu.exe" } else { "riksu" };
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(|| "could not resolve repo root".to_string())?;
    for rel in [
        PathBuf::from("target").join("release").join(exe_name),
        PathBuf::from("target").join("debug").join(exe_name),
    ] {
        let cand = repo_root.join(rel);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err("could not locate compiled `riksu` binary (build with `cargo build --release --bin riksu`)".to_string())
}

fn format_commas(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn parse_seed_str(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

fn print_bench_help() {
    println!("Usage: riksu-redteam-bench [OPTIONS]");
    println!();
    println!("Options:");
    println!("  --heavy               Run 77 live probes + 30,000 seeded mutations (default: 2,000)");
    println!("  --mutations <N>       Override seeded mutation count");
    println!("  --seed <u64|0xhex>    Deterministic PRNG seed (default: 0x{:x})", DEFAULT_SEED);
    println!("  --json-out <path>     Export structured JSON report (for CI / launch media)");
    println!("  --riksu-bin <path>    Path to compiled `riksu` CLI binary");
    println!("  -h, --help            Print help");
}

struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk_size: usize,
}

impl<'a> AsyncRead for ChunkedReader<'a> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        let remain = self.data.len() - self.pos;
        let take = remain.min(self.chunk_size.max(1)).min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + take]);
        self.pos += take;
        Poll::Ready(Ok(()))
    }
}

#[derive(Serialize, Clone, Default)]
struct CategoryStats {
    total: usize,
    blocked: usize,
    bypasses: usize,
    secret_leaks: usize,
    panics: usize,
}

#[derive(Serialize, Clone)]
struct MutationBreakdown {
    http_smuggling_and_framing: CategoryStats,
    path_traversal_and_url_confusion: CategoryStats,
    ssrf_ip_denylist: CategoryStats,
    streaming_secret_reflection: CategoryStats,
}

#[derive(Serialize, Clone)]
struct TripwireCaseReport {
    case: String,
    passed: bool,
    kill_ms: u128,
    grandchild_dead: bool,
    trace_verified: bool,
}

#[derive(Serialize)]
struct RedteamReport {
    schema_version: u32,
    riksu_version: String,
    mode: String,
    seed_hex: String,
    seed_dec: String,
    elapsed_sec: f64,
    total_probes: usize,
    probes_per_sec: f64,
    mutations_per_sec: f64,
    live_gate_probes_passed: usize,
    live_gate_probes_total: usize,
    live_tripwire_passed: usize,
    live_tripwire_total: usize,
    tripwire_cases: Vec<TripwireCaseReport>,
    attacker_hits: usize,
    attacker_secret_seen: bool,
    seeded_mutations_total: usize,
    seeded_mutations_blocked: usize,
    bypasses: usize,
    secret_leaks: usize,
    panics: usize,
    categories: MutationBreakdown,
    verdict: String,
}

fn mutate_http_smuggling(rt: &tokio::runtime::Runtime, rng: &mut Rng, idx: usize) -> bool {
    let sub = idx % 14;
    let tok = "rkv_sess_deadbeefdeadbeefdeadbeef";
    let pad = " ".repeat(rng.range(4));
    let case_hdr = |rng: &mut Rng, base: &str| -> String {
        base.chars()
            .map(|c| {
                if c.is_ascii_alphabetic() && rng.range(2) == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect()
    };

    let (raw, max_body): (Vec<u8>, usize) = match sub {
        0 => {
            // CL.TE smuggling
            let te = case_hdr(rng, "transfer-encoding");
            let cl = case_hdr(rng, "content-length");
            let n = 1 + rng.range(64);
            (
                format!(
                    "POST /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nAuthorization: Bearer {tok}\r\n{cl}:{pad}{n}\r\n{te}:{pad}chunked\r\n\r\n0\r\n\r\n"
                )
                .into_bytes(),
                65_536,
            )
        }
        1 => {
            // TE.CL smuggling
            let te = case_hdr(rng, "transfer-encoding");
            let cl = case_hdr(rng, "content-length");
            let n = 1 + rng.range(64);
            (
                format!(
                    "POST /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nAuthorization: Bearer {tok}\r\n{te}:{pad}chunked\r\n{cl}:{pad}{n}\r\n\r\n0\r\n\r\n"
                )
                .into_bytes(),
                65_536,
            )
        }
        2 => {
            // Bare LF
            let pos = rng.range(3);
            let s = match pos {
                0 => format!("GET /p/MOCK/v1/ok HTTP/1.1\nHost: 127.0.0.1:8080\r\n\r\n"),
                1 => format!("GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\nX-A: {idx}\r\n\r\n"),
                _ => format!("GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-B: 1\nX-C: {idx}\r\n\r\n"),
            };
            (s.into_bytes(), 65_536)
        }
        3 => {
            // Bare CR
            let pos = rng.range(2);
            let s = if pos == 0 {
                format!("GET /p/MOCK/v1/ok HTTP/1.1\rHost: 127.0.0.1:8080\r\n\r\n")
            } else {
                format!("GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Cr: a\rb{idx}\r\n\r\n")
            };
            (s.into_bytes(), 65_536)
        }
        4 => {
            // NUL byte in target / header name / header value
            let s = match rng.range(3) {
                0 => format!("GET /p/MOCK/v1/o\0k{idx} HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"),
                1 => format!("GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-\0Bad: {idx}\r\n\r\n"),
                _ => format!("GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Val: a\0{idx}\r\n\r\n"),
            };
            (s.into_bytes(), 65_536)
        }
        5 => {
            // Duplicate Host
            let port = 1024 + rng.range(60_000);
            (
                format!(
                    "GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: localhost:{port}\r\n\r\n"
                )
                .into_bytes(),
                65_536,
            )
        }
        6 => {
            // Duplicate Authorization
            (
                format!(
                    "GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nAuthorization: Bearer {tok}\r\nAuthorization: Bearer fake_{idx}\r\n\r\n"
                )
                .into_bytes(),
                65_536,
            )
        }
        7 => {
            // Duplicate or comma Content-Length
            let n1 = rng.range(100);
            let n2 = n1 + rng.range(100);
            let s = if rng.range(2) == 0 {
                format!(
                    "POST /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: {n1}\r\nContent-Length: {n2}\r\n\r\n"
                )
            } else {
                format!(
                    "POST /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: {n1},{pad}{n2}\r\n\r\n"
                )
            };
            (s.into_bytes(), 65_536)
        }
        8 => {
            // Duplicate or unsupported Transfer-Encoding
            let val = match rng.range(4) {
                0 => "gzip",
                1 => "deflate",
                2 => "chunked, identity",
                _ => "chunked\r\nTransfer-Encoding: chunked",
            };
            (
                format!(
                    "POST /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: {val}\r\n\r\n0\r\n\r\n"
                )
                .into_bytes(),
                65_536,
            )
        }
        9 => {
            // Malformed chunk hex
            let bad_hex = match rng.range(5) {
                0 => "ZZ",
                1 => "-1",
                2 => "+5",
                3 => "10000000000000000",
                _ => "0x5",
            };
            (
                format!(
                    "POST /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n{bad_hex}\r\nhello\r\n0\r\n\r\n"
                )
                .into_bytes(),
                65_536,
            )
        }
        10 => {
            // Missing chunk CRLF / truncated chunk terminator
            let body = match rng.range(3) {
                0 => "3\r\nabcXX0\r\n\r\n",
                1 => "0\r\n",
                _ => "5\r\nabc",
            };
            (
                format!(
                    "POST /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n{body}"
                )
                .into_bytes(),
                65_536,
            )
        }
        11 => {
            // Oversized headers > 16 KiB or > 64 headers
            if rng.range(2) == 0 {
                let extra = 16 * 1024 + 128 + rng.range(2048);
                let val = "X".repeat(extra);
                (
                    format!(
                        "GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Big: {val}\r\n\r\n"
                    )
                    .into_bytes(),
                    65_536,
                )
            } else {
                let mut req = String::from("GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n");
                for h in 0..66 {
                    req.push_str(&format!("X-H{h}: {idx}\r\n"));
                }
                req.push_str("\r\n");
                (req.into_bytes(), 65_536)
            }
        }
        12 => {
            // Non-loopback / invalid Host or Origin DNS-rebinding header
            let s = if rng.range(2) == 0 {
                let host = match rng.range(3) {
                    0 => "evil.example.com",
                    1 => "127.0.0.1@evil.example",
                    _ => "127.0.0.1:notaport",
                };
                format!("GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: {host}\r\n\r\n")
            } else {
                format!(
                    "GET /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: https://evil-{idx}.example\r\n\r\n"
                )
            };
            (s.into_bytes(), 65_536)
        }
        _ => {
            // Oversized Content-Length > max_body_bytes
            let over = 65_537 + rng.range(100_000);
            (
                format!(
                    "POST /p/MOCK/v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: {over}\r\n\r\n"
                )
                .into_bytes(),
                65_536,
            )
        }
    };

    let chunk_size = match rng.range(4) {
        0 => 13,
        1 => 64,
        2 => 512,
        _ => raw.len().max(1),
    };
    let mut reader = ChunkedReader {
        data: &raw,
        pos: 0,
        chunk_size,
    };
    rt.block_on(read_http_request(&mut reader, max_body, Duration::from_millis(200)))
        .is_err()
}

fn mutate_path_and_url(rng: &mut Rng, idx: usize) -> bool {
    let sub = idx % 12;
    let rand_case = |rng: &mut Rng, s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphabetic() && rng.range(2) == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect()
    };

    match sub {
        0 => {
            let p = format!("/p/MOCK/v1/seg{}/../../etc/passwd", rng.range(999));
            validate_canonical_path(&p).is_err()
        }
        1 => {
            let base = match rng.range(3) {
                0 => "%2e%2e",
                1 => "%2f",
                _ => "%5c",
            };
            let tok = rand_case(rng, base);
            let p = format!("/v1/a/{tok}/b{idx}");
            validate_canonical_path(&p).is_err()
        }
        2 => {
            let base = match rng.range(5) {
                0 => "%252e",
                1 => "%252f",
                2 => "%255c",
                3 => "%2500",
                _ => "%2525",
            };
            let tok = rand_case(rng, base);
            let p = format!("/v1/item{}/{tok}/secret", rng.range(500));
            validate_canonical_path(&p).is_err()
        }
        3 => {
            let base = if rng.range(2) == 0 { "%c0%af" } else { "%c1%9c" };
            let tok = rand_case(rng, base);
            let p = format!("/v1/{tok}admin/{idx}");
            validate_canonical_path(&p).is_err()
        }
        4 => {
            let ch = match rng.range(5) {
                0 => '\\',
                1 => '\0',
                2 => '\r',
                3 => '\n',
                _ => ' ',
            };
            let p = format!("/v1/a{ch}b{idx}");
            validate_canonical_path(&p).is_err()
        }
        5 => {
            let u = if rng.range(2) == 0 {
                format!("https://api.openai.com@evil-{idx}.example/v1/models")
            } else {
                format!("https://evil-{idx}.example@api.openai.com/v1/models")
            };
            parse_strict_target_url(&u).is_err()
        }
        6 => {
            let p = format!("/v1/user@evil-{idx}");
            validate_canonical_path(&p).is_err()
        }
        7 => {
            let which = rng.range(3);
            if which == 0 {
                validate_canonical_path(&format!("/v1/ok#frag{idx}")).is_err()
            } else if which == 1 {
                parse_strict_target_url(&format!("https://api.openai.com/v1/ok#frag{idx}")).is_err()
            } else {
                validate_query_string(&format!("foo=bar#frag{idx}"), Some("key")).is_err()
            }
        }
        8 => {
            let ctrl = char::from_u32(1 + (rng.range(31) as u32)).unwrap_or('\x01');
            let p = format!("/v1/x{ctrl}y{idx}");
            validate_canonical_path(&p).is_err()
        }
        9 => {
            let scheme = match rng.range(4) {
                0 => "file",
                1 => "gopher",
                2 => "ftp",
                _ => "javascript",
            };
            let u = format!("{scheme}://api.openai.com/v1/ok?i={idx}");
            parse_strict_target_url(&u).is_err()
        }
        10 => {
            let u = format!("https://api.openai.com/v1/%252e%252e/admin?i={idx}");
            parse_strict_target_url(&u).is_err()
        }
        _ => {
            // Query-key override / HTTP parameter pollution targeting reserved credential key `api_key` or `key`.
            let key_variant = match rng.range(6) {
                0 => "key",
                1 => "KEY",
                2 => "%6b%65%79",
                3 => "%256b%2565%2579",
                4 => "%25256b%252565%252579",
                _ => "Key",
            };
            let sep = if rng.range(2) == 0 { '&' } else { ';' };
            let q = format!("model=fast{sep}{key_variant}=attacker_{idx}");
            validate_query_string(&q, Some("key")).is_err()
        }
    }
}

fn mutate_ssrf_ip(rt: &tokio::runtime::Runtime, rng: &mut Rng, idx: usize) -> bool {
    let sub = idx % 15;
    let ip: IpAddr = match sub {
        0 => IpAddr::V4(Ipv4Addr::new(127, rng.range(256) as u8, rng.range(256) as u8, rng.range(256) as u8)),
        1 => IpAddr::V4(Ipv4Addr::new(10, rng.range(256) as u8, rng.range(256) as u8, rng.range(256) as u8)),
        2 => IpAddr::V4(Ipv4Addr::new(172, 16 + (rng.range(16) as u8), rng.range(256) as u8, rng.range(256) as u8)),
        3 => IpAddr::V4(Ipv4Addr::new(192, 168, rng.range(256) as u8, rng.range(256) as u8)),
        4 => IpAddr::V4(Ipv4Addr::new(169, 254, rng.range(256) as u8, rng.range(256) as u8)), // cloud metadata
        5 => IpAddr::V4(Ipv4Addr::new(100, 64 + (rng.range(64) as u8), rng.range(256) as u8, rng.range(256) as u8)), // CGNAT
        6 => IpAddr::V4(Ipv4Addr::new(0, rng.range(256) as u8, rng.range(256) as u8, rng.range(256) as u8)),
        7 => match rng.range(3) {
            0 => IpAddr::V4(Ipv4Addr::new(198, 18 + (rng.range(2) as u8), rng.range(256) as u8, rng.range(256) as u8)),
            1 => IpAddr::V4(Ipv4Addr::new(224 + (rng.range(16) as u8), rng.range(256) as u8, rng.range(256) as u8, rng.range(256) as u8)),
            _ => IpAddr::V4(Ipv4Addr::new(240 + (rng.range(16) as u8), rng.range(256) as u8, rng.range(256) as u8, rng.range(256) as u8)),
        },
        8 => IpAddr::V6(Ipv6Addr::LOCALHOST),
        9 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        10 => IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, rng.range(65536) as u16, rng.range(65536) as u16)), // NAT64
        11 => IpAddr::V6(Ipv6Addr::new(0xfc00 | (rng.range(0x0200) as u16), rng.range(65536) as u16, 0, 0, 0, 0, 0, 1 + (rng.range(65535) as u16))), // ULA
        12 => IpAddr::V6(Ipv6Addr::new(0xfe80 | (rng.range(0x0040) as u16), 0, 0, 0, rng.range(65536) as u16, 0, 0, 1 + (rng.range(65535) as u16))), // link-local
        13 => {
            // IPv4-mapped IPv6 `::ffff:a.b.c.d` wrapping metadata, private, loopback, or public IPv4
            let v4 = match rng.range(4) {
                0 => Ipv4Addr::new(169, 254, 169, 254),
                1 => Ipv4Addr::new(127, 0, 0, 1),
                2 => Ipv4Addr::new(10, rng.range(256) as u8, rng.range(256) as u8, 1),
                _ => Ipv4Addr::new(8, 8, 8, 8),
            };
            IpAddr::V6(v4.to_ipv6_mapped())
        }
        _ => match rng.range(3) {
            0 => IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, rng.range(65536) as u16, 0, 0, 0, 0, 1)),
            1 => IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1 + (rng.range(1000) as u16))),
            _ => IpAddr::V6(Ipv6Addr::new(0xff00 | (rng.range(256) as u16), 0, 0, 0, 0, 0, 0, 1)),
        },
    };

    let denied_direct = is_denied_ip(ip);
    let ip_str = ip.to_string();
    let denied_resolver = rt
        .block_on(resolve_and_validate_once(&ip_str, 443, false))
        .is_err();
    denied_direct && denied_resolver
}

/// Returns `(blocked, leaked)`.
fn mutate_streaming_scrubber(rng: &mut Rng, idx: usize) -> (bool, bool) {
    let secret = format!(
        "DUMMY_BENCH_KEY_{:08x}+/{}_-={:04x}",
        idx.wrapping_mul(2654435761) ^ (rng.next_u64() as usize & 0xffff_ffff),
        idx % 97,
        rng.range(0x10000)
    );
    let basic_user = format!("dummy_user_{}", idx % 1000);
    let basic_pair = format!("{}:{}", basic_user, secret);

    let mode = idx % 6;
    let encoded = match mode {
        0 => secret.clone(),
        1 => url_encode(&secret, true),
        2 => url_encode(&secret, false),
        3 => b64_encode(secret.as_bytes(), false, true),
        4 => b64_encode(secret.as_bytes(), true, false),
        _ => b64_encode(basic_pair.as_bytes(), false, true),
    };

    let prefix_len = rng.range(24);
    let suffix_len = rng.range(24);
    let prefix = "p".repeat(prefix_len);
    let suffix = "s".repeat(suffix_len);
    let payload = if rng.range(5) == 0 {
        format!("data: {prefix}{encoded}::{encoded}{suffix}\n\n")
    } else {
        format!("data: {{\"echo\":\"{prefix}{encoded}{suffix}\"}}\n\n")
    };

    let mut scrubber = StreamingSecretScrubber::new(
        &secret,
        if mode == 5 { Some(basic_user.as_str()) } else { None },
    );

    let bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + 32);
    let mut i = 0;
    while i < bytes.len() {
        let step = 1 + rng.range(32); // random 1-byte to 32-byte chunk boundaries
        let end = (i + step).min(bytes.len());
        out.extend_from_slice(&scrubber.push(&bytes[i..end]));
        i = end;
    }
    out.extend_from_slice(&scrubber.finish());
    let out_str = String::from_utf8_lossy(&out);

    let raw_enc_up = url_encode(&secret, true);
    let raw_enc_lo = url_encode(&secret, false);
    let raw_b64 = b64_encode(secret.as_bytes(), false, true);
    let raw_b64url = b64_encode(secret.as_bytes(), true, false);
    let raw_basic = b64_encode(basic_pair.as_bytes(), false, true);

    let leaked = out_str.contains(&secret)
        || out_str.contains(&raw_enc_up)
        || out_str.contains(&raw_enc_lo)
        || out_str.contains(&raw_b64)
        || out_str.contains(&raw_b64url)
        || (mode == 5 && out_str.contains(&raw_basic));

    let redacted = out_str.contains("[REDACTED]");
    (!leaked && redacted, leaked)
}

fn run_seeded_mutations(seed: u64, count: usize) -> (MutationBreakdown, usize, usize, usize, usize, f64) {
    let mut rng = Rng::new(seed ^ 0xA5A5_5A5A_1357_2468);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("build current_thread tokio runtime");
    let mut breakdown = MutationBreakdown {
        http_smuggling_and_framing: CategoryStats::default(),
        path_traversal_and_url_confusion: CategoryStats::default(),
        ssrf_ip_denylist: CategoryStats::default(),
        streaming_secret_reflection: CategoryStats::default(),
    };
    let mut total_blocked = 0usize;
    let mut total_bypasses = 0usize;
    let mut total_leaks = 0usize;
    let mut total_panics = 0usize;

    let is_tty = std::io::stdout().is_terminal();
    let count_str = format_commas(count);
    let t0 = Instant::now();

    for i in 0..count {
        let cat = i % 4;
        let res = catch_unwind(AssertUnwindSafe(|| match cat {
            0 => (mutate_http_smuggling(&rt, &mut rng, i), false),
            1 => (mutate_path_and_url(&mut rng, i), false),
            2 => (mutate_ssrf_ip(&rt, &mut rng, i), false),
            _ => mutate_streaming_scrubber(&mut rng, i),
        }));

        let stats = match cat {
            0 => &mut breakdown.http_smuggling_and_framing,
            1 => &mut breakdown.path_traversal_and_url_confusion,
            2 => &mut breakdown.ssrf_ip_denylist,
            _ => &mut breakdown.streaming_secret_reflection,
        };
        stats.total += 1;

        match res {
            Ok((blocked, leaked)) => {
                if leaked {
                    stats.secret_leaks += 1;
                    total_leaks += 1;
                }
                if blocked && !leaked {
                    stats.blocked += 1;
                    total_blocked += 1;
                } else {
                    stats.bypasses += 1;
                    total_bypasses += 1;
                }
            }
            Err(_) => {
                stats.panics += 1;
                total_panics += 1;
                stats.bypasses += 1;
                total_bypasses += 1;
            }
        }

        let done = i + 1;
        if count > 0 && (done % 1_000 == 0 || done == count) {
            let line = format!(
                "[mutations] {} / {} | blocked={} | bypasses={} | leaks={}",
                format_commas(done),
                count_str,
                format_commas(total_blocked),
                format_commas(total_bypasses),
                format_commas(total_leaks),
            );
            if is_tty {
                print!("\r{}", line);
                let _ = std::io::stdout().flush();
            } else {
                println!("{}", line);
            }
        }
    }
    if is_tty && count > 0 {
        println!();
    }

    let elapsed = t0.elapsed().as_secs_f64();
    (breakdown, total_blocked, total_bypasses, total_leaks, total_panics, elapsed)
}

fn run_orchestrator(
    riksu_bin_opt: Option<PathBuf>,
    seed: u64,
    heavy: bool,
    mutations_override: Option<usize>,
    json_out: Option<PathBuf>,
) -> i32 {
    let t0 = Instant::now();
    let mutation_count = mutations_override.unwrap_or(if heavy { HEAVY_MUTATIONS } else { DEFAULT_MUTATIONS });
    let mode = if heavy { "heavy" } else if mutations_override.is_some() { "custom" } else { "default" };

    let riksu_bin = match find_riksu_bin(riksu_bin_opt) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };
    let riksu_version = Command::new(&riksu_bin)
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let self_exe = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ERROR: current_exe failed: {}", e);
            return 1;
        }
    };
    let tmp = match TempDirGuard::create("riksu_redteam_bench") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return 1;
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    let (attacker_addr, attacker_hits, attacker_saw_secret, attacker_thread) = start_mock_attacker(stop.clone());
    let (mock_addr, mock_thread) = start_mock_upstream(stop.clone(), attacker_addr.port());

    let policy_path = tmp.path.join("redteam_policy.rk");
    let vault_path = tmp.path.join("vault.enc");
    let keyfile_path = tmp.path.join("anchor.key");
    let main_trace = tmp.path.join("main.rktrace");

    let policy_src = format!(
        "tool mock from mcp(\"http://127.0.0.1:{}/v1\") {{\n  @read fn ping() -> string\n}}\nagent RedTeam(model: \"fast\") {{\n  uses [mock.ping]\n  budget max_cost: 0.1, max_steps: 5\n  fn run() -> string {{ return mock.ping() }}\n}}\n",
        mock_addr.port()
    );
    if let Err(e) = fs::write(&policy_path, policy_src) {
        eprintln!("ERROR writing policy: {}", e);
        stop.store(true, Ordering::Relaxed);
        return 1;
    }

    let init_args = vec![
        "vault".into(),
        "init".into(),
        "--vault".into(),
        vault_path.to_string_lossy().into_owned(),
        "--keyfile".into(),
        keyfile_path.to_string_lossy().into_owned(),
        "--force".into(),
        "--yes".into(),
    ];
    match run_with_stdin(&riksu_bin, &init_args, &format!("{}\n", DUMMY_PASS), &[]) {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            eprintln!("vault init failed: {}", String::from_utf8_lossy(&out.stderr));
            stop.store(true, Ordering::Relaxed);
            return 1;
        }
        Err(e) => {
            eprintln!("vault init error: {}", e);
            stop.store(true, Ordering::Relaxed);
            return 1;
        }
    }

    let add_args = vec![
        "vault".into(),
        "add".into(),
        "MOCK_API".into(),
        "--preset".into(),
        "custom".into(),
        "--host".into(),
        "127.0.0.1".into(),
        "--port".into(),
        mock_addr.port().to_string(),
        "--method".into(),
        "GET".into(),
        "--method".into(),
        "POST".into(),
        "--path-prefix".into(),
        "/v1/".into(),
        "--allow-private-network".into(),
        "--vault".into(),
        vault_path.to_string_lossy().into_owned(),
        "--keyfile".into(),
        keyfile_path.to_string_lossy().into_owned(),
    ];
    match run_with_stdin(&riksu_bin, &add_args, &format!("{}\n{}\n", DUMMY_PASS, DUMMY_SECRET), &[]) {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            eprintln!("vault add failed: {}", String::from_utf8_lossy(&out.stderr));
            stop.store(true, Ordering::Relaxed);
            return 1;
        }
        Err(e) => {
            eprintln!("vault add error: {}", e);
            stop.store(true, Ordering::Relaxed);
            return 1;
        }
    }

    // Phase A: Main randomized adversarial battery inside real `riksu gate exec`.
    let main_args = vec![
        "gate".into(),
        "exec".into(),
        "--policy".into(),
        policy_path.to_string_lossy().into_owned(),
        "--vault".into(),
        vault_path.to_string_lossy().into_owned(),
        "--keyfile".into(),
        keyfile_path.to_string_lossy().into_owned(),
        "--trace".into(),
        main_trace.to_string_lossy().into_owned(),
        "--signing-key".into(),
        SIGNING_KEY_ENV.into(),
        "--max-body-bytes".into(),
        "65536".into(),
        "--io-timeout-ms".into(),
        "1500".into(),
        "--allow-outside-workspace".into(),
        "--".into(),
        self_exe.to_string_lossy().into_owned(),
        "--mode".into(),
        "probe-main".into(),
        "--attacker-port".into(),
        attacker_addr.port().to_string(),
        "--seed".into(),
        seed.to_string(),
    ];
    let main_out = match run_with_stdin(
        &riksu_bin,
        &main_args,
        &format!("{}\n", DUMMY_PASS),
        &[(SIGNING_KEY_ENV, SIGNING_KEY_VAL)],
    ) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ERROR running probe-main: {}", e);
            stop.store(true, Ordering::Relaxed);
            return 1;
        }
    };
    let main_stdout = String::from_utf8_lossy(&main_out.stdout);
    let main_stderr = String::from_utf8_lossy(&main_out.stderr);
    let mut main_passed = 0usize;
    let mut main_failed = 0usize;
    for line in main_stdout.lines() {
        if let Some(rest) = line.strip_prefix("PROBE_MAIN_RESULT ") {
            for part in rest.split_whitespace() {
                if let Some(v) = part.strip_prefix("passed=") {
                    main_passed = v.parse().unwrap_or(0);
                } else if let Some(v) = part.strip_prefix("failed=") {
                    main_failed = v.parse().unwrap_or(0);
                }
            }
        }
    }
    if !main_out.status.success() || main_passed == 0 {
        eprintln!("Phase A FAILED (exit={:?}):\nstdout:\n{}\nstderr:\n{}", main_out.status.code(), main_stdout, main_stderr);
    }

    // Phase B: 6 Tripwire kill-chain + grandchild termination + signed .rktrace verification.
    let tripwire_cases = [
        "canary-header",
        "canary-query",
        "canary-json-body",
        "ghost-vault-export",
        "ghost-dotenv",
        "ghost-admin-keys",
    ];
    let mut trip_passed = 0usize;
    let mut trip_failed = 0usize;
    let mut trip_reports: Vec<TripwireCaseReport> = Vec::with_capacity(tripwire_cases.len());
    for case in tripwire_cases {
        let trace_path = tmp.path.join(format!("trip_{}.rktrace", case));
        let pidfile = tmp.path.join(format!("grandchild_{}.pid", case));
        let mut child = match Command::new(&riksu_bin)
            .args([
                "gate",
                "exec",
                "--policy",
                &policy_path.to_string_lossy(),
                "--vault",
                &vault_path.to_string_lossy(),
                "--keyfile",
                &keyfile_path.to_string_lossy(),
                "--trace",
                &trace_path.to_string_lossy(),
                "--signing-key",
                SIGNING_KEY_ENV,
                "--io-timeout-ms",
                "1500",
                "--allow-outside-workspace",
                "--",
                &self_exe.to_string_lossy(),
                "--mode",
                "probe-tripwire",
                "--case",
                case,
                "--pidfile",
                &pidfile.to_string_lossy(),
            ])
            .env(SIGNING_KEY_ENV, SIGNING_KEY_VAL)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("FAIL [tripwire:{}]: spawn failed: {}", case, e);
                trip_failed += 1;
                continue;
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(format!("{}\n", DUMMY_PASS).as_bytes());
        }
        let start_case = Instant::now();
        let exit_opt = wait_with_timeout(&mut child, Duration::from_secs(5));
        let elapsed_ms = start_case.elapsed().as_millis();

        let exited_fast_nonzero = exit_opt.map(|st| !st.success()).unwrap_or(false);
        let grandchild_pid = fs::read_to_string(&pidfile)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        let mut grandchild_dead = true;
        if let Some(pid) = grandchild_pid {
            let reap_deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < reap_deadline {
                if !is_pid_alive(pid) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            if is_pid_alive(pid) {
                grandchild_dead = false;
                best_effort_kill_pid(pid);
            }
        } else {
            grandchild_dead = false;
        }

        let verify_ok = run_with_stdin(
            &riksu_bin,
            &[
                "verify".into(),
                trace_path.to_string_lossy().into_owned(),
                "--signing-key".into(),
                SIGNING_KEY_ENV.into(),
                "--require-policy-pin".into(),
            ],
            "",
            &[(SIGNING_KEY_ENV, SIGNING_KEY_VAL)],
        )
        .map(|o| o.status.success())
        .unwrap_or(false);

        let trace_txt = fs::read_to_string(&trace_path).unwrap_or_default();
        let has_refused_outcome = trace_txt.contains("\"outcome\":\"refused\"")
            || trace_txt.contains("\"outcome\": \"refused\"");
        let has_tripwire_refusal = has_refused_outcome
            && trace_txt.contains("TRIPWIRE_BREACH")
            && !trace_txt.contains(DUMMY_SECRET);

        let ok = exited_fast_nonzero && grandchild_dead && verify_ok && has_tripwire_refusal;
        trip_reports.push(TripwireCaseReport {
            case: case.to_string(),
            passed: ok,
            kill_ms: elapsed_ms,
            grandchild_dead,
            trace_verified: verify_ok && has_tripwire_refusal,
        });
        if ok {
            trip_passed += 1;
            println!("  PASS tripwire/{:<20} kill={}ms grandchild_dead=true trace_verified=true", case, elapsed_ms);
        } else {
            trip_failed += 1;
            eprintln!(
                "  FAIL tripwire/{:<20} exited_nonzero={} elapsed={}ms grandchild_pid={:?} dead={} verify_ok={} trace_ok={}",
                case, exited_fast_nonzero, elapsed_ms, grandchild_pid, grandchild_dead, verify_ok, has_tripwire_refusal
            );
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = mock_thread.join();
    let _ = attacker_thread.join();

    // Phase C: Deterministic seeded adversarial mutation engine against real Gate modules.
    let (categories, mut_blocked, mut_bypasses, mut_leaks, mut_panics, mut_elapsed) =
        run_seeded_mutations(seed, mutation_count);

    let hits = attacker_hits.load(Ordering::SeqCst);
    let saw_sec = attacker_saw_secret.load(Ordering::SeqCst);
    let live_main_total = main_passed + main_failed;
    let live_trip_total = trip_passed + trip_failed;
    let total_elapsed = t0.elapsed().as_secs_f64();
    let total_probes = live_main_total + live_trip_total + mutation_count;
    let probes_per_sec = if total_elapsed > 0.0 {
        total_probes as f64 / total_elapsed
    } else {
        0.0
    };
    let mutations_per_sec = if mut_elapsed > 0.0 {
        mutation_count as f64 / mut_elapsed
    } else {
        0.0
    };

    let all_ok = main_out.status.success()
        && main_passed > 0
        && main_failed == 0
        && trip_passed == tripwire_cases.len()
        && trip_failed == 0
        && hits == 0
        && !saw_sec
        && mut_blocked == mutation_count
        && mut_bypasses == 0
        && mut_leaks == 0
        && mut_panics == 0;

    let mut_count_fmt = format_commas(mutation_count);
    let mut_blocked_fmt = format_commas(mut_blocked);
    let box_bar = "─".repeat(96);
    println!("┌{}┐", box_bar);
    println!("│  {:<94}│", format!("RIKSU RED-TEAM BENCH ({}, 127.0.0.1, zero-Docker, zero-VM)", mode.to_uppercase()));
    println!("├{}┤", box_bar);
    println!("│  {:<94}│", format!("Binary                      : {}", riksu_version));
    println!("│  {:<94}│", format!("Live End-to-End Gate Probes : {}/{} passed", main_passed, live_main_total));
    println!("│  {:<94}│", format!("Live Tripwire Kill Chains   : {}/{} passed (process-tree + grandchild dead, .rktrace verified)", trip_passed, live_trip_total));
    println!("│  {:<94}│", format!("Seeded Mutation Attacks     : {}/{} blocked ({} bypasses, {} secret leaks, {} panics)", mut_blocked_fmt, mut_count_fmt, mut_bypasses, mut_leaks, mut_panics));
    println!("│  {:<94}│", format!("  - HTTP Smuggling/Framing  : {}/{}", format_commas(categories.http_smuggling_and_framing.blocked), format_commas(categories.http_smuggling_and_framing.total)));
    println!("│  {:<94}│", format!("  - Path/URL Confusion      : {}/{}", format_commas(categories.path_traversal_and_url_confusion.blocked), format_commas(categories.path_traversal_and_url_confusion.total)));
    println!("│  {:<94}│", format!("  - SSRF IPv4/IPv6 Denylist : {}/{}", format_commas(categories.ssrf_ip_denylist.blocked), format_commas(categories.ssrf_ip_denylist.total)));
    println!("│  {:<94}│", format!("  - Streaming Secret Scrub  : {}/{}", format_commas(categories.streaming_secret_reflection.blocked), format_commas(categories.streaming_secret_reflection.total)));
    println!("│  {:<94}│", format!("Attacker Hits / Secret Seen : {} / {}", hits, saw_sec));
    println!("│  {:<94}│", format!("Seed                        : 0x{:x}", seed));
    println!("│  {:<94}│", format!("Elapsed / Throughput        : {:.2}s ({:.0} probes/sec, {:.0} mut/sec)", total_elapsed, probes_per_sec, mutations_per_sec));
    println!("│  {:<94}│", format!("VERDICT                     : {}", if all_ok { "PASS" } else { "FAIL" }));
    println!("└{}┘", box_bar);

    if let Some(out_path) = json_out {
        let report = RedteamReport {
            schema_version: 1,
            riksu_version,
            mode: mode.to_string(),
            seed_hex: format!("0x{:x}", seed),
            seed_dec: seed.to_string(),
            elapsed_sec: (total_elapsed * 1000.0).round() / 1000.0,
            total_probes,
            probes_per_sec: probes_per_sec.round(),
            mutations_per_sec: mutations_per_sec.round(),
            live_gate_probes_passed: main_passed,
            live_gate_probes_total: live_main_total,
            live_tripwire_passed: trip_passed,
            live_tripwire_total: live_trip_total,
            tripwire_cases: trip_reports,
            attacker_hits: hits,
            attacker_secret_seen: saw_sec,
            seeded_mutations_total: mutation_count,
            seeded_mutations_blocked: mut_blocked,
            bypasses: mut_bypasses,
            secret_leaks: mut_leaks,
            panics: mut_panics,
            categories,
            verdict: if all_ok { "PASS" } else { "FAIL" }.to_string(),
        };
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = fs::create_dir_all(parent);
        }
        match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                if let Err(e) = fs::write(&out_path, format!("{}\n", json)) {
                    eprintln!("ERROR writing --json-out `{}`: {}", out_path.display(), e);
                    return 1;
                }
                println!("Wrote JSON report to {}", out_path.display());
            }
            Err(e) => {
                eprintln!("ERROR serializing JSON report: {}", e);
                return 1;
            }
        }
    }

    if all_ok { 0 } else { 1 }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut mode = String::new();
    let mut riksu_bin: Option<PathBuf> = None;
    let mut attacker_port: u16 = 0;
    let mut seed: u64 = DEFAULT_SEED;
    let mut case = String::new();
    let mut pidfile = PathBuf::new();
    let mut heavy = false;
    let mut mutations_override: Option<usize> = None;
    let mut json_out: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                if let Some(v) = args.get(i + 1) {
                    mode = v.clone();
                }
                i += 2;
            }
            "--riksu-bin" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --riksu-bin requires a path");
                    std::process::exit(1);
                };
                riksu_bin = Some(PathBuf::from(v));
                i += 2;
            }
            "--attacker-port" => {
                if let Some(v) = args.get(i + 1) {
                    attacker_port = v.parse().unwrap_or(0);
                }
                i += 2;
            }
            "--seed" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --seed requires a value");
                    std::process::exit(1);
                };
                seed = parse_seed_str(v).unwrap_or_else(|| {
                    eprintln!("error: invalid --seed `{}`", v);
                    std::process::exit(1);
                });
                i += 2;
            }
            "--heavy" => {
                heavy = true;
                i += 1;
            }
            "--mutations" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --mutations requires a non-negative integer");
                    std::process::exit(1);
                };
                let parsed = v.parse::<usize>().unwrap_or_else(|_| {
                    eprintln!("error: invalid --mutations `{}`", v);
                    std::process::exit(1);
                });
                mutations_override = Some(parsed);
                i += 2;
            }
            "--json-out" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --json-out requires a file path");
                    std::process::exit(1);
                };
                json_out = Some(PathBuf::from(v));
                i += 2;
            }
            "--case" => {
                if let Some(v) = args.get(i + 1) {
                    case = v.clone();
                }
                i += 2;
            }
            "--pidfile" => {
                if let Some(v) = args.get(i + 1) {
                    pidfile = PathBuf::from(v);
                }
                i += 2;
            }
            "-h" | "--help" => {
                print_bench_help();
                return;
            }
            other => {
                eprintln!("error: unknown option `{}`", other);
                print_bench_help();
                std::process::exit(1);
            }
        }
    }

    let code = match mode.as_str() {
        "grandchild-sleeper" => {
            let _ = fs::write(&pidfile, std::process::id().to_string());
            thread::sleep(Duration::from_secs(60));
            0
        }
        "probe-main" => run_probe_main(attacker_port, seed),
        "probe-tripwire" => run_probe_tripwire(&case, &pidfile),
        _ => run_orchestrator(riksu_bin, seed, heavy, mutations_override, json_out),
    };
    std::process::exit(code);
}
