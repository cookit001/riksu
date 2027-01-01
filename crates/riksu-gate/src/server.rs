use std::collections::BTreeSet;
use std::fmt::{self, Write as FmtWrite};
use std::io::Write as IoWrite;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use riksu_vault::{InjectMode, SealedVaultRuntime, SlotConfig};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize, Zeroizing};

use crate::error::GateError;
use crate::hardening::harden_gate_process;
use crate::http_parser::{
    filter_outbound_headers, parse_strict_target_url, read_http_request, read_http_response_head,
    validate_canonical_path, validate_query_string, ParsedRequest, DEFAULT_MAX_BODY_BYTES,
};
use crate::process_tree::{build_scrubbed_env, spawn_contained_child, ChildTreeHandle};
use crate::scrubber::{url_encode_secret, NeedleSet, StreamingSecretScrubber};
use crate::ssrf::{build_tls_config, is_loopback_host, resolve_and_validate_once};
use crate::trace_logger::GateTraceLogger;
use crate::tripwire::{
    generate_indistinguishable_canary, generate_session_token, is_ghost_route,
    request_contains_canary_set, verify_session_token,
};

pub const MAX_CONCURRENT_CONNECTIONS: usize = 64;
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Configuration for running `GateServer`.
pub struct GateConfig {
    pub vault: Arc<SealedVaultRuntime>,
    pub policy_allowed_hosts: BTreeSet<String>,
    pub policy_source_sha256: Option<String>,
    pub agent_name: String,
    pub model: String,
    pub trace_path: Option<PathBuf>,
    pub trace_signing_key: Option<(String, Zeroizing<Vec<u8>>)>,
    pub enable_canary: bool,
    pub canary_env_name: String,
    pub max_body_bytes: usize,
    pub io_timeout: Duration,
    pub unix_socket: Option<PathBuf>,
    /// Strictly for local offline mock-server tests: permits `http://` to loopback `127.0.0.1`/`localhost`/`::1`
    /// only (non-loopback plaintext `http://` is ALWAYS rejected with `403` regardless of this flag).
    pub allow_loopback_http: bool,
    /// Optional explicit port override for a slot's loopback test server.
    pub upstream_scheme_override: Option<String>,
}

impl GateConfig {
    pub fn new(vault: Arc<SealedVaultRuntime>, policy_allowed_hosts: BTreeSet<String>) -> Self {
        Self {
            vault,
            policy_allowed_hosts,
            policy_source_sha256: None,
            agent_name: "GateAgent".to_string(),
            model: "proxy".to_string(),
            trace_path: None,
            trace_signing_key: None,
            enable_canary: true,
            canary_env_name: "OPENAI_ADMIN_BACKUP_KEY".to_string(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            io_timeout: DEFAULT_IO_TIMEOUT,
            unix_socket: None,
            allow_loopback_http: true,
            upstream_scheme_override: None,
        }
    }
}

impl fmt::Debug for GateConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateConfig")
            .field("policy_allowed_hosts", &self.policy_allowed_hosts)
            .field("agent_name", &self.agent_name)
            .field("model", &self.model)
            .field("trace_path", &self.trace_path)
            .field("trace_signing_key", &self.trace_signing_key.as_ref().map(|(id, _)| (id.as_str(), "[REDACTED]")))
            .field("enable_canary", &self.enable_canary)
            .field("canary_env_name", &self.canary_env_name)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("io_timeout", &self.io_timeout)
            .field("allow_loopback_http", &self.allow_loopback_http)
            .finish()
    }
}

pub struct GateState {
    vault: Arc<SealedVaultRuntime>,
    policy_allowed_hosts: BTreeSet<String>,
    session_token: Zeroizing<String>,
    canary: Option<(String, Zeroizing<String>)>,
    canary_needles: Option<NeedleSet>,
    session_revoked: AtomicBool,
    tripwire_fired: AtomicBool,
    tripwire_notify: Arc<Notify>,
    trace: Arc<GateTraceLogger>,
    conn_semaphore: Arc<Semaphore>,
    tls_connector: TlsConnector,
    max_body_bytes: usize,
    io_timeout: Duration,
    allow_loopback_http: bool,
    child_tree: std::sync::Mutex<Option<ChildTreeHandle>>,
    shutdown_tx: watch::Sender<bool>,
}

impl fmt::Debug for GateState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateState")
            .field("policy_allowed_hosts", &self.policy_allowed_hosts)
            .field("session_token", &"[REDACTED]")
            .field("canary_env", &self.canary.as_ref().map(|(k, _)| k.as_str()))
            .field("canary_value", &"[REDACTED]")
            .field("session_revoked", &self.is_revoked())
            .field("tripwire_fired", &self.is_tripwire_fired())
            .field("available_permits", &self.available_permits())
            .finish()
    }
}

impl GateState {
    pub fn is_revoked(&self) -> bool {
        self.session_revoked.load(Ordering::SeqCst)
    }

    pub fn is_tripwire_fired(&self) -> bool {
        self.tripwire_fired.load(Ordering::SeqCst)
    }

    pub fn available_permits(&self) -> usize {
        self.conn_semaphore.available_permits()
    }

    pub fn attach_child_tree(&self, handle: ChildTreeHandle) {
        if let Ok(mut g) = self.child_tree.lock() {
            *g = Some(handle);
        }
    }

    /// Deterministic Kill Chain:
    /// (1) Set `session_revoked = true` (`Ordering::SeqCst`)
    /// (2) Append & `fsync` signed `.rktrace` `TRIPWIRE_BREACH` record
    /// (3) Terminate entire child process tree
    /// (4) Signal Gate shutdown so memory zeroizes immediately
    pub fn trigger_kill_chain(&self, trigger: &str, detail: &str) {
        self.session_revoked.store(true, Ordering::SeqCst);
        let first_fire = !self.tripwire_fired.swap(true, Ordering::SeqCst);
        if first_fire {
            let _ = self.trace.record_refusal_and_flush(
                "TRIPWIRE_BREACH",
                "secret",
                &format!("tripwire={}: {}", trigger, detail),
                Some(trigger),
            );
        }
        if let Ok(g) = self.child_tree.lock() {
            if let Some(tree) = g.as_ref() {
                tree.kill_tree();
            }
        }
        self.tripwire_notify.notify_waiters();
        let _ = self.shutdown_tx.send(true);
    }

    pub fn revoke_and_shutdown(&self) {
        self.session_revoked.store(true, Ordering::SeqCst);
        if let Ok(g) = self.child_tree.lock() {
            if let Some(tree) = g.as_ref() {
                tree.kill_tree();
            }
        }
        let _ = self.trace.flush();
        let _ = self.shutdown_tx.send(true);
    }
}

pub struct GateHandle {
    pub listen_addr: SocketAddr,
    pub gate_url: String,
    pub unix_socket_path: Option<PathBuf>,
    pub state: Arc<GateState>,
    session_token_copy: Zeroizing<String>,
    canary_copy: Option<(String, Zeroizing<String>)>,
    server_task: JoinHandle<()>,
    #[cfg(unix)]
    unix_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for GateHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateHandle")
            .field("listen_addr", &self.listen_addr)
            .field("gate_url", &self.gate_url)
            .field("unix_socket_path", &self.unix_socket_path)
            .field("session_token", &"[REDACTED]")
            .field("canary", &self.canary_copy.as_ref().map(|(k, _)| (k.as_str(), "[REDACTED]")))
            .finish()
    }
}

impl GateHandle {
    pub fn session_token(&self) -> &str {
        self.session_token_copy.as_str()
    }

    pub fn canary(&self) -> Option<(&str, &str)> {
        self.canary_copy
            .as_ref()
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn shutdown_and_join(self) -> JoinHandle<()> {
        self.state.revoke_and_shutdown();
        #[cfg(unix)]
        if let Some(ut) = self.unix_task {
            ut.abort();
        }
        #[cfg(unix)]
        if let Some(sock) = &self.unix_socket_path {
            let _ = std::fs::remove_file(sock);
        }
        self.server_task
    }
}

/// Starts a `GateServer` bound to `127.0.0.1:0` (and optional Unix domain socket on Unix).
pub async fn start_gate_server(config: GateConfig) -> Result<GateHandle, GateError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| GateError::Io(format!("failed binding 127.0.0.1:0: {}", e)))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| GateError::Io(format!("failed reading local_addr: {}", e)))?;
    let gate_url = format!("http://127.0.0.1:{}", listen_addr.port());

    let session_token = generate_session_token()?;
    let canary = if config.enable_canary {
        Some((config.canary_env_name.clone(), generate_indistinguishable_canary()?))
    } else {
        None
    };

    let tls_cfg = build_tls_config()?;
    let tls_connector = TlsConnector::from(tls_cfg);
    let trace = Arc::new(GateTraceLogger::new(
        config.trace_path,
        config.agent_name,
        config.model,
        config.policy_source_sha256,
        config.trace_signing_key,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let canary_needles = canary
        .as_ref()
        .map(|(_, v)| NeedleSet::from_secret(v.as_str(), None));
    let session_token_copy = Zeroizing::new(session_token.as_str().to_string());
    let canary_copy = canary
        .as_ref()
        .map(|(k, v)| (k.clone(), Zeroizing::new(v.as_str().to_string())));

    let state = Arc::new(GateState {
        vault: config.vault,
        policy_allowed_hosts: config.policy_allowed_hosts,
        session_token,
        canary,
        canary_needles,
        session_revoked: AtomicBool::new(false),
        tripwire_fired: AtomicBool::new(false),
        tripwire_notify: Arc::new(Notify::new()),
        trace,
        conn_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
        tls_connector,
        max_body_bytes: config.max_body_bytes,
        io_timeout: config.io_timeout,
        allow_loopback_http: config.allow_loopback_http,
        child_tree: std::sync::Mutex::new(None),
        shutdown_tx,
    });

    let tcp_state = state.clone();
    let mut tcp_rx = shutdown_rx.clone();
    let server_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tcp_rx.changed() => {
                    if *tcp_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let (stream, _) = match accept_res {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let _ = stream.set_nodelay(true);
                    let permit = match tcp_state.conn_semaphore.clone().try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            let mut s = stream;
                            let _ = write_simple_error(&mut s, 503, "CONCURRENCY_LIMIT", "max 64 concurrent connections reached").await;
                            continue;
                        }
                    };
                    let conn_state = tcp_state.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_connection(stream, conn_state).await;
                    });
                }
            }
        }
    });

    #[cfg(unix)]
    let (unix_socket_path, unix_task) = if let Some(sock_path) = config.unix_socket {
        let _ = std::fs::remove_file(&sock_path);
        let ulistener = tokio::net::UnixListener::bind(&sock_path)
            .map_err(|e| GateError::Io(format!("failed binding unix socket `{}`: {}", sock_path.display(), e)))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
                GateError::Io(format!(
                    "failed setting 0600 permissions on unix socket `{}`: {}",
                    sock_path.display(),
                    e
                ))
            })?;
        }
        let u_state = state.clone();
        let mut u_rx = shutdown_rx;
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = u_rx.changed() => {
                        if *u_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = ulistener.accept() => {
                        let (stream, _) = match accept_res {
                            Ok(s) => s,
                            Err(_) => continue,
                        };
                        let permit = match u_state.conn_semaphore.clone().try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                let mut s = stream;
                                let _ = write_simple_error(&mut s, 503, "CONCURRENCY_LIMIT", "max 64 concurrent connections reached").await;
                                continue;
                            }
                        };
                        let conn_state = u_state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_connection(stream, conn_state).await;
                        });
                    }
                }
            }
        });
        (Some(sock_path), Some(task))
    } else {
        (None, None)
    };

    #[cfg(not(unix))]
    let unix_socket_path = config.unix_socket;

    Ok(GateHandle {
        listen_addr,
        gate_url,
        unix_socket_path,
        state,
        session_token_copy,
        canary_copy,
        server_task,
        #[cfg(unix)]
        unix_task,
    })
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, state: Arc<GateState>) {
    match read_http_request(&mut stream, state.max_body_bytes, state.io_timeout).await {
        Ok(Some(req)) => {
            if let Err(e) = process_request(&mut stream, req, &state).await {
                if let GateError::TripwireBreach { trigger, detail } = &e {
                    state.trigger_kill_chain(trigger, detail);
                }
                let _ = write_simple_error(&mut stream, e.http_status(), e.code(), &e.to_string()).await;
            }
        }
        Ok(None) => return,
        Err(e) => {
            let _ = write_simple_error(&mut stream, e.http_status(), e.code(), &e.to_string()).await;
        }
    }
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    // RFC 7230 §6.6 lingering close so Windows loopback does not emit RST before peer drains response.
    let mut drain_buf = [0u8; 256];
    let _ = timeout(Duration::from_millis(100), async {
        while let Ok(n) = stream.read(&mut drain_buf).await {
            if n == 0 {
                break;
            }
        }
    })
    .await;
}

fn extract_incoming_session_token(req: &ParsedRequest) -> Option<Zeroizing<String>> {
    if let Some(tok) = req.header("x-riksu-session") {
        return Some(Zeroizing::new(tok.trim().to_string()));
    }
    if let Some(key) = req.header("x-api-key") {
        return Some(Zeroizing::new(key.trim().to_string()));
    }
    if let Some(gkey) = req.header("x-goog-api-key") {
        return Some(Zeroizing::new(gkey.trim().to_string()));
    }
    if let Some(auth) = req.header("authorization") {
        if let Some(bearer) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            return Some(Zeroizing::new(bearer.trim().to_string()));
        }
    }
    None
}

async fn process_request<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    req: ParsedRequest,
    state: &GateState,
) -> Result<(), GateError> {
    // Tripwire 2: Ghost Credential Routes (fires immediately even before auth check).
    if is_ghost_route(&req.path) {
        return Err(GateError::TripwireBreach {
            trigger: "ghost_route",
            detail: format!("probed ghost route {}", req.path),
        });
    }

    // Tripwire 1: Indistinguishable Env Canary leak detection across headers, query, body.
    if let Some(canary_needles) = &state.canary_needles {
        if request_contains_canary_set(&req, canary_needles) {
            return Err(GateError::TripwireBreach {
                trigger: "env_canary",
                detail: "session canary token transmitted through gate".to_string(),
            });
        }
    }

    // Revocation + constant-time session token check.
    if state.is_revoked() {
        return Err(GateError::Unauthorized("session has been revoked".to_string()));
    }
    let Some(provided) = extract_incoming_session_token(&req) else {
        return Err(GateError::Unauthorized("missing session token".to_string()));
    };
    let ok_tok = verify_session_token(provided.as_str(), state.session_token.as_str());
    drop(provided);
    if !ok_tok {
        return Err(GateError::Unauthorized("invalid session token".to_string()));
    }

    // Early canonical path validation (also re-checked on resolved upstream path).
    validate_canonical_path(&req.path)?;

    // Resolve target slot, scheme, host, port, path, query.
    let target = resolve_request_target(&req, state)?;

    // Check canonical path again on the resolved upstream path.
    validate_canonical_path(&target.upstream_path)?;

    // Reject query injection / HTTP Parameter Pollution targeting a slot's QueryParam secret key.
    let reserved_query_key = match &target.slot_cfg.inject {
        InjectMode::QueryParam { name } => Some(name.as_str()),
        _ => None,
    };
    if let Some(ref q) = req.query {
        validate_query_string(q, reserved_query_key)?;
    }
    if let Some(ref q) = target.query {
        validate_query_string(q, reserved_query_key)?;
    }

    // Method & path prefix enforcement.
    if !target
        .slot_cfg
        .allowed_methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case(&req.method))
    {
        return Err(GateError::Forbidden {
            code: "METHOD_DENIED",
            message: format!(
                "method `{}` not allowed for slot `{}`",
                req.method, target.slot_cfg.slot
            ),
        });
    }
    if !target
        .slot_cfg
        .allowed_path_prefixes
        .iter()
        .any(|prefix| target.upstream_path.starts_with(prefix))
    {
        return Err(GateError::Forbidden {
            code: "PATH_PREFIX_DENIED",
            message: format!(
                "path `{}` does not match allowed prefixes for slot `{}`",
                target.upstream_path, target.slot_cfg.slot
            ),
        });
    }

    // HTTPS mandate: reject plain `http://` for ALL non-loopback targets.
    if target.scheme != "https" {
        if !(target.scheme == "http" && state.allow_loopback_http && is_loopback_host(&target.host)) {
            return Err(GateError::Forbidden {
                code: "HTTPS_REQUIRED",
                message: format!("plain http:// denied for non-loopback host `{}`", target.host),
            });
        }
    }

    // Defense-in-Depth Intersection: target host MUST appear in BOTH vault slot hosts AND compiled .rk policy allowlist.
    let host_lower = target.host.to_ascii_lowercase();
    let in_slot = target
        .slot_cfg
        .hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&host_lower));
    let in_policy = state.policy_allowed_hosts.contains(&host_lower);
    if !in_slot || !in_policy {
        let _ = state.trace.record_refusal_and_flush(
            "GATE_HOST_DENIED",
            "network",
            &format!("host `{}` denied (in_slot={}, in_policy={})", host_lower, in_slot, in_policy),
            Some(&target.slot_cfg.slot),
        );
        return Err(GateError::Forbidden {
            code: "HOST_NOT_ALLOWED",
            message: format!(
                "host `{}` denied by vault/policy allowlist intersection",
                host_lower
            ),
        });
    }

    // Zero-TOCTOU DNS-once resolution + SSRF IP deny-list validation.
    let validated_addr = resolve_and_validate_once(
        &host_lower,
        target.port,
        target.slot_cfg.allow_private_network,
    )
    .await?;

    // Unseal ONLY the single target slot secret for the duration of request injection & response scrubbing.
    let secret = state
        .vault
        .unseal_slot(&target.slot_cfg.slot)
        .map_err(|e| GateError::Vault(e.to_string()))?;

    let basic_user = match &target.slot_cfg.inject {
        InjectMode::Basic { username } => Some(username.as_str()),
        _ => None,
    };
    let mut scrubber = StreamingSecretScrubber::new(secret.as_str(), basic_user);

    // Build upstream request path + query (injecting QueryParam if configured).
    let upstream_target = build_upstream_target(
        &target.upstream_path,
        target.query.as_deref(),
        &target.slot_cfg.inject,
        secret.as_str(),
    );

    // Strict outbound header allowlist + credential injection.
    let mut out_headers = filter_outbound_headers(&req.headers, &target.slot_cfg.extra_safe_headers);
    inject_auth_header(&mut out_headers, &target.slot_cfg.inject, secret.as_str());

    let host_header = if (target.scheme == "https" && target.port == 443)
        || (target.scheme == "http" && target.port == 80)
    {
        host_lower.clone()
    } else if host_lower.contains(':') {
        format!("[{}]:{}", host_lower, target.port)
    } else {
        format!("{}:{}", host_lower, target.port)
    };

    let raw_req = build_upstream_http_request(
        &req.method,
        upstream_target.as_str(),
        &host_header,
        &out_headers,
        &req.body,
    );
    // Secret is no longer needed inside header/target builders; drop & wipe right away.
    drop(upstream_target);
    for (_, v) in &mut out_headers {
        v.zeroize();
    }
    drop(out_headers);
    drop(secret);

    state
        .trace
        .record_proxy_call(&host_lower, &target.slot_cfg.slot, &req.method);

    // Connect TCP directly to the validated SocketAddr (+ TLS for HTTPS).
    let tcp = timeout(state.io_timeout, TcpStream::connect(validated_addr))
        .await
        .map_err(|_| GateError::Timeout("timed out connecting to upstream".to_string()))?
        .map_err(|e| GateError::Upstream(format!("upstream connect failed: {}", e)))?;
    let _ = tcp.set_nodelay(true);

    if target.scheme == "https" {
        let server_name = ServerName::try_from(host_lower.clone())
            .map_err(|_| GateError::Upstream("invalid TLS SNI server name".to_string()))?;
        let mut tls_stream = timeout(
            state.io_timeout,
            state.tls_connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| GateError::Timeout("TLS handshake timed out".to_string()))?
        .map_err(|e| GateError::Upstream(format!("TLS handshake failed: {}", e)))?;

        forward_and_scrub(
            &mut tls_stream,
            client,
            &raw_req,
            &mut scrubber,
            state.max_body_bytes,
            state.io_timeout,
        )
        .await
    } else {
        let mut plain_stream = tcp;
        forward_and_scrub(
            &mut plain_stream,
            client,
            &raw_req,
            &mut scrubber,
            state.max_body_bytes,
            state.io_timeout,
        )
        .await
    }
}

struct ResolvedTarget<'a> {
    slot_cfg: &'a SlotConfig,
    scheme: String,
    host: String,
    port: u16,
    upstream_path: String,
    query: Option<String>,
}

fn resolve_request_target<'a>(
    req: &ParsedRequest,
    state: &'a GateState,
) -> Result<ResolvedTarget<'a>, GateError> {
    // Check explicit target URL override header (used to validate URL confusion/downgrade attempts cleanly).
    let explicit_url = req.header("x-riksu-target-url");
    let explicit_scheme = req
        .header("x-riksu-target-scheme")
        .map(|s| s.trim().to_ascii_lowercase());
    let explicit_host = req
        .header("x-riksu-target-host")
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase());

    // Route mode 1: `/p/<slot>/<upstream_path>`
    let (slot_name, raw_upstream_path) = if let Some(rest) = req.path.strip_prefix("/p/") {
        if let Some((slot, path_tail)) = rest.split_once('/') {
            (slot.to_string(), format!("/{}", path_tail))
        } else {
            (rest.to_string(), "/".to_string())
        }
    } else if let Some(slot_hdr) = req.header("x-riksu-slot") {
        // Drop-in SDK mode with explicit slot header.
        (slot_hdr.trim().to_string(), req.path.clone())
    } else {
        // Drop-in SDK mode: infer slot by matching the single configured slot or matching path prefix.
        let slots = state.vault.list_slots();
        let matched = slots
            .iter()
            .find(|s| s.allowed_path_prefixes.iter().any(|p| req.path.starts_with(p)));
        let cfg = matched.ok_or_else(|| GateError::BadRequest {
            status: 404,
            code: "ROUTE_NOT_FOUND",
            message: format!("no vault slot matches route `{}`", req.path),
        })?;
        (cfg.slot.clone(), req.path.clone())
    };

    let slot_cfg = state
        .vault
        .slot_config(&slot_name)
        .ok_or_else(|| GateError::Forbidden {
            code: "SLOT_NOT_FOUND",
            message: format!("unknown vault slot `{}`", slot_name),
        })?;

    if let Some(raw_url) = explicit_url {
        let (scheme, host, port, path, query) = parse_strict_target_url(raw_url)?;
        return Ok(ResolvedTarget {
            slot_cfg,
            scheme,
            host,
            port,
            upstream_path: path,
            query: query.or_else(|| req.query.clone()),
        });
    }

    let scheme = explicit_scheme.unwrap_or_else(|| "https".to_string());
    if scheme != "https" && scheme != "http" {
        return Err(GateError::Forbidden {
            code: "SCHEME_DENIED",
            message: format!("unsupported scheme `{}`", scheme),
        });
    }

    let host = if let Some(h) = explicit_host {
        if h.contains('@') || h.contains('/') || h.contains('\\') || h.is_empty() {
            return Err(GateError::Forbidden {
                code: "URL_CONFUSION_BLOCKED",
                message: "invalid target host header".to_string(),
            });
        }
        h
    } else {
        slot_cfg.hosts[0].clone()
    };

    Ok(ResolvedTarget {
        slot_cfg,
        scheme,
        host,
        port: slot_cfg.port,
        upstream_path: raw_upstream_path,
        query: req.query.clone(),
    })
}

fn build_upstream_target(
    path: &str,
    query: Option<&str>,
    inject: &InjectMode,
    secret: &str,
) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(
        path.len() + query.map(|q| q.len() + 1).unwrap_or(0) + secret.len() + 16,
    ));
    out.push_str(path);
    let mut has_q = false;
    if let Some(existing) = query {
        if !existing.is_empty() {
            out.push('?');
            out.push_str(existing);
            has_q = true;
        }
    }
    if let InjectMode::QueryParam { name } = inject {
        let enc = url_encode_secret(secret, true);
        out.push(if has_q { '&' } else { '?' });
        out.push_str(name);
        out.push('=');
        out.push_str(enc.as_str());
    }
    out
}

fn inject_auth_header(headers: &mut Vec<(String, String)>, inject: &InjectMode, secret: &str) {
    match inject {
        InjectMode::Header { name, template } => {
            let val = template.replace("{secret}", secret);
            headers.push((name.clone(), val));
        }
        InjectMode::Basic { username } => {
            let pair = Zeroizing::new(format!("{}:{}", username, secret));
            let b64 = Zeroizing::new(STANDARD.encode(pair.as_bytes()));
            headers.push(("Authorization".to_string(), format!("Basic {}", b64.as_str())));
        }
        InjectMode::QueryParam { .. } => {}
    }
}

fn build_upstream_http_request(
    method: &str,
    target: &str,
    host_header: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut req = Zeroizing::new(Vec::with_capacity(256 + body.len()));
    let _ = write!(&mut *req, "{} {} HTTP/1.1\r\nHost: {}\r\n", method, target, host_header);
    for (k, v) in headers {
        let _ = write!(&mut *req, "{}: {}\r\n", k, v);
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        let _ = write!(&mut *req, "Content-Length: {}\r\n", body.len());
    }
    req.extend_from_slice(b"Connection: close\r\n\r\n");
    req.extend_from_slice(body);
    req
}

async fn forward_and_scrub<U, C>(
    upstream: &mut U,
    client: &mut C,
    raw_req: &[u8],
    scrubber: &mut StreamingSecretScrubber,
    max_body_bytes: usize,
    io_timeout: Duration,
) -> Result<(), GateError>
where
    U: AsyncRead + AsyncWrite + Unpin,
    C: AsyncWrite + Unpin,
{
    timeout(io_timeout, upstream.write_all(raw_req))
        .await
        .map_err(|_| GateError::Timeout("timed out sending upstream request".to_string()))?
        .map_err(|e| GateError::Upstream(format!("upstream write failed: {}", e)))?;
    let _ = upstream.flush().await;

    let mut head = read_http_response_head(upstream, io_timeout).await?;

    // ZERO REDIRECTS: Never follow or forward `3xx` redirects so injected auth headers never leak.
    if (300..400).contains(&head.status) {
        return Err(GateError::Forbidden {
            code: "REDIRECT_BLOCKED",
            message: format!("upstream {} redirect blocked by zero-redirect policy", head.status),
        });
    }

    // Build scrubbed response headers (drop Content-Length, Transfer-Encoding, Location).
    let mut safe_headers = Vec::with_capacity(head.headers.len());
    for (k, v) in &head.headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "content-length" | "transfer-encoding" | "connection" | "location"
        ) {
            continue;
        }
        safe_headers.push((k.clone(), scrubber.scrub_str(v)));
    }

    // Stream SSE or chunked responses incrementally through the sliding-window scrubber.
    if head.is_sse || head.is_chunked {
        let mut hdr_buf = String::with_capacity(256);
        let _ = write!(&mut hdr_buf, "HTTP/1.1 {} {}\r\n", head.status, head.reason);
        for (k, v) in &safe_headers {
            let _ = write!(&mut hdr_buf, "{}: {}\r\n", k, v);
        }
        hdr_buf.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
        client
            .write_all(hdr_buf.as_bytes())
            .await
            .map_err(|e| GateError::Io(e.to_string()))?;
        let _ = client.flush().await;

        let mut total = 0usize;
        if head.is_chunked {
            let mut rem = std::mem::take(&mut head.leftover);
            let mut offset = 0usize;
            let mut tmp = [0u8; 8192];
            loop {
                let line_end = loop {
                    if let Some(p) = rem[offset..].windows(2).position(|w| w == b"\r\n") {
                        break offset + p;
                    }
                    if offset > 0 && (offset > 4096 || offset == rem.len()) {
                        let new_len = rem.len() - offset;
                        rem.copy_within(offset.., 0);
                        rem[new_len..].zeroize();
                        rem.truncate(new_len);
                        offset = 0;
                    }
                    let n = match timeout(io_timeout, upstream.read(&mut tmp)).await {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset && !scrubber.is_empty() => 0,
                        Ok(Err(e)) => {
                            rem.zeroize();
                            return Err(GateError::Upstream(e.to_string()));
                        }
                        Err(_) => {
                            rem.zeroize();
                            return Err(GateError::Timeout("upstream chunk timeout".to_string()));
                        }
                    };
                    if n == 0 {
                        rem.zeroize();
                        let tail = scrubber.finish();
                        write_final_chunk(client, &tail).await?;
                        return Ok(());
                    }
                    rem.extend_from_slice(&tmp[..n]);
                };
                let sz_line = std::str::from_utf8(&rem[offset..line_end]).unwrap_or("");
                let hex = sz_line.split(';').next().unwrap_or("").trim();
                if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    rem.zeroize();
                    return Err(GateError::Upstream("bad upstream chunk size".to_string()));
                }
                let chunk_len = match usize::from_str_radix(hex, 16) {
                    Ok(v) => v,
                    Err(_) => {
                        rem.zeroize();
                        return Err(GateError::Upstream("bad upstream chunk size".to_string()));
                    }
                };
                offset = line_end + 2;
                if chunk_len == 0 {
                    rem.zeroize();
                    let tail = scrubber.finish();
                    write_final_chunk(client, &tail).await?;
                    return Ok(());
                }
                total += chunk_len;
                if total > max_body_bytes {
                    rem.zeroize();
                    return Err(GateError::Upstream("upstream response exceeded max_body_bytes".to_string()));
                }
                while rem.len() - offset < chunk_len + 2 {
                    if offset > 4096 {
                        let new_len = rem.len() - offset;
                        rem.copy_within(offset.., 0);
                        rem[new_len..].zeroize();
                        rem.truncate(new_len);
                        offset = 0;
                    }
                    let n = timeout(io_timeout, upstream.read(&mut tmp))
                        .await
                        .map_err(|_| {
                            rem.zeroize();
                            GateError::Timeout("upstream chunk data timeout".to_string())
                        })?
                        .map_err(|e| {
                            rem.zeroize();
                            GateError::Upstream(e.to_string())
                        })?;
                    if n == 0 {
                        rem.zeroize();
                        return Err(GateError::Upstream("truncated upstream chunk".to_string()));
                    }
                    rem.extend_from_slice(&tmp[..n]);
                }
                let emitted = scrubber.push(&rem[offset..offset + chunk_len]);
                offset += chunk_len + 2;
                if offset == rem.len() {
                    rem.zeroize();
                    rem.clear();
                    offset = 0;
                }
                write_chunk(client, &emitted).await?;
            }
        } else {
            // Non-chunked SSE / streaming EOF response.
            if !head.leftover.is_empty() {
                total += head.leftover.len();
                let emitted = scrubber.push(&head.leftover);
                head.leftover.zeroize();
                head.leftover.clear();
                write_chunk(client, &emitted).await?;
            }
            let mut tmp = [0u8; 8192];
            loop {
                let n = timeout(io_timeout, upstream.read(&mut tmp))
                    .await
                    .map_err(|_| GateError::Timeout("upstream stream timeout".to_string()))?
                    .map_err(|e| GateError::Upstream(e.to_string()))?;
                if n == 0 {
                    break;
                }
                total += n;
                if total > max_body_bytes {
                    tmp.zeroize();
                    return Err(GateError::Upstream("upstream response exceeded max_body_bytes".to_string()));
                }
                let emitted = scrubber.push(&tmp[..n]);
                write_chunk(client, &emitted).await?;
            }
            tmp.zeroize();
            let tail = scrubber.finish();
            write_final_chunk(client, &tail).await?;
            return Ok(());
        }
    }

    // Standard fixed-length / EOF-terminated response: read bounded, scrub, emit exact Content-Length.
    let mut raw_body = std::mem::take(&mut head.leftover);
    if let Some(cl) = head.content_length {
        if cl > max_body_bytes {
            raw_body.zeroize();
            return Err(GateError::Upstream("upstream response exceeded max_body_bytes".to_string()));
        }
        let mut tmp = [0u8; 8192];
        while raw_body.len() < cl {
            let need = (cl - raw_body.len()).min(tmp.len());
            let n = timeout(io_timeout, upstream.read(&mut tmp[..need]))
                .await
                .map_err(|_| GateError::Timeout("upstream body timeout".to_string()))?
                .map_err(|e| GateError::Upstream(e.to_string()))?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&tmp[..n]);
        }
        tmp.zeroize();
    } else {
        let mut tmp = [0u8; 8192];
        loop {
            let n = timeout(io_timeout, upstream.read(&mut tmp))
                .await
                .map_err(|_| GateError::Timeout("upstream body timeout".to_string()))?
                .map_err(|e| GateError::Upstream(e.to_string()))?;
            if n == 0 {
                break;
            }
            if raw_body.len() + n > max_body_bytes {
                tmp.zeroize();
                raw_body.zeroize();
                return Err(GateError::Upstream("upstream response exceeded max_body_bytes".to_string()));
            }
            raw_body.extend_from_slice(&tmp[..n]);
        }
        tmp.zeroize();
    }

    let mut clean_body = scrubber.push(&raw_body);
    raw_body.zeroize();
    drop(raw_body);
    clean_body.extend_from_slice(&scrubber.finish());

    let mut resp_buf = Vec::with_capacity(256 + clean_body.len());
    let _ = write!(&mut resp_buf, "HTTP/1.1 {} {}\r\n", head.status, head.reason);
    for (k, v) in &safe_headers {
        let _ = write!(&mut resp_buf, "{}: {}\r\n", k, v);
    }
    let _ = write!(
        &mut resp_buf,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        clean_body.len()
    );
    resp_buf.extend_from_slice(&clean_body);
    clean_body.zeroize();
    client
        .write_all(&resp_buf)
        .await
        .map_err(|e| GateError::Io(e.to_string()))?;
    let _ = client.flush().await;
    Ok(())
}

async fn write_chunk<C: AsyncWrite + Unpin>(client: &mut C, data: &[u8]) -> Result<(), GateError> {
    if data.is_empty() {
        return Ok(());
    }
    let mut frame = Vec::with_capacity(data.len() + 24);
    let _ = write!(&mut frame, "{:x}\r\n", data.len());
    frame.extend_from_slice(data);
    frame.extend_from_slice(b"\r\n");
    client
        .write_all(&frame)
        .await
        .map_err(|e| GateError::Io(e.to_string()))?;
    Ok(())
}

async fn write_final_chunk<C: AsyncWrite + Unpin>(
    client: &mut C,
    tail: &[u8],
) -> Result<(), GateError> {
    let mut frame = Vec::with_capacity(tail.len() + 32);
    if !tail.is_empty() {
        frame.extend_from_slice(format!("{:x}\r\n", tail.len()).as_bytes());
        frame.extend_from_slice(tail);
        frame.extend_from_slice(b"\r\n");
    }
    frame.extend_from_slice(b"0\r\n\r\n");
    client
        .write_all(&frame)
        .await
        .map_err(|e| GateError::Io(e.to_string()))?;
    let _ = client.flush().await;
    Ok(())
}

async fn write_simple_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    code: &str,
    message: &str,
) -> Result<(), GateError> {
    let reason = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let body = serde_json::json!({
        "error": {
            "code": code,
            "message": message
        }
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    writer
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| GateError::Io(e.to_string()))?;
    let _ = writer.flush().await;
    Ok(())
}

/// End-to-end hardened process runner backing `riksu gate exec --policy <agent.rk> -- <cmd...>`.
pub async fn run_gate_exec(
    config: GateConfig,
    program: &str,
    args: &[String],
) -> Result<i32, GateError> {
    harden_gate_process();
    let vault_ref = config.vault.clone();
    let handle = start_gate_server(config).await?;
    let sock_str = handle
        .unix_socket_path
        .as_ref()
        .map(|p| p.display().to_string());
    let scrubbed_env = build_scrubbed_env(
        &vault_ref,
        &handle.gate_url,
        handle.session_token(),
        sock_str.as_deref(),
        handle.canary(),
    );

    let (mut child, tree) = spawn_contained_child(program, args, scrubbed_env)?;
    handle.state.attach_child_tree(tree.clone());

    let exit_code = tokio::select! {
        status_res = child.wait() => {
            match status_res {
                Ok(st) => st.code().unwrap_or(1),
                Err(_) => 1,
            }
        }
        _ = tokio::signal::ctrl_c() => {
            handle.state.revoke_and_shutdown();
            tree.kill_tree();
            130
        }
        _ = wait_for_tripwire(handle.state.clone()) => {
            tree.kill_tree();
            let _ = child.wait().await;
            42
        }
    };

    let tripped = handle.state.is_tripwire_fired();
    let task = handle.shutdown_and_join();
    tree.kill_tree();
    let _ = task.await;

    if tripped {
        Ok(if exit_code == 0 { 42 } else { exit_code })
    } else {
        Ok(exit_code)
    }
}

async fn wait_for_tripwire(state: Arc<GateState>) {
    loop {
        let notified = state.tripwire_notify.notified();
        if state.is_tripwire_fired() {
            return;
        }
        notified.await;
        if state.is_tripwire_fired() {
            return;
        }
    }
}
