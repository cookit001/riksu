use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use riksu_compiler::replay::{parse_and_validate_trace_with_options, TraceVerifyOptions};
use riksu_gate::{
    start_gate_server, GateConfig, RustBudgetGuard, MAX_CONCURRENT_CONNECTIONS, UNITS_PER_USD,
};
use riksu_vault::{InjectMode, SealedVaultRuntime, SlotConfig, SlotRecord, VaultDocument};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Deterministic xorshift64* PRNG for reproducible randomized async yields.
struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
}

fn temp_trace_path(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("riksu_gate_stress_{}_{}_{}.rktrace", name, std::process::id(), n))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn randomized_yield_budget_guard_stress_zero_overdraft_zero_leaks() {
    let max_cost_units = 50 * (UNITS_PER_USD / 100); // $0.50 exact
    let unit_cost = UNITS_PER_USD / 100; // $0.01 per call -> at most 50 commits
    let max_steps = 50u64;
    let guard = RustBudgetGuard::from_units(max_cost_units, max_steps);

    let committed = Arc::new(AtomicUsize::new(0));
    let rejected = Arc::new(AtomicUsize::new(0));
    let released = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for tid in 0..160u64 {
        let g = guard.clone();
        let c = committed.clone();
        let r = rejected.clone();
        let rel = released.clone();
        handles.push(tokio::spawn(async move {
            let mut rng = Rng(0xDEAD_BEEF_0000_0001u64 ^ tid.wrapping_mul(0x9e3779b9));
            let yields = rng.next_usize(4);
            for _ in 0..yields {
                tokio::task::yield_now().await;
            }
            let res = match g.reserve_step(unit_cost) {
                Ok(res) => res,
                Err(_) => {
                    r.fetch_add(1, Ordering::SeqCst);
                    return;
                }
            };
            // Check invariant under concurrency: spent + reserved MUST never exceed ceiling.
            let snap = g.snapshot();
            assert!(
                snap.spent_cost_units + snap.reserved_cost_units <= max_cost_units,
                "cost overdraft observed mid-flight!"
            );
            assert!(
                snap.used_steps + snap.reserved_steps <= max_steps,
                "step overdraft observed mid-flight!"
            );

            let mid_yields = rng.next_usize(4);
            for _ in 0..mid_yields {
                tokio::task::yield_now().await;
            }

            let roll = rng.next_usize(5);
            if roll == 0 {
                // Simulate explicit release.
                res.release();
                rel.fetch_add(1, Ordering::SeqCst);
            } else if roll == 1 {
                // Simulate abrupt drop (like cancelled future).
                drop(res);
                rel.fetch_add(1, Ordering::SeqCst);
            } else {
                res.commit(unit_cost).expect("commit within reserved ceiling");
                c.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }

    for h in handles {
        h.await.expect("worker task must not panic");
    }

    let final_snap = guard.snapshot();
    assert_eq!(final_snap.reserved_cost_units, 0, "leaked cost reservation!");
    assert_eq!(final_snap.reserved_steps, 0, "leaked step reservation!");
    assert!(final_snap.spent_cost_units <= max_cost_units, "final cost overdraft!");
    assert!(final_snap.used_steps <= max_steps, "final step overdraft!");
    assert_eq!(
        final_snap.used_steps as usize,
        committed.load(Ordering::SeqCst),
        "committed counter mismatch"
    );
    assert_eq!(
        final_snap.spent_cost_units,
        (final_snap.used_steps as u128) * unit_cost,
        "exact integer accounting violated"
    );
}

async fn start_mock_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, task)
}

async fn send_raw(addr: SocketAddr, req: &str) -> Option<String> {
    let mut s = TcpStream::connect(addr).await.ok()?;
    s.write_all(req.as_bytes()).await.ok()?;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    Some(String::from_utf8_lossy(&out).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn randomized_yield_gate_128_concurrent_requests_and_midflight_tripwire() {
    let (mock_addr, mock_task) = start_mock_upstream().await;
    let trace_path = temp_trace_path("midflight");
    let _ = fs::remove_file(&trace_path);

    let mut doc = VaultDocument::default();
    doc.slots.insert(
        "MOCK_API".to_string(),
        SlotRecord {
            config: SlotConfig {
                slot: "MOCK_API".to_string(),
                hosts: vec!["127.0.0.1".to_string()],
                port: mock_addr.port(),
                inject: InjectMode::Header {
                    name: "Authorization".to_string(),
                    template: "Bearer {secret}".to_string(),
                },
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                allowed_path_prefixes: vec!["/v1/".to_string()],
                extra_safe_headers: Vec::new(),
                allow_private_network: true,
            },
            secret: Zeroizing::new("sk-stress-secret-1234567890abcdef".to_string()),
        },
    );
    let sealed = Arc::new(SealedVaultRuntime::seal_document(doc).expect("seal"));
    let mut policy_hosts = BTreeSet::new();
    policy_hosts.insert("127.0.0.1".to_string());

    let signing_key = Zeroizing::new(b"stress-test-hmac-key-0123456789".to_vec());
    let mut cfg = GateConfig::new(sealed, policy_hosts);
    cfg.policy_source_sha256 = Some("a".repeat(64));
    cfg.trace_path = Some(trace_path.clone());
    cfg.trace_signing_key = Some(("stress-key-1".to_string(), signing_key.clone()));
    cfg.allow_loopback_http = true;
    cfg.io_timeout = Duration::from_secs(5);

    let handle = start_gate_server(cfg).await.expect("start gate");
    let gate_addr = handle.listen_addr;
    let token = handle.session_token().to_string();
    let state = handle.state.clone();

    let ok_count = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for i in 0..128u64 {
        let tok = token.clone();
        let okc = ok_count.clone();
        tasks.push(tokio::spawn(async move {
            let mut rng = Rng(0xCAFE_BABE_1234_5678u64 ^ i.wrapping_mul(0x517cc1b7));
            for _ in 0..rng.next_usize(4) {
                tokio::task::yield_now().await;
            }
            let req = if i == 64 {
                // Mid-flight ghost route tripwire probe!
                format!(
                    "GET /vault/export HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    gate_addr.port()
                )
            } else {
                format!(
                    "GET /p/MOCK_API/v1/ping?i={} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n",
                    i,
                    gate_addr.port(),
                    tok
                )
            };
            if let Some(resp) = send_raw(gate_addr, &req).await {
                if resp.starts_with("HTTP/1.1 200") {
                    okc.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    }

    for t in tasks {
        t.await.expect("request task must not panic");
    }

    // Wait briefly for shutdown & permit release.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(state.is_revoked(), "session MUST be revoked after mid-flight tripwire");
    assert!(state.is_tripwire_fired(), "tripwire flag MUST be set");
    assert_eq!(
        state.available_permits(),
        MAX_CONCURRENT_CONNECTIONS,
        "leaked semaphore permits after concurrency stress!"
    );

    let join = handle.shutdown_and_join();
    let _ = join.await;
    mock_task.abort();

    // Verify deterministic signed `.rktrace` hash-chain integrity with riksu-compiler!
    let trace_json = fs::read_to_string(&trace_path).expect("signed trace must exist on disk");
    let pin = "a".repeat(64);
    let summary = parse_and_validate_trace_with_options(
        "stress.rktrace",
        &trace_json,
        1,
        &TraceVerifyOptions {
            signing_key: Some(signing_key.as_slice()),
            expected_source_sha256: Some(&pin),
            attest_source_sha256: None,
            require_policy_pin: true,
        },
    )
    .expect("trace must pass full E007 hash-chain + HMAC + policy pin verification");
    assert!(summary.signed);
    assert!(summary.policy_pinned);
    assert_eq!(summary.refusal.as_ref().map(|r| r.code.as_str()), Some("TRIPWIRE_BREACH"));

    let _ = fs::remove_file(&trace_path);
}
