use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use riksu_gate::scrubber::{url_encode_secret, REDACTED_BYTES};
use riksu_gate::{start_gate_server, GateConfig, StreamingSecretScrubber};
use riksu_vault::{InjectMode, SealedVaultRuntime, SlotConfig, SlotRecord, VaultDocument};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

fn percentile_us(sorted: &[u128], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)] as f64
}

async fn send_once(addr: SocketAddr, req: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let _ = s.set_nodelay(true);
    s.write_all(req).await.expect("write");
    let mut buf = Vec::with_capacity(512);
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn build_vault(secret: &str, mock_port: u16) -> Arc<SealedVaultRuntime> {
    let mut doc = VaultDocument::default();
    doc.slots.insert(
        "BENCH_API".to_string(),
        SlotRecord {
            config: SlotConfig {
                slot: "BENCH_API".to_string(),
                hosts: vec!["127.0.0.1".to_string()],
                port: mock_port,
                inject: InjectMode::Header {
                    name: "Authorization".to_string(),
                    template: "Bearer {secret}".to_string(),
                },
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                allowed_path_prefixes: vec!["/v1/".to_string()],
                extra_safe_headers: Vec::new(),
                allow_private_network: true,
            },
            secret: Zeroizing::new(secret.to_string()),
        },
    );
    Arc::new(SealedVaultRuntime::seal_document(doc).expect("seal vault"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bench_gate_proxy_latency_overhead_us() {
    let secret = "DUMMY_BENCH_SECRET_0123456789abcdef";

    let mock = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let mock_addr = mock.local_addr().expect("mock addr");
    let sec_owned = secret.to_string();
    let mock_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = mock.accept().await else {
                break;
            };
            let sec = sec_owned.clone();
            tokio::spawn(async move {
                let _ = s.set_nodelay(true);
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let injected = req.contains(&format!("Bearer {}", sec));
                let body = if injected {
                    r#"{"ok":true,"injected":true}"#
                } else {
                    r#"{"ok":true,"injected":false}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let policy_hosts = BTreeSet::from(["127.0.0.1".to_string()]);
    let mut cfg = GateConfig::new(build_vault(secret, mock_addr.port()), policy_hosts);
    cfg.enable_canary = true;
    cfg.allow_loopback_http = true;
    let handle = start_gate_server(cfg).await.expect("start gate");
    let gate_addr = handle.listen_addr;
    let token = handle.session_token().to_string();

    let direct_req = format!(
        "GET /v1/ping HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        mock_addr.port()
    );
    let gate_req = format!(
        "GET /p/BENCH_API/v1/ping HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nX-Riksu-Target-Scheme: http\r\nConnection: close\r\n\r\n",
        gate_addr.port(),
        token
    );

    const WARMUP: usize = 20;
    const ITERS: usize = 200;

    for _ in 0..WARMUP {
        let r = send_once(mock_addr, direct_req.as_bytes()).await;
        assert!(r.starts_with("HTTP/1.1 200"));
        let g = send_once(gate_addr, gate_req.as_bytes()).await;
        assert!(g.starts_with("HTTP/1.1 200") && g.contains("\"injected\":true"));
    }

    let mut direct_us = Vec::with_capacity(ITERS);
    for _ in 0..ITERS {
        let t0 = Instant::now();
        let r = send_once(mock_addr, direct_req.as_bytes()).await;
        direct_us.push(t0.elapsed().as_micros());
        assert!(r.starts_with("HTTP/1.1 200"));
    }

    let mut gate_us = Vec::with_capacity(ITERS);
    for _ in 0..ITERS {
        let t0 = Instant::now();
        let r = send_once(gate_addr, gate_req.as_bytes()).await;
        gate_us.push(t0.elapsed().as_micros());
        assert!(r.starts_with("HTTP/1.1 200"), "gate req failed: {}", r);
        assert!(r.contains("\"injected\":true"), "missing secret injection");
        assert!(!r.contains(secret), "secret leaked in response");
    }

    direct_us.sort_unstable();
    gate_us.sort_unstable();

    let d_p50 = percentile_us(&direct_us, 0.50);
    let d_p99 = percentile_us(&direct_us, 0.99);
    let g_p50 = percentile_us(&gate_us, 0.50);
    let g_p99 = percentile_us(&gate_us, 0.99);

    println!(
        "[perf_bench] proxy_latency ({} reqs): direct p50={:.0}us p99={:.0}us | gate p50={:.0}us p99={:.0}us | delta p50={:+.0}us p99={:+.0}us",
        ITERS,
        d_p50,
        d_p99,
        g_p50,
        g_p99,
        g_p50 - d_p50,
        g_p99 - d_p99,
    );

    let _ = handle.shutdown_and_join().await;
    mock_task.abort();
}

fn build_sse_stream_with_split_secrets(
    target_size: usize,
    chunk_size: usize,
    secret: &str,
    num_secrets: usize,
) -> (Vec<u8>, Vec<Vec<u8>>) {
    let url_upper = url_encode_secret(secret, true);
    let url_lower = url_encode_secret(secret, false);
    let b64 = STANDARD.encode(secret.as_bytes());
    let b64_unpadded = b64.trim_end_matches('=').to_string();

    let variants: Vec<Vec<u8>> = vec![
        secret.as_bytes().to_vec(),
        url_upper.as_bytes().to_vec(),
        b64.as_bytes().to_vec(),
    ];
    let leak_checks: Vec<Vec<u8>> = vec![
        secret.as_bytes().to_vec(),
        url_upper.as_bytes().to_vec(),
        url_lower.as_bytes().to_vec(),
        b64.as_bytes().to_vec(),
        b64_unpadded.as_bytes().to_vec(),
    ];

    let line = b"data: {\"delta\":\"the quick brown fox jumps over the lazy dog 0123456789\"}\n\n";
    let mut buf = Vec::with_capacity(target_size + 4096);
    while buf.len() < target_size {
        let take = (target_size - buf.len()).min(line.len());
        buf.extend_from_slice(&line[..take]);
    }

    // Place `num_secrets` variants deliberately straddling `chunk_size` boundaries.
    let total_boundaries = (target_size / chunk_size).saturating_sub(2);
    let stride = (total_boundaries / num_secrets.max(1)).max(1);
    for idx in 0..num_secrets {
        let v = &variants[idx % variants.len()];
        let boundary = ((idx * stride) + 1) * chunk_size;
        let split_offset = 1 + (idx % (v.len().saturating_sub(2).max(1)));
        let start = boundary.saturating_sub(split_offset);
        if start + v.len() < buf.len() {
            buf[start..start + v.len()].copy_from_slice(v);
        }
    }
    (buf, leak_checks)
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > haystack.len() {
        return 0;
    }
    haystack.windows(needle.len()).filter(|w| *w == needle).count()
}

fn run_scrubber_pass(data: &[u8], chunk_size: usize, secret: &str) -> (Vec<u8>, std::time::Duration) {
    let mut scrubber = StreamingSecretScrubber::new(secret, None);
    let mut out = Vec::with_capacity(data.len());
    let t0 = Instant::now();
    for chunk in data.chunks(chunk_size) {
        let emitted = scrubber.push(chunk);
        out.extend_from_slice(&emitted);
    }
    out.extend_from_slice(&scrubber.finish());
    (out, t0.elapsed())
}

#[test]
fn bench_streaming_scrubber_1mb_throughput_and_linearity() {
    let secret = "sk-bench-dummy-secret-0123456789ABCDEF/+=test";
    const ONE_MB: usize = 1024 * 1024;
    const QUARTER_MB: usize = 256 * 1024;
    const CHUNK_4K: usize = 4096;
    const CHUNK_64: usize = 64;

    let (data_1mb, leak_checks) = build_sse_stream_with_split_secrets(ONE_MB, CHUNK_4K, secret, 30);
    let (data_256k, _) = build_sse_stream_with_split_secrets(QUARTER_MB, CHUNK_4K, secret, 8);

    // Warmup
    let _ = run_scrubber_pass(&data_256k, CHUNK_4K, secret);

    let (out_256k, dur_256k) = run_scrubber_pass(&data_256k, CHUNK_4K, secret);
    let (out_1mb_4k, dur_1mb_4k) = run_scrubber_pass(&data_1mb, CHUNK_4K, secret);
    let (out_1mb_64, dur_1mb_64) = run_scrubber_pass(&data_1mb, CHUNK_64, secret);

    for (label, out, expected_redactions) in [
        ("256KB/4K", &out_256k, 8usize),
        ("1MB/4K", &out_1mb_4k, 30usize),
        ("1MB/64B", &out_1mb_64, 30usize),
    ] {
        for needle in &leak_checks {
            assert_eq!(
                count_subslice(out, needle),
                0,
                "secret variant leaked in {} output!",
                label
            );
        }
        let redacted_count = count_subslice(out, REDACTED_BYTES);
        assert_eq!(
            redacted_count, expected_redactions,
            "expected {} redactions in {}, got {}",
            expected_redactions, label, redacted_count
        );
    }

    let mb_s_4k = (data_1mb.len() as f64 / (1024.0 * 1024.0)) / dur_1mb_4k.as_secs_f64();
    let chunks_4k = (data_1mb.len() + CHUNK_4K - 1) / CHUNK_4K;
    let us_per_chunk_4k = dur_1mb_4k.as_secs_f64() * 1_000_000.0 / (chunks_4k as f64);

    let mb_s_64 = (data_1mb.len() as f64 / (1024.0 * 1024.0)) / dur_1mb_64.as_secs_f64();
    let chunks_64 = (data_1mb.len() + CHUNK_64 - 1) / CHUNK_64;
    let us_per_chunk_64 = dur_1mb_64.as_secs_f64() * 1_000_000.0 / (chunks_64 as f64);

    let scaling_ratio = dur_1mb_4k.as_secs_f64() / dur_256k.as_secs_f64().max(1e-9);
    println!(
        "[perf_bench] scrubber 1MB (4KiB chunks): {:.2} MB/s ({:.2} us/chunk, total={:.2}ms) | 256KB={:.2}ms | scale_4x={:.2}x (O(n) target ~4.0x)",
        mb_s_4k,
        us_per_chunk_4k,
        dur_1mb_4k.as_secs_f64() * 1000.0,
        dur_256k.as_secs_f64() * 1000.0,
        scaling_ratio,
    );
    println!(
        "[perf_bench] scrubber 1MB (64B chunks):  {:.2} MB/s ({:.2} us/chunk, total={:.2}ms) | leaks=0 | redactions=30/30",
        mb_s_64,
        us_per_chunk_64,
        dur_1mb_64.as_secs_f64() * 1000.0,
    );

    #[cfg(debug_assertions)]
    let max_scale = 9.0;
    #[cfg(not(debug_assertions))]
    let max_scale = 6.0;
    assert!(
        scaling_ratio < max_scale,
        "expected linear O(n) scaling (< {:.1}x for 4x input), got {:.2}x (256KB={:?}, 1MB={:?})",
        max_scale,
        scaling_ratio,
        dur_256k,
        dur_1mb_4k
    );
}
