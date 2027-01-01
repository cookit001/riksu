use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};
use webpki_roots::TLS_SERVER_ROOTS;

use crate::error::GateError;

/// Reports the active TLS cryptographic provider compiled into `riksu-gate`.
pub fn active_tls_provider() -> &'static str {
    #[cfg(feature = "pq-tls")]
    {
        "aws-lc-rs (hybrid PQ X25519MLKEM768 preferred)"
    }
    #[cfg(all(not(feature = "pq-tls"), feature = "ring-tls"))]
    {
        "ring (classical TLS 1.3; compile with --features pq-tls for X25519MLKEM768)"
    }
    #[cfg(all(not(feature = "pq-tls"), not(feature = "ring-tls")))]
    {
        "none"
    }
}

/// Returns `true` if `ip` belongs to ANY private, loopback, link-local, CGNAT,
/// unspecified, multicast, documentation, reserved, NAT64, or IPv4-mapped IPv6 range.
pub fn is_denied_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_denied_ipv4(v4),
        IpAddr::V6(v6) => is_denied_ipv6(v6),
    }
}

pub fn is_denied_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local() // 169.254.0.0/16 (cloud metadata)
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_documentation()
        // 0.0.0.0/8 ("this network")
        || o[0] == 0
        // 100.64.0.0/10 (CGNAT RFC 6598)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // 192.0.0.0/24 (IETF protocol assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 (reserved)
        || o[0] >= 240
}

pub fn is_denied_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    let segs = v6.segments();
    // IPv4-mapped IPv6 `::ffff:0:0/96` — always validate inner IPv4 AND block by default.
    if let Some(_mapped_v4) = v6.to_ipv4_mapped() {
        return true;
    }
    // IPv4-compatible legacy `::/96`
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    // Unique Local Addresses `fc00::/7`
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local `fe80::/10`
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Deprecated site-local `fec0::/10`
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // NAT64 `64:ff9b::/96`
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        return true;
    }
    // Documentation `2001:db8::/32`
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    false
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]" {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Zero-TOCTOU DNS-once resolver:
/// Resolves `(host, port)` EXACTLY ONCE, validates EVERY returned IP against the SSRF
/// deny-list (unless `allow_private_network == true`), and returns the validated `SocketAddr`
/// to dial directly via `TcpStream::connect`.
pub async fn resolve_and_validate_once(
    host: &str,
    port: u16,
    allow_private_network: bool,
) -> Result<SocketAddr, GateError> {
    let clean_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);

    // Direct IP literal fast-path (zero DNS lookup).
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if !allow_private_network && is_denied_ip(ip) {
            return Err(GateError::Forbidden {
                code: "SSRF_IP_DENIED",
                message: format!("target IP `{}` is denied by SSRF policy", ip),
            });
        }
        return Ok(SocketAddr::new(ip, port));
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean_host, port))
        .await
        .map_err(|e| GateError::Upstream(format!("DNS resolution failed for `{}`: {}", clean_host, e)))?
        .collect();

    if addrs.is_empty() {
        return Err(GateError::Upstream(format!(
            "DNS returned no addresses for `{}`",
            clean_host
        )));
    }

    // Fail-closed: EVERY returned record must pass validation.
    if !allow_private_network {
        for addr in &addrs {
            if is_denied_ip(addr.ip()) {
                return Err(GateError::Forbidden {
                    code: "SSRF_IP_DENIED",
                    message: format!(
                        "resolved IP `{}` for `{}` is denied by SSRF policy",
                        addr.ip(),
                        clean_host
                    ),
                });
            }
        }
    }

    Ok(addrs[0])
}

/// Builds a `rustls::ClientConfig` pinned to `webpki-roots` with hybrid PQ `X25519MLKEM768`
/// preferred when compiled with `pq-tls` (`aws-lc-rs`).
pub fn build_tls_config() -> Result<Arc<ClientConfig>, GateError> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(TLS_SERVER_ROOTS.iter().cloned());

    #[cfg(feature = "pq-tls")]
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    #[cfg(all(not(feature = "pq-tls"), feature = "ring-tls"))]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    #[cfg(any(feature = "pq-tls", feature = "ring-tls"))]
    {
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| GateError::Internal(format!("TLS protocol init failed: {}", e)))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        return Ok(Arc::new(cfg));
    }

    #[cfg(not(any(feature = "pq-tls", feature = "ring-tls")))]
    {
        Err(GateError::Internal("no TLS crypto provider feature enabled".to_string()))
    }
}
