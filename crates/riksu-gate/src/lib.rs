pub mod budget;
pub mod error;
pub mod hardening;
pub mod http_parser;
pub mod process_tree;
pub mod scrubber;
pub mod server;
pub mod ssrf;
pub mod trace_logger;
pub mod tripwire;

pub use budget::{usd_to_units, BudgetReservation, BudgetSnapshot, RustBudgetGuard, UNITS_PER_USD};
pub use error::GateError;
pub use hardening::harden_gate_process;
pub use http_parser::{
    filter_outbound_headers, parse_strict_target_url, read_http_request, validate_canonical_path,
    validate_query_string, DEFAULT_MAX_BODY_BYTES, MAX_HEADER_BYTES, MAX_HEADER_COUNT,
};
pub use process_tree::{build_scrubbed_env, spawn_contained_child, ChildTreeHandle};
pub use scrubber::{NeedleSet, StreamingSecretScrubber};
pub use server::{
    run_gate_exec, start_gate_server, GateConfig, GateHandle, GateState,
    MAX_CONCURRENT_CONNECTIONS,
};
pub use ssrf::{
    active_tls_provider, build_tls_config, is_denied_ip, is_denied_ipv4, is_denied_ipv6,
    is_loopback_host, resolve_and_validate_once,
};
pub use trace_logger::GateTraceLogger;
pub use tripwire::{
    generate_indistinguishable_canary, generate_session_token, is_ghost_route,
    request_contains_canary, request_contains_canary_set, verify_session_token, GHOST_ROUTES,
    SESSION_TOKEN_PREFIX,
};
