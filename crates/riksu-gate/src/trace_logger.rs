use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use riksu_compiler::codegen::typescript::json_quote;
use riksu_compiler::replay::seal_trace_json;
use riksu_vault::atomic_write_owner_only;
use zeroize::Zeroizing;

use crate::error::GateError;

#[derive(Debug, Clone)]
enum LoggedEvent {
    Mcp {
        step: u64,
        timestamp: String,
        server_url: String,
        tool_name: String,
        risk_tier: String,
    },
    Refusal {
        code: String,
        phase: String,
        reason: String,
        timestamp: String,
        tool: Option<String>,
    },
}

struct TraceInner {
    events: Vec<LoggedEvent>,
    next_step: u64,
    outcome: &'static str,
    refused: bool,
}

/// Appends, seals, and `fsync`s signed `.rktrace` records matching `riksu-compiler` `E007` parity.
pub struct GateTraceLogger {
    trace_path: Option<PathBuf>,
    agent_name: String,
    model: String,
    source_sha256: Option<String>,
    signing_key: Option<(String, Zeroizing<Vec<u8>>)>,
    recorded_at: String,
    inner: Mutex<TraceInner>,
}

impl fmt::Debug for GateTraceLogger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateTraceLogger")
            .field("trace_path", &self.trace_path)
            .field("agent_name", &self.agent_name)
            .field("model", &self.model)
            .field("source_sha256", &self.source_sha256)
            .field("signing_key", &self.signing_key.as_ref().map(|(id, _)| (id.as_str(), "[REDACTED]")))
            .finish()
    }
}

impl GateTraceLogger {
    pub fn new(
        trace_path: Option<PathBuf>,
        agent_name: String,
        model: String,
        source_sha256: Option<String>,
        signing_key: Option<(String, Zeroizing<Vec<u8>>)>,
    ) -> Self {
        Self {
            trace_path,
            agent_name,
            model,
            source_sha256,
            signing_key,
            recorded_at: iso8601_now(),
            inner: Mutex::new(TraceInner {
                events: Vec::new(),
                next_step: 1,
                outcome: "completed",
                refused: false,
            }),
        }
    }

    pub fn trace_path(&self) -> Option<&Path> {
        self.trace_path.as_deref()
    }

    pub fn record_proxy_call(&self, host: &str, slot: &str, method: &str) {
        let mut st = match self.inner.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if st.refused {
            return;
        }
        let step = st.next_step;
        st.next_step += 1;
        st.events.push(LoggedEvent::Mcp {
            step,
            timestamp: iso8601_now(),
            server_url: format!("https://{}", host),
            tool_name: format!("gate.{}.{}", slot, method.to_ascii_lowercase()),
            risk_tier: "write".to_string(),
        });
    }

    /// Records a refusal event and atomically flushes (`fsync`) the sealed `.rktrace` to disk.
    /// In `riksu-compiler::replay`, a refusal event MUST be unique and strictly the final event.
    pub fn record_refusal_and_flush(
        &self,
        code: &str,
        phase: &str,
        reason: &str,
        tool: Option<&str>,
    ) -> Result<(), GateError> {
        let mut st = match self.inner.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if !st.refused {
            st.refused = true;
            st.outcome = "refused";
            let clean_reason: String = sanitize_trace_field(reason, 500);
            let clean_code: String = sanitize_trace_field(code, 120);
            let clean_tool: Option<String> = tool.map(|t| sanitize_trace_field(t, 240));
            st.events.push(LoggedEvent::Refusal {
                code: clean_code,
                phase: normalize_phase(phase).to_string(),
                reason: clean_reason,
                timestamp: iso8601_now(),
                tool: clean_tool,
            });
        }
        self.flush_locked(&st)
    }

    pub fn flush(&self) -> Result<(), GateError> {
        let st = match self.inner.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        self.flush_locked(&st)
    }

    fn flush_locked(&self, st: &TraceInner) -> Result<(), GateError> {
        let Some(path) = &self.trace_path else {
            return Ok(());
        };
        let raw_json = self.build_unsealed_json(st);
        let key_opt = self
            .signing_key
            .as_ref()
            .map(|(id, bytes)| (id.as_str(), bytes.as_slice()));
        let sealed = seal_trace_json(&raw_json, key_opt)
            .map_err(|d| GateError::Internal(format!("trace seal failed: {}", d)))?;
        atomic_write_owner_only(path, sealed.as_bytes())
            .map_err(|e| GateError::Io(format!("trace fsync failed: {}", e)))
    }

    fn build_unsealed_json(&self, st: &TraceInner) -> String {
        let mut out = String::from("{");
        out.push_str(&format!(
            "\"traceVersion\":1,\"agentName\":{},\"model\":{},\"recordedAt\":{},\"outcome\":{}",
            json_quote(&self.agent_name),
            json_quote(&self.model),
            json_quote(&self.recorded_at),
            json_quote(st.outcome),
        ));
        if let Some(pin) = &self.source_sha256 {
            if pin.len() == 64 && pin.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                out.push_str(&format!(",\"sourceSha256\":{}", json_quote(pin)));
            }
        }
        out.push_str(",\"events\":[");
        for (i, ev) in st.events.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            match ev {
                LoggedEvent::Mcp {
                    step,
                    timestamp,
                    server_url,
                    tool_name,
                    risk_tier,
                } => {
                    out.push_str(&format!(
                        "{{\"step\":{},\"kind\":\"mcp\",\"timestamp\":{},\"serverUrl\":{},\"toolName\":{},\"riskTier\":{},\"args\":{{}},\"result\":null,\"costUsd\":0}}",
                        step,
                        json_quote(timestamp),
                        json_quote(server_url),
                        json_quote(tool_name),
                        json_quote(risk_tier),
                    ));
                }
                LoggedEvent::Refusal {
                    code,
                    phase,
                    reason,
                    timestamp,
                    tool,
                } => {
                    out.push_str(&format!(
                        "{{\"type\":\"refusal\",\"code\":{},\"phase\":{},\"reason\":{},\"timestamp\":{}",
                        json_quote(code),
                        json_quote(phase),
                        json_quote(reason),
                        json_quote(timestamp),
                    ));
                    if let Some(t) = tool {
                        out.push_str(&format!(",\"tool\":{}", json_quote(t)));
                    }
                    out.push('}');
                }
            }
        }
        out.push_str("]}");
        out
    }
}

fn normalize_phase(phase: &str) -> &'static str {
    match phase {
        "mcp" => "mcp",
        "budget" => "budget",
        "taint" => "taint",
        "secret" => "secret",
        "approval" => "approval",
        "network" => "network",
        "validation" => "validation",
        _ => "runtime",
    }
}

fn sanitize_trace_field(raw: &str, max_chars: usize) -> String {
    let mut s = String::new();
    for ch in raw.chars() {
        if s.len() >= max_chars {
            break;
        }
        if ch.is_control() {
            s.push(' ');
        } else {
            s.push(ch);
        }
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        "unspecified".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Formats current UTC timestamp as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) with zero external deps.
pub fn iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = (days as i64) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, min, sec
    )
}
