use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;

pub const VAULT_DOC_VERSION: u16 = 1;

const FORBIDDEN_EXTRA_HEADERS: &[&str] = &[
    "host",
    "authorization",
    "cookie",
    "set-cookie",
    "origin",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "content-type",
    "accept",
    "user-agent",
    "x-api-key",
    "x-goog-api-key",
];

/// Credential injection strategy applied by `riksu-gate` when forwarding upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InjectMode {
    Header { name: String, template: String },
    QueryParam { name: String },
    Basic { username: String },
}

/// Declarative per-slot security policy and injection metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotConfig {
    pub slot: String,
    pub hosts: Vec<String>,
    #[serde(default = "default_https_port")]
    pub port: u16,
    pub inject: InjectMode,
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
    #[serde(default)]
    pub extra_safe_headers: Vec<String>,
    /// Explicitly defaults to `false`. Only set `true` for self-hosted private-network endpoints
    /// such as OpenShip or OpenShift clusters.
    #[serde(default)]
    pub allow_private_network: bool,
}

fn default_https_port() -> u16 {
    443
}

/// Stored vault slot pairing declarative config with a zeroizable secret string.
#[derive(Clone, Serialize, Deserialize)]
pub struct SlotRecord {
    pub config: SlotConfig,
    #[serde(
        serialize_with = "serialize_zeroizing_string",
        deserialize_with = "deserialize_zeroizing_string"
    )]
    pub secret: Zeroizing<String>,
}

impl fmt::Debug for SlotRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotRecord")
            .field("config", &self.config)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for SlotRecord {
    fn zeroize(&mut self) {
        self.secret.zeroize();
    }
}

impl ZeroizeOnDrop for SlotRecord {}

fn serialize_zeroizing_string<S: serde::Serializer>(
    val: &Zeroizing<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(val.as_str())
}

fn deserialize_zeroizing_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    let s = String::deserialize(deserializer)?;
    Ok(Zeroizing::new(s))
}

/// Decrypted vault document serialized inside the dual-AEAD `RKV1` envelope.
#[derive(Clone, Serialize, Deserialize)]
pub struct VaultDocument {
    pub version: u16,
    pub slots: BTreeMap<String, SlotRecord>,
}

impl Default for VaultDocument {
    fn default() -> Self {
        Self {
            version: VAULT_DOC_VERSION,
            slots: BTreeMap::new(),
        }
    }
}

impl fmt::Debug for VaultDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.slots.keys().map(|k| k.as_str()).collect();
        f.debug_struct("VaultDocument")
            .field("version", &self.version)
            .field("slots", &names)
            .finish()
    }
}

impl Zeroize for VaultDocument {
    fn zeroize(&mut self) {
        for record in self.slots.values_mut() {
            record.zeroize();
        }
        self.slots.clear();
    }
}

impl ZeroizeOnDrop for VaultDocument {}

/// Built-in declarative presets supporting standard HTTP/MCP APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotPreset {
    OpenAi,
    Anthropic,
    Gemini,
    OpenCode,
    OpenShip,
    OpenShift,
    Custom,
}

impl SlotPreset {
    pub fn parse(raw: &str) -> Result<Self, VaultError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openai" => Ok(SlotPreset::OpenAi),
            "anthropic" | "claude" => Ok(SlotPreset::Anthropic),
            "gemini" | "google" => Ok(SlotPreset::Gemini),
            "opencode" => Ok(SlotPreset::OpenCode),
            "openship" => Ok(SlotPreset::OpenShip),
            "openshift" => Ok(SlotPreset::OpenShift),
            "custom" => Ok(SlotPreset::Custom),
            other => Err(VaultError::InvalidSchema(format!(
                "unknown preset `{}`; expected openai|anthropic|gemini|opencode|openship|openshift|custom",
                other
            ))),
        }
    }

    pub fn build_config(
        self,
        slot: &str,
        override_hosts: Vec<String>,
        override_port: Option<u16>,
        override_inject: Option<InjectMode>,
        override_methods: Vec<String>,
        override_prefixes: Vec<String>,
        override_extra_headers: Vec<String>,
        allow_private_network: bool,
    ) -> Result<SlotConfig, VaultError> {
        let mut cfg = match self {
            SlotPreset::OpenAi => SlotConfig {
                slot: slot.to_string(),
                hosts: vec!["api.openai.com".to_string()],
                port: 443,
                inject: InjectMode::Header {
                    name: "Authorization".to_string(),
                    template: "Bearer {secret}".to_string(),
                },
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                allowed_path_prefixes: vec!["/v1/".to_string()],
                extra_safe_headers: vec![
                    "openai-organization".to_string(),
                    "openai-project".to_string(),
                    "openai-beta".to_string(),
                ],
                allow_private_network: false,
            },
            SlotPreset::Anthropic => SlotConfig {
                slot: slot.to_string(),
                hosts: vec!["api.anthropic.com".to_string()],
                port: 443,
                inject: InjectMode::Header {
                    name: "x-api-key".to_string(),
                    template: "{secret}".to_string(),
                },
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                allowed_path_prefixes: vec!["/v1/".to_string()],
                extra_safe_headers: vec![
                    "anthropic-version".to_string(),
                    "anthropic-beta".to_string(),
                ],
                allow_private_network: false,
            },
            SlotPreset::Gemini => SlotConfig {
                slot: slot.to_string(),
                hosts: vec!["generativelanguage.googleapis.com".to_string()],
                port: 443,
                inject: InjectMode::Header {
                    name: "x-goog-api-key".to_string(),
                    template: "{secret}".to_string(),
                },
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                allowed_path_prefixes: vec!["/v1beta/".to_string(), "/v1/".to_string()],
                extra_safe_headers: vec!["x-goog-api-client".to_string()],
                allow_private_network: false,
            },
            SlotPreset::OpenCode => SlotConfig {
                slot: slot.to_string(),
                hosts: vec!["opencode.ai".to_string(), "api.opencode.ai".to_string()],
                port: 443,
                inject: InjectMode::Header {
                    name: "Authorization".to_string(),
                    template: "Bearer {secret}".to_string(),
                },
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                allowed_path_prefixes: vec!["/".to_string()],
                extra_safe_headers: Vec::new(),
                allow_private_network: false,
            },
            SlotPreset::OpenShip => SlotConfig {
                slot: slot.to_string(),
                hosts: override_hosts.clone(),
                port: 443,
                inject: InjectMode::Header {
                    name: "Authorization".to_string(),
                    template: "Bearer {secret}".to_string(),
                },
                allowed_methods: vec![
                    "GET".to_string(),
                    "POST".to_string(),
                    "PUT".to_string(),
                    "PATCH".to_string(),
                    "DELETE".to_string(),
                ],
                allowed_path_prefixes: vec!["/api/".to_string()],
                extra_safe_headers: Vec::new(),
                allow_private_network: false,
            },
            SlotPreset::OpenShift => SlotConfig {
                slot: slot.to_string(),
                hosts: override_hosts.clone(),
                port: 6443,
                inject: InjectMode::Header {
                    name: "Authorization".to_string(),
                    template: "Bearer {secret}".to_string(),
                },
                allowed_methods: vec![
                    "GET".to_string(),
                    "POST".to_string(),
                    "PUT".to_string(),
                    "PATCH".to_string(),
                    "DELETE".to_string(),
                ],
                allowed_path_prefixes: vec!["/api/".to_string(), "/apis/".to_string()],
                extra_safe_headers: Vec::new(),
                allow_private_network: false,
            },
            SlotPreset::Custom => SlotConfig {
                slot: slot.to_string(),
                hosts: override_hosts.clone(),
                port: 443,
                inject: override_inject.clone().unwrap_or(InjectMode::Header {
                    name: "Authorization".to_string(),
                    template: "Bearer {secret}".to_string(),
                }),
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                allowed_path_prefixes: vec!["/".to_string()],
                extra_safe_headers: Vec::new(),
                allow_private_network: false,
            },
        };

        if !override_hosts.is_empty() {
            cfg.hosts = override_hosts;
        }
        if let Some(p) = override_port {
            cfg.port = p;
        }
        if let Some(inj) = override_inject {
            cfg.inject = inj;
        }
        if !override_methods.is_empty() {
            cfg.allowed_methods = override_methods;
        }
        if !override_prefixes.is_empty() {
            cfg.allowed_path_prefixes = override_prefixes;
        }
        if !override_extra_headers.is_empty() {
            cfg.extra_safe_headers = override_extra_headers;
        }
        cfg.allow_private_network = allow_private_network;

        normalize_and_validate_slot_config(&mut cfg)?;
        Ok(cfg)
    }
}

pub fn normalize_and_validate_slot_config(cfg: &mut SlotConfig) -> Result<(), VaultError> {
    let slot_trimmed = cfg.slot.trim();
    if slot_trimmed.is_empty()
        || slot_trimmed.len() > 64
        || !slot_trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(VaultError::InvalidSchema(
            "slot name must be 1..=64 ASCII alphanumeric, `_`, or `-` characters".to_string(),
        ));
    }
    cfg.slot = slot_trimmed.to_string();

    if cfg.port == 0 {
        return Err(VaultError::InvalidSchema("port must be 1..=65535".to_string()));
    }

    if cfg.hosts.is_empty() {
        return Err(VaultError::InvalidSchema(
            "at least one exact pinned host is required (--host <hostname>)".to_string(),
        ));
    }
    let mut normalized_hosts = Vec::with_capacity(cfg.hosts.len());
    for raw in &cfg.hosts {
        let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return Err(VaultError::InvalidSchema("host must not be empty".to_string()));
        }
        if h.contains('*') {
            return Err(VaultError::InvalidSchema(format!(
                "wildcard host `{}` is forbidden; pin exact hostnames only",
                h
            )));
        }
        if h.contains("://")
            || h.contains('/')
            || h.contains('@')
            || h.contains('?')
            || h.contains('#')
            || h.contains('\\')
            || h.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        {
            return Err(VaultError::InvalidSchema(format!(
                "host `{}` must be a bare hostname or IP literal without scheme, path, userinfo, or port",
                h
            )));
        }
        // Reject `host:port` for non-IPv6 literals.
        if h.contains(':') && !h.parse::<std::net::Ipv6Addr>().is_ok() {
            return Err(VaultError::InvalidSchema(format!(
                "host `{}` must not include a port (use --port instead)",
                h
            )));
        }
        if !normalized_hosts.contains(&h) {
            normalized_hosts.push(h);
        }
    }
    cfg.hosts = normalized_hosts;

    match &mut cfg.inject {
        InjectMode::Header { name, template } => {
            *name = name.trim().to_string();
            if !is_valid_http_header_name(name) {
                return Err(VaultError::InvalidSchema(format!(
                    "invalid inject header name `{}`",
                    name
                )));
            }
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host" | "content-length" | "transfer-encoding" | "connection" | "origin"
            ) || lower.starts_with("x-riksu-")
                || lower.starts_with("proxy-")
            {
                return Err(VaultError::InvalidSchema(format!(
                    "inject header `{}` is forbidden",
                    name
                )));
            }
            if !template.contains("{secret}") {
                return Err(VaultError::InvalidSchema(
                    "inject header template must contain `{secret}` placeholder".to_string(),
                ));
            }
            if template.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(VaultError::InvalidSchema(
                    "inject header template must not contain CR, LF, or NUL".to_string(),
                ));
            }
        }
        InjectMode::QueryParam { name } => {
            *name = name.trim().to_string();
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(VaultError::InvalidSchema(format!(
                    "invalid inject query parameter name `{}`",
                    name
                )));
            }
        }
        InjectMode::Basic { username } => {
            if username.contains(':')
                || username.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(VaultError::InvalidSchema(
                    "basic auth username must not contain `:` or control characters".to_string(),
                ));
            }
        }
    }

    if cfg.allowed_methods.is_empty() {
        return Err(VaultError::InvalidSchema(
            "at least one allowed HTTP method is required".to_string(),
        ));
    }
    let mut normalized_methods = Vec::with_capacity(cfg.allowed_methods.len());
    for m in &cfg.allowed_methods {
        let up = m.trim().to_ascii_uppercase();
        if !matches!(
            up.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            return Err(VaultError::InvalidSchema(format!(
                "unsupported HTTP method `{}`",
                up
            )));
        }
        if !normalized_methods.contains(&up) {
            normalized_methods.push(up);
        }
    }
    cfg.allowed_methods = normalized_methods;

    if cfg.allowed_path_prefixes.is_empty() {
        return Err(VaultError::InvalidSchema(
            "at least one allowed path prefix is required".to_string(),
        ));
    }
    for prefix in &cfg.allowed_path_prefixes {
        if !prefix.starts_with('/') {
            return Err(VaultError::InvalidSchema(format!(
                "allowed path prefix `{}` must start with `/`",
                prefix
            )));
        }
        let lower = prefix.to_ascii_lowercase();
        if lower.contains("..")
            || lower.contains("%2e")
            || lower.contains("%2f")
            || lower.contains("%00")
            || lower.contains('\\')
            || prefix.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'@' || b == b'#')
        {
            return Err(VaultError::InvalidSchema(format!(
                "allowed path prefix `{}` contains forbidden traversal or control sequence",
                prefix
            )));
        }
    }

    let mut normalized_extra = Vec::with_capacity(cfg.extra_safe_headers.len());
    for raw_hdr in &cfg.extra_safe_headers {
        let h = raw_hdr.trim().to_ascii_lowercase();
        if !is_valid_http_header_name(&h) {
            return Err(VaultError::InvalidSchema(format!(
                "invalid extra_safe_header name `{}`",
                raw_hdr
            )));
        }
        if FORBIDDEN_EXTRA_HEADERS.contains(&h.as_str())
            || h.starts_with("x-riksu-")
            || h.starts_with("proxy-")
        {
            return Err(VaultError::InvalidSchema(format!(
                "header `{}` is forbidden in extra_safe_headers",
                h
            )));
        }
        if !normalized_extra.contains(&h) {
            normalized_extra.push(h);
        }
    }
    cfg.extra_safe_headers = normalized_extra;

    Ok(())
}

pub fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                )
        })
}
