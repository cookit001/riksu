use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    BadRequest { status: u16, code: &'static str, message: String },
    Unauthorized(String),
    Forbidden { code: &'static str, message: String },
    TripwireBreach { trigger: &'static str, detail: String },
    Upstream(String),
    Timeout(String),
    Io(String),
    BudgetExceeded(String),
    Vault(String),
    Internal(String),
}

impl GateError {
    pub fn http_status(&self) -> u16 {
        match self {
            GateError::BadRequest { status, .. } => *status,
            GateError::Unauthorized(_) => 401,
            GateError::Forbidden { .. } => 403,
            GateError::TripwireBreach { .. } => 403,
            GateError::Upstream(_) => 502,
            GateError::Timeout(_) => 504,
            GateError::Io(_) => 502,
            GateError::BudgetExceeded(_) => 429,
            GateError::Vault(_) => 500,
            GateError::Internal(_) => 500,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            GateError::BadRequest { code, .. } => code,
            GateError::Unauthorized(_) => "GATE_UNAUTHORIZED",
            GateError::Forbidden { code, .. } => code,
            GateError::TripwireBreach { .. } => "TRIPWIRE_BREACH",
            GateError::Upstream(_) => "GATE_UPSTREAM_ERROR",
            GateError::Timeout(_) => "GATE_TIMEOUT",
            GateError::Io(_) => "GATE_IO_ERROR",
            GateError::BudgetExceeded(_) => "BUDGET_EXCEEDED",
            GateError::Vault(_) => "GATE_VAULT_ERROR",
            GateError::Internal(_) => "GATE_INTERNAL_ERROR",
        }
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateError::BadRequest { message, .. } => write!(f, "{}", message),
            GateError::Unauthorized(m) => write!(f, "{}", m),
            GateError::Forbidden { message, .. } => write!(f, "{}", message),
            GateError::TripwireBreach { trigger, detail } => {
                write!(f, "tripwire breach ({}): {}", trigger, detail)
            }
            GateError::Upstream(m) => write!(f, "upstream error: {}", m),
            GateError::Timeout(m) => write!(f, "timeout: {}", m),
            GateError::Io(m) => write!(f, "I/O error: {}", m),
            GateError::BudgetExceeded(m) => write!(f, "budget exceeded: {}", m),
            GateError::Vault(m) => write!(f, "vault error: {}", m),
            GateError::Internal(m) => write!(f, "internal error: {}", m),
        }
    }
}

impl std::error::Error for GateError {}
