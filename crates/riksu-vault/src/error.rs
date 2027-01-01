use std::fmt;

/// Errors returned by `riksu-vault`.
/// Implementations deliberately never embed passphrases, anchor bytes, recovery keys,
/// or decrypted slot secrets in formatted messages or `Debug` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    AlreadyExists(String),
    NotFound(String),
    SlotNotFound(String),
    InvalidHeader(String),
    InvalidSchema(String),
    InvalidRecoveryKey,
    CryptoFailure(String),
    DecryptionFailed,
    KeystoreUnavailable(String),
    Io(String),
    RandomFailure(String),
    TtyError(String),
    SecretRejected(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::AlreadyExists(p) => {
                write!(
                    f,
                    "vault already exists at `{}` (recover with your `rkv1-rec-...` recovery key via `--keyfile <path>`, or wipe and reset with `riksu vault init --force`)",
                    p
                )
            }
            VaultError::NotFound(p) => {
                write!(f, "vault not found at `{}` (run `riksu vault init` first)", p)
            }
            VaultError::SlotNotFound(slot) => write!(f, "vault slot `{}` not found", slot),
            VaultError::InvalidHeader(msg) => write!(f, "invalid RKV1 header: {}", msg),
            VaultError::InvalidSchema(msg) => write!(f, "invalid vault slot schema: {}", msg),
            VaultError::InvalidRecoveryKey => write!(f, "invalid recovery key format or length"),
            VaultError::CryptoFailure(msg) => write!(f, "vault cryptographic error: {}", msg),
            VaultError::DecryptionFailed => {
                write!(f, "vault decryption failed (wrong passphrase, anchor, or tampered ciphertext/header)")
            }
            VaultError::KeystoreUnavailable(msg) => write!(f, "OS keystore unavailable: {}", msg),
            VaultError::Io(msg) => write!(f, "vault I/O error: {}", msg),
            VaultError::RandomFailure(msg) => write!(f, "CSPRNG failure: {}", msg),
            VaultError::TtyError(msg) => write!(f, "terminal input error: {}", msg),
            VaultError::SecretRejected(msg) => write!(f, "secret rejected: {}", msg),
        }
    }
}

impl std::error::Error for VaultError {}
