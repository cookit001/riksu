pub mod anchor;
pub mod crypto;
pub mod error;
pub mod fs_atomic;
pub mod schema;
pub mod sealed;
pub mod tty;

use std::fs;
use std::path::{Path, PathBuf};

use std::fmt;

use zeroize::Zeroizing;

pub use anchor::{
    dpapi_anchor_file_path, format_recovery_key, generate_pillar2_anchor, is_valid_vault_id_hex,
    parse_recovery_key, AnchorBackend,
};
pub use crypto::{
    decrypt_rkv1, encrypt_rkv1, peek_header, Argon2Params, Rkv1Header, PILLAR_FLAG_KEYFILE,
    PILLAR_FLAG_OS_KEYSTORE, PILLAR_FLAG_PASSPHRASE, PQ_WRAP_ALG_NONE, RKV1_HEADER_LEN,
    RKV1_MAGIC, RKV1_VERSION,
};
pub use error::VaultError;
pub use fs_atomic::atomic_write_owner_only;
pub use schema::{
    normalize_and_validate_slot_config, InjectMode, SlotConfig, SlotPreset, SlotRecord,
    VaultDocument, VAULT_DOC_VERSION,
};
pub use sealed::SealedVaultRuntime;
pub use tty::{read_secret_from_stdin, read_tty_confirmation};

pub const DEFAULT_VAULT_REL_PATH: &str = ".riksu/vault.enc";

/// Result of initializing a new `RKV1` vault.
pub struct InitResult {
    pub vault_path: PathBuf,
    pub vault_id_hex: String,
    pub recovery_key: Zeroizing<String>,
}

impl fmt::Debug for InitResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitResult")
            .field("vault_path", &self.vault_path)
            .field("vault_id_hex", &self.vault_id_hex)
            .field("recovery_key", &"[REDACTED]")
            .finish()
    }
}

/// High-level encrypted `RKV1` vault store.
#[derive(Debug, Clone)]
pub struct VaultStore {
    path: PathBuf,
    anchor_backend: AnchorBackend,
    argon2_params: Argon2Params,
}

impl VaultStore {
    pub fn new(path: PathBuf, anchor_backend: AnchorBackend) -> Self {
        Self {
            path,
            anchor_backend,
            argon2_params: Argon2Params::production(),
        }
    }

    pub fn with_argon2_params(mut self, params: Argon2Params) -> Self {
        self.argon2_params = params;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Initializes a brand-new `RKV1` encrypted vault and returns the one-time recovery key.
    pub fn init(&self, passphrase: &[u8], force: bool) -> Result<InitResult, VaultError> {
        if self.path.exists() && !force {
            return Err(VaultError::AlreadyExists(self.path.display().to_string()));
        }
        if passphrase.is_empty() {
            return Err(VaultError::SecretRejected("passphrase must not be empty".to_string()));
        }

        let mut old_vault_id: Option<[u8; 16]> = None;
        if self.path.exists() {
            let old_vault_id_hex = fs::read(&self.path)
                .ok()
                .and_then(|bytes| peek_header(&bytes).ok())
                .map(|hdr| {
                    old_vault_id = Some(hdr.vault_id);
                    hdr.vault_id_hex()
                });
            fs::remove_file(&self.path).map_err(|e| {
                VaultError::Io(format!(
                    "failed removing existing vault `{}`: {}",
                    self.path.display(),
                    e
                ))
            })?;
            if let Some(ref old_hex) = old_vault_id_hex {
                anchor::remove_anchor(&self.anchor_backend, &self.path, old_hex);
            }
            if let AnchorBackend::Keyfile(ref kf) = self.anchor_backend {
                if kf.exists() {
                    let _ = fs::remove_file(kf);
                }
            }
        }

        let mut vault_id = *crypto::random_bytes::<16>()?;
        if Some(vault_id) == old_vault_id {
            vault_id = *crypto::random_bytes::<16>()?;
        }
        let pillar2 = generate_pillar2_anchor()?;
        let recovery_key = format_recovery_key(&pillar2);
        let doc = VaultDocument::default();
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&doc)
                .map_err(|e| VaultError::CryptoFailure(format!("JSON serialize failed: {}", e)))?,
        );
        let blob = encrypt_rkv1(
            &plaintext,
            passphrase,
            &pillar2,
            vault_id,
            self.anchor_backend.pillar_flag(),
            self.argon2_params,
        )?;
        let header = peek_header(&blob)?;
        let vault_id_hex = header.vault_id_hex();

        // Persist Pillar 2 anchor first so a crash before vault rename never leaves an unopenable vault.
        anchor::save_anchor(&self.anchor_backend, &self.path, &vault_id_hex, &pillar2)?;
        if let Err(e) = atomic_write_owner_only(&self.path, &blob) {
            anchor::remove_anchor(&self.anchor_backend, &self.path, &vault_id_hex);
            return Err(e);
        }

        Ok(InitResult {
            vault_path: self.path.clone(),
            vault_id_hex,
            recovery_key,
        })
    }

    /// Reads and decrypts the vault using the configured anchor backend (or explicit recovery anchor).
    pub fn open_document(
        &self,
        passphrase: &[u8],
        explicit_pillar2: Option<&[u8; 32]>,
    ) -> Result<(Rkv1Header, VaultDocument), VaultError> {
        if !self.path.exists() {
            return Err(VaultError::NotFound(self.path.display().to_string()));
        }
        let blob = fs::read(&self.path)
            .map_err(|e| VaultError::Io(format!("failed reading vault `{}`: {}", self.path.display(), e)))?;
        let header = peek_header(&blob)?;
        let loaded_anchor;
        let pillar2: &[u8; 32] = match explicit_pillar2 {
            Some(a) => a,
            None => {
                loaded_anchor = anchor::load_anchor(
                    &self.anchor_backend,
                    &self.path,
                    &header.vault_id_hex(),
                )?;
                &*loaded_anchor
            }
        };
        let (hdr, plaintext) = decrypt_rkv1(&blob, passphrase, pillar2)?;
        let doc: VaultDocument = serde_json::from_slice(&plaintext)
            .map_err(|_| VaultError::DecryptionFailed)?;
        Ok((hdr, doc))
    }

    /// Unlocks the vault and immediately re-seals every slot under an ephemeral in-memory key.
    pub fn open_sealed_runtime(
        &self,
        passphrase: &[u8],
        explicit_pillar2: Option<&[u8; 32]>,
    ) -> Result<SealedVaultRuntime, VaultError> {
        let (_hdr, doc) = self.open_document(passphrase, explicit_pillar2)?;
        SealedVaultRuntime::seal_document(doc)
    }

    fn save_document(
        &self,
        hdr: &Rkv1Header,
        doc: &VaultDocument,
        passphrase: &[u8],
        pillar2: &[u8; 32],
    ) -> Result<(), VaultError> {
        let plaintext = Zeroizing::new(
            serde_json::to_vec(doc)
                .map_err(|e| VaultError::CryptoFailure(format!("JSON serialize failed: {}", e)))?,
        );
        let blob = encrypt_rkv1(
            &plaintext,
            passphrase,
            pillar2,
            hdr.vault_id,
            hdr.pillar_flags,
            Argon2Params {
                m_cost_kib: hdr.argon2_m_cost,
                t_cost: hdr.argon2_t_cost,
                p_cost: hdr.argon2_p_cost,
            },
        )?;
        atomic_write_owner_only(&self.path, &blob)
    }

    pub fn add_slot(
        &self,
        passphrase: &[u8],
        explicit_pillar2: Option<&[u8; 32]>,
        mut config: SlotConfig,
        secret: Zeroizing<String>,
    ) -> Result<(), VaultError> {
        if secret.is_empty() {
            return Err(VaultError::SecretRejected("slot secret must not be empty".to_string()));
        }
        if secret.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(VaultError::SecretRejected(
                "slot secret must not contain CR, LF, or NUL".to_string(),
            ));
        }
        normalize_and_validate_slot_config(&mut config)?;

        if !self.path.exists() {
            return Err(VaultError::NotFound(self.path.display().to_string()));
        }
        let blob = fs::read(&self.path)
            .map_err(|e| VaultError::Io(format!("failed reading vault `{}`: {}", self.path.display(), e)))?;
        let peek = peek_header(&blob)?;
        let loaded_anchor;
        let pillar2: &[u8; 32] = match explicit_pillar2 {
            Some(a) => a,
            None => {
                loaded_anchor = anchor::load_anchor(
                    &self.anchor_backend,
                    &self.path,
                    &peek.vault_id_hex(),
                )?;
                &*loaded_anchor
            }
        };
        let (hdr, plaintext) = decrypt_rkv1(&blob, passphrase, pillar2)?;
        let mut doc: VaultDocument = serde_json::from_slice(&plaintext)
            .map_err(|_| VaultError::DecryptionFailed)?;

        let slot_name = config.slot.clone();
        doc.slots.insert(slot_name, SlotRecord { config, secret });
        self.save_document(&hdr, &doc, passphrase, pillar2)
    }

    pub fn remove_slot(
        &self,
        passphrase: &[u8],
        explicit_pillar2: Option<&[u8; 32]>,
        slot: &str,
    ) -> Result<(), VaultError> {
        if !self.path.exists() {
            return Err(VaultError::NotFound(self.path.display().to_string()));
        }
        let blob = fs::read(&self.path)
            .map_err(|e| VaultError::Io(format!("failed reading vault `{}`: {}", self.path.display(), e)))?;
        let peek = peek_header(&blob)?;
        let loaded_anchor;
        let pillar2: &[u8; 32] = match explicit_pillar2 {
            Some(a) => a,
            None => {
                loaded_anchor = anchor::load_anchor(
                    &self.anchor_backend,
                    &self.path,
                    &peek.vault_id_hex(),
                )?;
                &*loaded_anchor
            }
        };
        let (hdr, plaintext) = decrypt_rkv1(&blob, passphrase, pillar2)?;
        let mut doc: VaultDocument = serde_json::from_slice(&plaintext)
            .map_err(|_| VaultError::DecryptionFailed)?;
        if doc.slots.remove(slot).is_none() {
            return Err(VaultError::SlotNotFound(slot.to_string()));
        }
        self.save_document(&hdr, &doc, passphrase, pillar2)
    }

    /// Lists slot metadata (names, pinned hosts, port, methods, prefixes). NEVER returns secrets.
    pub fn list_slots(
        &self,
        passphrase: &[u8],
        explicit_pillar2: Option<&[u8; 32]>,
    ) -> Result<Vec<SlotConfig>, VaultError> {
        let (_hdr, doc) = self.open_document(passphrase, explicit_pillar2)?;
        Ok(doc.slots.into_values().map(|r| r.config).collect())
    }
}
