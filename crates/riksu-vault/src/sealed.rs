use std::collections::BTreeMap;
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::random_bytes;
use crate::error::VaultError;
use crate::schema::{SlotConfig, VaultDocument};

/// Individual slot kept sealed in RAM under an ephemeral per-run key.
struct SealedSlot {
    config: SlotConfig,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

impl Zeroize for SealedSlot {
    fn zeroize(&mut self) {
        self.nonce.zeroize();
        self.ciphertext.zeroize();
    }
}

impl Drop for SealedSlot {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Runtime credential container ensuring plaintext secrets are NEVER kept idle in memory.
/// Every slot is sealed under a fresh ephemeral CSPRNG key (`XChaCha20-Poly1305`, AAD = slot name),
/// and decrypted solely for the duration of a single outbound header injection before immediate zeroization.
pub struct SealedVaultRuntime {
    ephemeral_key: Zeroizing<[u8; 32]>,
    slots: BTreeMap<String, SealedSlot>,
}

impl fmt::Debug for SealedVaultRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedVaultRuntime")
            .field("ephemeral_key", &"[REDACTED]")
            .field("slot_count", &self.slots.len())
            .finish()
    }
}

impl Drop for SealedVaultRuntime {
    fn drop(&mut self) {
        self.slots.clear();
        self.ephemeral_key.zeroize();
    }
}

impl SealedVaultRuntime {
    /// Seals a decrypted `VaultDocument` into ephemeral RAM slots and immediately zeroizes `doc`.
    pub fn seal_document(mut doc: VaultDocument) -> Result<Self, VaultError> {
        let ephemeral_key = random_bytes::<32>()?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*ephemeral_key)
            .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;

        let mut sealed = BTreeMap::new();
        for (name, record) in std::mem::take(&mut doc.slots) {
            let nonce = random_bytes::<24>()?;
            let ct = cipher
                .encrypt(
                    XNonce::from_slice(&*nonce),
                    Payload {
                        msg: record.secret.as_bytes(),
                        aad: name.as_bytes(),
                    },
                )
                .map_err(|_| VaultError::CryptoFailure("failed sealing runtime slot".to_string()))?;
            sealed.insert(
                name,
                SealedSlot {
                    config: record.config,
                    nonce: *nonce,
                    ciphertext: ct,
                },
            );
            // `record` drops and zeroizes immediately at end of loop iteration.
        }
        doc.zeroize();

        Ok(Self {
            ephemeral_key,
            slots: sealed,
        })
    }

    pub fn slot_config(&self, slot: &str) -> Option<&SlotConfig> {
        self.slots.get(slot).map(|s| &s.config)
    }

    pub fn list_slots(&self) -> Vec<&SlotConfig> {
        self.slots.values().map(|s| &s.config).collect()
    }

    pub fn slot_names(&self) -> Vec<String> {
        self.slots.keys().cloned().collect()
    }

    /// Temporarily unseals a single target slot secret into a `Zeroizing<String>`.
    /// Caller MUST drop it immediately after header injection and scrubber creation.
    pub fn unseal_slot(&self, slot: &str) -> Result<Zeroizing<String>, VaultError> {
        let entry = self
            .slots
            .get(slot)
            .ok_or_else(|| VaultError::SlotNotFound(slot.to_string()))?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*self.ephemeral_key)
            .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
        let pt_bytes = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&entry.nonce),
                    Payload {
                        msg: &entry.ciphertext,
                        aad: slot.as_bytes(),
                    },
                )
                .map_err(|_| VaultError::DecryptionFailed)?,
        );
        let pt_str = String::from_utf8(pt_bytes.to_vec())
            .map_err(|_| VaultError::DecryptionFailed)?;
        Ok(Zeroizing::new(pt_str))
    }

    /// Checks whether a candidate string matches any sealed slot secret using constant-time checks.
    /// Used solely during child environment scrubbing at startup (never logged).
    pub fn matches_any_secret(&self, candidate: &str) -> bool {
        use subtle::ConstantTimeEq;
        if candidate.is_empty() {
            return false;
        }
        let cand_bytes = candidate.as_bytes();
        for name in self.slots.keys() {
            if let Ok(secret) = self.unseal_slot(name) {
                let sec_bytes = secret.as_bytes();
                if sec_bytes.len() == cand_bytes.len() && bool::from(sec_bytes.ct_eq(cand_bytes)) {
                    return true;
                }
            }
        }
        false
    }

    /// Debug helper for tests confirming raw secret bytes are absent from sealed slot ciphertexts.
    #[cfg(feature = "test-inspect")]
    pub fn raw_sealed_bytes(&self, slot: &str) -> Option<&[u8]> {
        self.slots.get(slot).map(|s| s.ciphertext.as_slice())
    }
}
