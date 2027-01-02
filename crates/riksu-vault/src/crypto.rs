use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::error::VaultError;

pub const RKV1_MAGIC: [u8; 4] = *b"RKV1";
pub const RKV1_VERSION: u16 = 1;
pub const RKV1_HEADER_LEN: usize = 90;

pub const PILLAR_FLAG_PASSPHRASE: u16 = 0x0001;
pub const PILLAR_FLAG_OS_KEYSTORE: u16 = 0x0002;
pub const PILLAR_FLAG_KEYFILE: u16 = 0x0004;

/// Reserved for future v0.3.0 multi-party ML-KEM wrapping.
pub const PQ_WRAP_ALG_NONE: u16 = 0;

pub const INFO_INNER_KEY: &[u8] = b"riksu.rkv1.inner.xchacha20poly1305";
pub const INFO_OUTER_KEY: &[u8] = b"riksu.rkv1.outer.aes256gcm";

/// Minimum Argon2id memory accepted when parsing headers (prevents downgrade attacks while
/// allowing lightweight test parameters of >= 8 MiB).
pub const MIN_ARGON2_M_COST_KIB: u32 = 8 * 1024;
pub const MAX_ARGON2_M_COST_KIB: u32 = 2 * 1024 * 1024;
pub const MAX_ARGON2_T_COST: u32 = 16;
pub const MAX_ARGON2_P_COST: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Argon2Params {
    /// Production defaults: 64 MiB RAM, 3 iterations, 1 lane (Argon2id v1.3).
    pub const fn production() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }

    /// Lightweight parameters strictly for automated tests (still >= MIN_ARGON2_M_COST_KIB).
    pub const fn for_testing() -> Self {
        Self {
            m_cost_kib: 8_192,
            t_cost: 1,
            p_cost: 1,
        }
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        if self.m_cost_kib < MIN_ARGON2_M_COST_KIB || self.m_cost_kib > MAX_ARGON2_M_COST_KIB {
            return Err(VaultError::InvalidHeader(format!(
                "argon2 m_cost_kib {} out of allowed bounds [{}..={}]",
                self.m_cost_kib, MIN_ARGON2_M_COST_KIB, MAX_ARGON2_M_COST_KIB
            )));
        }
        if self.t_cost == 0 || self.t_cost > MAX_ARGON2_T_COST {
            return Err(VaultError::InvalidHeader(format!(
                "argon2 t_cost {} out of allowed bounds [1..={}]",
                self.t_cost, MAX_ARGON2_T_COST
            )));
        }
        if self.p_cost == 0 || self.p_cost > MAX_ARGON2_P_COST {
            return Err(VaultError::InvalidHeader(format!(
                "argon2 p_cost {} out of allowed bounds [1..={}]",
                self.p_cost, MAX_ARGON2_P_COST
            )));
        }
        Ok(())
    }
}

/// Fixed 90-byte `RKV1` envelope header authenticated as AAD in BOTH AEAD layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rkv1Header {
    pub magic: [u8; 4],
    pub version: u16,
    pub pillar_flags: u16,
    pub pq_wrap_alg: u16,
    pub argon2_m_cost: u32,
    pub argon2_t_cost: u32,
    pub argon2_p_cost: u32,
    pub salt: [u8; 16],
    pub vault_id: [u8; 16],
    pub inner_nonce: [u8; 24],
    pub outer_nonce: [u8; 12],
}

impl Rkv1Header {
    pub fn to_bytes(&self) -> [u8; RKV1_HEADER_LEN] {
        let mut out = [0u8; RKV1_HEADER_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.version.to_be_bytes());
        out[6..8].copy_from_slice(&self.pillar_flags.to_be_bytes());
        out[8..10].copy_from_slice(&self.pq_wrap_alg.to_be_bytes());
        out[10..14].copy_from_slice(&self.argon2_m_cost.to_be_bytes());
        out[14..18].copy_from_slice(&self.argon2_t_cost.to_be_bytes());
        out[18..22].copy_from_slice(&self.argon2_p_cost.to_be_bytes());
        out[22..38].copy_from_slice(&self.salt);
        out[38..54].copy_from_slice(&self.vault_id);
        out[54..78].copy_from_slice(&self.inner_nonce);
        out[78..90].copy_from_slice(&self.outer_nonce);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() < RKV1_HEADER_LEN {
            return Err(VaultError::InvalidHeader(format!(
                "truncated RKV1 header: got {} bytes, need {}",
                bytes.len(),
                RKV1_HEADER_LEN
            )));
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != RKV1_MAGIC {
            return Err(VaultError::InvalidHeader("invalid magic (expected RKV1)".to_string()));
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != RKV1_VERSION {
            return Err(VaultError::InvalidHeader(format!(
                "unsupported RKV1 version {}",
                version
            )));
        }
        let pillar_flags = u16::from_be_bytes([bytes[6], bytes[7]]);
        if (pillar_flags & PILLAR_FLAG_PASSPHRASE) == 0 {
            return Err(VaultError::InvalidHeader(
                "missing required passphrase pillar flag".to_string(),
            ));
        }
        let known_mask = PILLAR_FLAG_PASSPHRASE | PILLAR_FLAG_OS_KEYSTORE | PILLAR_FLAG_KEYFILE;
        if (pillar_flags & !known_mask) != 0 {
            return Err(VaultError::InvalidHeader(format!(
                "unknown pillar flags 0x{:04x}",
                pillar_flags
            )));
        }
        let pq_wrap_alg = u16::from_be_bytes([bytes[8], bytes[9]]);
        if pq_wrap_alg != PQ_WRAP_ALG_NONE {
            return Err(VaultError::InvalidHeader(format!(
                "unsupported pq_wrap_alg {} (reserved for v0.3.0)",
                pq_wrap_alg
            )));
        }
        let argon2_m_cost = u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
        let argon2_t_cost = u32::from_be_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
        let argon2_p_cost = u32::from_be_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
        Argon2Params {
            m_cost_kib: argon2_m_cost,
            t_cost: argon2_t_cost,
            p_cost: argon2_p_cost,
        }
        .validate()?;

        let mut salt = [0u8; 16];
        let mut vault_id = [0u8; 16];
        let mut inner_nonce = [0u8; 24];
        let mut outer_nonce = [0u8; 12];
        salt.copy_from_slice(&bytes[22..38]);
        vault_id.copy_from_slice(&bytes[38..54]);
        inner_nonce.copy_from_slice(&bytes[54..78]);
        outer_nonce.copy_from_slice(&bytes[78..90]);

        Ok(Self {
            magic,
            version,
            pillar_flags,
            pq_wrap_alg,
            argon2_m_cost,
            argon2_t_cost,
            argon2_p_cost,
            salt,
            vault_id,
            inner_nonce,
            outer_nonce,
        })
    }

    pub fn vault_id_hex(&self) -> String {
        let mut s = String::with_capacity(32);
        for b in self.vault_id {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }
}

pub fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, VaultError> {
    let mut buf = Zeroizing::new([0u8; N]);
    getrandom::getrandom(&mut *buf).map_err(|e| VaultError::RandomFailure(e.to_string()))?;
    Ok(buf)
}

/// Derives two independent 256-bit keys (`K_inner`, `K_outer`) using
/// Pillar 1 = Argon2id(passphrase, salt) and Pillar 2 = 32-byte anchor,
/// combined via domain-separated HKDF-SHA-512 over `Pillar1 || Pillar2`.
pub fn derive_dual_keys(
    passphrase: &[u8],
    pillar2: &[u8; 32],
    header: &Rkv1Header,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), VaultError> {
    let params = Params::new(
        header.argon2_m_cost,
        header.argon2_t_cost,
        header.argon2_p_cost,
        Some(32),
    )
    .map_err(|e| VaultError::CryptoFailure(format!("invalid Argon2id params: {}", e)))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut pillar1 = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, &header.salt, &mut *pillar1)
        .map_err(|e| VaultError::CryptoFailure(format!("Argon2id failed: {}", e)))?;

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[0..32].copy_from_slice(&*pillar1);
    ikm[32..64].copy_from_slice(pillar2);

    let hk = Hkdf::<Sha512>::new(Some(&header.salt), &*ikm);
    let mut k_inner = Zeroizing::new([0u8; 32]);
    let mut k_outer = Zeroizing::new([0u8; 32]);

    hk.expand(INFO_INNER_KEY, &mut *k_inner)
        .map_err(|e| VaultError::CryptoFailure(format!("HKDF inner expand failed: {}", e)))?;
    hk.expand(INFO_OUTER_KEY, &mut *k_outer)
        .map_err(|e| VaultError::CryptoFailure(format!("HKDF outer expand failed: {}", e)))?;

    Ok((k_inner, k_outer))
}

/// Encrypts plaintext using dual-AEAD cascade:
///   1. `XChaCha20-Poly1305(K_inner, fresh_24B_nonce, aad=header)`
///   2. `AES-256-GCM(K_outer, fresh_12B_nonce, aad=header)`
/// Returns `header_bytes || outer_ciphertext`.
pub fn encrypt_rkv1(
    plaintext: &[u8],
    passphrase: &[u8],
    pillar2: &[u8; 32],
    vault_id: [u8; 16],
    pillar_flags: u16,
    params: Argon2Params,
) -> Result<Vec<u8>, VaultError> {
    params.validate()?;
    let salt = random_bytes::<16>()?;
    let inner_nonce = random_bytes::<24>()?;
    let outer_nonce = random_bytes::<12>()?;

    let header = Rkv1Header {
        magic: RKV1_MAGIC,
        version: RKV1_VERSION,
        pillar_flags: pillar_flags | PILLAR_FLAG_PASSPHRASE,
        pq_wrap_alg: PQ_WRAP_ALG_NONE,
        argon2_m_cost: params.m_cost_kib,
        argon2_t_cost: params.t_cost,
        argon2_p_cost: params.p_cost,
        salt: *salt,
        vault_id,
        inner_nonce: *inner_nonce,
        outer_nonce: *outer_nonce,
    };
    let aad = header.to_bytes();

    let (k_inner, k_outer) = derive_dual_keys(passphrase, pillar2, &header)?;

    let inner_cipher = XChaCha20Poly1305::new_from_slice(&*k_inner)
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    let inner_ct = Zeroizing::new(
        inner_cipher
            .encrypt(
                XNonce::from_slice(&header.inner_nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::CryptoFailure("inner AEAD encrypt failed".to_string()))?,
    );

    let outer_cipher = Aes256Gcm::new_from_slice(&*k_outer)
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    let outer_ct = outer_cipher
        .encrypt(
            AesNonce::from_slice(&header.outer_nonce),
            Payload {
                msg: inner_ct.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::CryptoFailure("outer AEAD encrypt failed".to_string()))?;

    let mut blob = Vec::with_capacity(RKV1_HEADER_LEN + outer_ct.len());
    blob.extend_from_slice(&aad);
    blob.extend_from_slice(&outer_ct);
    Ok(blob)
}

/// Peeks the `RKV1` header without decrypting (used to locate OS keystore anchor by `vault_id`).
pub fn peek_header(blob: &[u8]) -> Result<Rkv1Header, VaultError> {
    Rkv1Header::from_bytes(blob)
}

/// Decrypts an `RKV1` blob, validating header integrity as AAD on BOTH AEAD layers.
pub fn decrypt_rkv1(
    blob: &[u8],
    passphrase: &[u8],
    pillar2: &[u8; 32],
) -> Result<(Rkv1Header, Zeroizing<Vec<u8>>), VaultError> {
    let header = Rkv1Header::from_bytes(blob)?;
    let aad = &blob[0..RKV1_HEADER_LEN];
    let outer_ct = &blob[RKV1_HEADER_LEN..];
    if outer_ct.len() < 32 {
        return Err(VaultError::DecryptionFailed);
    }

    let (k_inner, k_outer) = derive_dual_keys(passphrase, pillar2, &header)?;

    let outer_cipher = Aes256Gcm::new_from_slice(&*k_outer)
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    let inner_ct = Zeroizing::new(
        outer_cipher
            .decrypt(
                AesNonce::from_slice(&header.outer_nonce),
                Payload {
                    msg: outer_ct,
                    aad,
                },
            )
            .map_err(|_| VaultError::DecryptionFailed)?,
    );

    let inner_cipher = XChaCha20Poly1305::new_from_slice(&*k_inner)
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    let plaintext = Zeroizing::new(
        inner_cipher
            .decrypt(
                XNonce::from_slice(&header.inner_nonce),
                Payload {
                    msg: inner_ct.as_slice(),
                    aad,
                },
            )
            .map_err(|_| VaultError::DecryptionFailed)?,
    );

    Ok((header, plaintext))
}
