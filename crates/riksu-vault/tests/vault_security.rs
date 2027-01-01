use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use riksu_vault::{
    decrypt_rkv1, dpapi_anchor_file_path, encrypt_rkv1, parse_recovery_key, AnchorBackend,
    Argon2Params, InjectMode, SlotPreset, VaultError, VaultStore, RKV1_HEADER_LEN, RKV1_MAGIC,
};
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), n));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn rkv1_tampering_any_header_byte_fails_decryption() {
    let pass = b"correct-horse-battery-staple";
    let pillar2 = [0x42u8; 32];
    let vault_id = [0x11u8; 16];
    let plaintext = br#"{"hello":"secret-payload"}"#;

    let blob = encrypt_rkv1(
        plaintext,
        pass,
        &pillar2,
        vault_id,
        0x0004,
        Argon2Params::for_testing(),
    )
    .expect("encrypt succeeds");
    assert_eq!(&blob[0..4], &RKV1_MAGIC);

    // Sanity check: unmodified decrypts cleanly.
    let (_hdr, pt) = decrypt_rkv1(&blob, pass, &pillar2).expect("valid decrypt");
    assert_eq!(pt.as_slice(), plaintext);

    // Tamper with every single byte of the 90-byte RKV1 header (authenticated as AAD in both AEAD layers).
    for idx in 0..RKV1_HEADER_LEN {
        let mut tampered = blob.clone();
        tampered[idx] ^= 0x01;
        assert!(
            decrypt_rkv1(&tampered, pass, &pillar2).is_err(),
            "tampering header byte {} MUST fail decryption",
            idx
        );
    }

    // Tamper with ciphertext / auth tag bytes.
    for idx in RKV1_HEADER_LEN..blob.len() {
        let mut tampered = blob.clone();
        tampered[idx] ^= 0x80;
        assert_eq!(
            decrypt_rkv1(&tampered, pass, &pillar2),
            Err(VaultError::DecryptionFailed),
            "tampering ciphertext/tag byte {} MUST fail decryption",
            idx
        );
    }
}

#[test]
fn rkv1_wrong_passphrase_or_wrong_pillar2_fails() {
    let pass = b"my-strong-passphrase";
    let pillar2 = [0xABu8; 32];
    let blob = encrypt_rkv1(
        b"sensitive-key",
        pass,
        &pillar2,
        [0x22u8; 16],
        0x0004,
        Argon2Params::for_testing(),
    )
    .expect("encrypt");

    // Wrong passphrase, right anchor.
    assert_eq!(
        decrypt_rkv1(&blob, b"wrong-passphrase", &pillar2),
        Err(VaultError::DecryptionFailed)
    );
    // Right passphrase, wrong anchor.
    let mut bad_anchor = pillar2;
    bad_anchor[0] ^= 0x01;
    assert_eq!(
        decrypt_rkv1(&blob, pass, &bad_anchor),
        Err(VaultError::DecryptionFailed)
    );
}

#[test]
fn rkv1_fresh_nonces_and_salt_every_write() {
    let pass = b"same-pass";
    let pillar2 = [0x77u8; 32];
    let a = encrypt_rkv1(
        b"same-plaintext",
        pass,
        &pillar2,
        [0x33u8; 16],
        0x0004,
        Argon2Params::for_testing(),
    )
    .expect("encrypt a");
    let b = encrypt_rkv1(
        b"same-plaintext",
        pass,
        &pillar2,
        [0x33u8; 16],
        0x0004,
        Argon2Params::for_testing(),
    )
    .expect("encrypt b");

    assert_ne!(&a[22..38], &b[22..38], "salt must be fresh");
    assert_ne!(&a[54..78], &b[54..78], "inner XChaCha20 nonce must be fresh");
    assert_ne!(&a[78..90], &b[78..90], "outer AES-GCM nonce must be fresh");
    assert_ne!(a, b);
}

#[test]
fn vault_store_keyfile_lifecycle_recovery_and_atomic_persistence() {
    let dir = temp_dir("riksu_vault_life");
    let vault_path = dir.join(".riksu/vault.enc");
    let keyfile_path = dir.join("anchor.key");

    let store = VaultStore::new(vault_path.clone(), AnchorBackend::Keyfile(keyfile_path.clone()))
        .with_argon2_params(Argon2Params::for_testing());
    let pass = b"vault-master-pass";

    let init = store.init(pass, false).expect("vault init");
    assert!(vault_path.exists());
    assert!(keyfile_path.exists());
    assert!(store.init(pass, false).is_err(), "init without --force must fail");

    let secret_val = "sk-test-vault-secret-9876543210abcdef";
    let cfg = SlotPreset::OpenAi
        .build_config(
            "OPENAI_API_KEY",
            Vec::new(),
            None,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            false,
        )
        .expect("openai preset");
    assert!(!cfg.allow_private_network);
    assert_eq!(cfg.hosts, vec!["api.openai.com"]);

    store
        .add_slot(pass, None, cfg, Zeroizing::new(secret_val.to_string()))
        .expect("add slot");

    // Repeated atomic updates must leave valid vault and zero orphan temp files.
    for i in 0..5 {
        let c = SlotPreset::Anthropic
            .build_config(
                "ANTHROPIC_API_KEY",
                Vec::new(),
                None,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
            )
            .expect("anthropic preset");
        store
            .add_slot(pass, None, c, Zeroizing::new(format!("sk-ant-iter-{}", i)))
            .expect("update slot");
    }

    let entries: Vec<String> = fs::read_dir(vault_path.parent().unwrap())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        !entries.iter().any(|n| n.contains(".tmp.")),
        "no orphan temp files allowed: {:?}",
        entries
    );

    // Ensure disk ciphertext never contains plaintext secret.
    let disk_bytes = fs::read(&vault_path).expect("read vault.enc");
    let disk_str = String::from_utf8_lossy(&disk_bytes);
    assert!(!disk_str.contains(secret_val));
    assert!(!disk_str.contains("OPENAI_API_KEY"));

    // Recovery key works even if keyfile is deleted!
    fs::remove_file(&keyfile_path).expect("delete keyfile");
    assert!(store.list_slots(pass, None).is_err(), "missing keyfile must fail unlock");

    let recovered_anchor = parse_recovery_key(init.recovery_key.as_str()).expect("parse recovery key");
    let listed = store
        .list_slots(pass, Some(&recovered_anchor))
        .expect("unlock via recovery key");
    assert_eq!(listed.len(), 2);

    // Sealed runtime must keep slots encrypted in RAM.
    let sealed = store
        .open_sealed_runtime(pass, Some(&recovered_anchor))
        .expect("open sealed runtime");
    assert_eq!(sealed.unseal_slot("OPENAI_API_KEY").unwrap().as_str(), secret_val);
    assert_eq!(sealed.unseal_slot("ANTHROPIC_API_KEY").unwrap().as_str(), "sk-ant-iter-4");
    assert!(sealed.matches_any_secret(secret_val));
    assert!(!sealed.matches_any_secret("unrelated"));

    #[cfg(feature = "test-inspect")]
    {
        let raw_ct = sealed.raw_sealed_bytes("OPENAI_API_KEY").unwrap();
        assert!(
            !raw_ct.windows(secret_val.len()).any(|w| w == secret_val.as_bytes()),
            "sealed runtime must not hold plaintext secret bytes"
        );
    }

    // Remove slot.
    store
        .remove_slot(pass, Some(&recovered_anchor), "ANTHROPIC_API_KEY")
        .expect("remove slot");
    let listed_after = store.list_slots(pass, Some(&recovered_anchor)).expect("list after remove");
    assert_eq!(listed_after.len(), 1);
    assert_eq!(listed_after[0].slot, "OPENAI_API_KEY");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn vault_store_windows_dpapi_os_keystore_roundtrip() {
    let dir = temp_dir("riksu_vault_dpapi");
    let vault_path = dir.join(".riksu/vault.enc");
    let store = VaultStore::new(vault_path.clone(), AnchorBackend::OsKeystore)
        .with_argon2_params(Argon2Params::for_testing());
    let pass = b"dpapi-passphrase";
    let init = store.init(pass, false).expect("dpapi init");
    let cfg = SlotPreset::Gemini
        .build_config("GEMINI_API_KEY", Vec::new(), None, None, Vec::new(), Vec::new(), Vec::new(), false)
        .expect("gemini preset");
    store
        .add_slot(pass, None, cfg, Zeroizing::new("AIzaSyFakeTestKey12345".to_string()))
        .expect("add gemini slot");

    let sealed = store.open_sealed_runtime(pass, None).expect("open via dpapi");
    assert_eq!(sealed.unseal_slot("GEMINI_API_KEY").unwrap().as_str(), "AIzaSyFakeTestKey12345");
    assert!(parse_recovery_key(init.recovery_key.as_str()).is_ok());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn all_presets_and_validation_rules() {
    // Default allow_private_network MUST be false for every preset including openship/openshift.
    for (preset, hosts) in [
        (SlotPreset::OpenAi, vec![]),
        (SlotPreset::Anthropic, vec![]),
        (SlotPreset::Gemini, vec![]),
        (SlotPreset::OpenCode, vec![]),
        (SlotPreset::OpenShip, vec!["openship.internal".to_string()]),
        (SlotPreset::OpenShift, vec!["api.cluster.local".to_string()]),
        (SlotPreset::Custom, vec!["api.example.com".to_string()]),
    ] {
        let cfg = preset
            .build_config("TEST_SLOT", hosts, None, None, Vec::new(), Vec::new(), Vec::new(), false)
            .expect("preset valid");
        assert!(!cfg.allow_private_network, "{:?} must default allow_private_network=false", preset);
    }

    // Wildcard hosts must be rejected.
    assert!(SlotPreset::Custom
        .build_config(
            "WILD",
            vec!["*.openai.com".to_string()],
            None,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            false
        )
        .is_err());

    // Userinfo / scheme in host must be rejected.
    assert!(SlotPreset::Custom
        .build_config(
            "BAD",
            vec!["api.openai.com@evil.com".to_string()],
            None,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            false
        )
        .is_err());

    // Path traversal prefix must be rejected.
    assert!(SlotPreset::Custom
        .build_config(
            "TRAV",
            vec!["api.example.com".to_string()],
            None,
            Some(InjectMode::QueryParam { name: "key".to_string() }),
            vec!["GET".to_string()],
            vec!["/v1/../admin".to_string()],
            Vec::new(),
            false
        )
        .is_err());

    // Forbidden header in extra_safe_headers must be rejected.
    assert!(SlotPreset::Custom
        .build_config(
            "HDR",
            vec!["api.example.com".to_string()],
            None,
            None,
            Vec::new(),
            Vec::new(),
            vec!["Authorization".to_string()],
            false
        )
        .is_err());
}

#[test]
fn vault_force_reset_rotates_anchor_invalidates_old_ciphertext_and_preserves_other_vaults() {
    // 1. Keyfile backend reset & isolation (cross-platform).
    let dir_a = temp_dir("riksu_vault_reset_a");
    let dir_b = temp_dir("riksu_vault_reset_b");
    let vault_a = dir_a.join(".riksu/vault.enc");
    let keyfile_a = dir_a.join("anchor_a.key");
    let vault_b = dir_b.join(".riksu/vault.enc");
    let keyfile_b = dir_b.join("anchor_b.key");

    let store_a = VaultStore::new(vault_a.clone(), AnchorBackend::Keyfile(keyfile_a.clone()))
        .with_argon2_params(Argon2Params::for_testing());
    let store_b = VaultStore::new(vault_b.clone(), AnchorBackend::Keyfile(keyfile_b.clone()))
        .with_argon2_params(Argon2Params::for_testing());

    let old_pass = b"old-passphrase-alpha";
    let new_pass = b"new-passphrase-beta";
    let pass_b = b"unrelated-vault-b-pass";

    let init_a_old = store_a.init(old_pass, false).expect("init vault a");
    let _init_b = store_b.init(pass_b, false).expect("init vault b");

    let cfg_openai = SlotPreset::OpenAi
        .build_config("OPENAI_API_KEY", Vec::new(), None, None, Vec::new(), Vec::new(), Vec::new(), false)
        .expect("openai preset");
    let cfg_anthropic = SlotPreset::Anthropic
        .build_config("ANTHROPIC_API_KEY", Vec::new(), None, None, Vec::new(), Vec::new(), Vec::new(), false)
        .expect("anthropic preset");

    store_a
        .add_slot(old_pass, None, cfg_openai.clone(), Zeroizing::new("sk-old-vault-a-dummy".to_string()))
        .expect("add slot to vault a");
    store_b
        .add_slot(pass_b, None, cfg_anthropic.clone(), Zeroizing::new("sk-vault-b-stays-intact".to_string()))
        .expect("add slot to vault b");

    let old_blob_a = fs::read(&vault_a).expect("read old vault a");
    let old_rec_a = parse_recovery_key(init_a_old.recovery_key.as_str()).expect("old rec a");

    // Empty passphrase must NOT destroy existing vault even with force=true.
    assert!(store_a.init(b"", true).is_err());
    assert_eq!(fs::read(&vault_a).expect("vault a untouched"), old_blob_a);

    // Without force, init must fail with helpful recovery + --force guidance.
    let err = store_a.init(new_pass, false).expect_err("init without force must fail");
    let err_msg = err.to_string();
    assert!(err_msg.contains("rkv1-rec-"), "missing recovery guidance: {}", err_msg);
    assert!(err_msg.contains("riksu vault init --force"), "missing --force guidance: {}", err_msg);

    // Clean --force reset rotates vault_id, keyfile anchor, and recovery key.
    let init_a_new = store_a.init(new_pass, true).expect("force reset vault a");
    assert_ne!(init_a_new.vault_id_hex, init_a_old.vault_id_hex);
    assert_ne!(init_a_new.recovery_key.as_str(), init_a_old.recovery_key.as_str());
    let new_rec_a = parse_recovery_key(init_a_new.recovery_key.as_str()).expect("new rec a");
    assert_ne!(&*new_rec_a, &*old_rec_a);

    // Old ciphertext cannot be decrypted with new passphrase/anchor, and new vault rejects old credentials.
    assert_eq!(decrypt_rkv1(&old_blob_a, new_pass, &new_rec_a), Err(VaultError::DecryptionFailed));
    assert!(store_a.list_slots(old_pass, Some(&old_rec_a)).is_err());
    assert!(store_a.list_slots(old_pass, None).is_err());

    // Brand-new vault is empty and cleanly accepts + unseals new slots.
    assert!(store_a.list_slots(new_pass, None).expect("list empty reset vault").is_empty());
    store_a
        .add_slot(new_pass, None, cfg_openai, Zeroizing::new("sk-new-vault-a-dummy".to_string()))
        .expect("add new slot");
    let sealed_a = store_a.open_sealed_runtime(new_pass, None).expect("open reset vault a");
    assert_eq!(sealed_a.unseal_slot("OPENAI_API_KEY").unwrap().as_str(), "sk-new-vault-a-dummy");

    // Unrelated Vault B remains completely untouched and readable.
    let sealed_b = store_b.open_sealed_runtime(pass_b, None).expect("vault b still opens");
    assert_eq!(sealed_b.unseal_slot("ANTHROPIC_API_KEY").unwrap().as_str(), "sk-vault-b-stays-intact");

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);

    // 2. Windows DPAPI OS keystore anchor rotation & scoped sibling isolation.
    #[cfg(windows)]
    {
        let os_dir_a = temp_dir("riksu_vault_dpapi_reset_a");
        let os_dir_b = temp_dir("riksu_vault_dpapi_reset_b");
        let os_vault_a = os_dir_a.join(".riksu/vault.enc");
        let os_vault_b = os_dir_b.join(".riksu/vault.enc");

        let os_store_a = VaultStore::new(os_vault_a.clone(), AnchorBackend::OsKeystore)
            .with_argon2_params(Argon2Params::for_testing());
        let os_store_b = VaultStore::new(os_vault_b.clone(), AnchorBackend::OsKeystore)
            .with_argon2_params(Argon2Params::for_testing());

        let old_a = os_store_a.init(old_pass, false).expect("dpapi init a");
        let init_b = os_store_b.init(pass_b, false).expect("dpapi init b");

        let old_anchor_a = dpapi_anchor_file_path(&os_vault_a, &old_a.vault_id_hex);
        let anchor_b = dpapi_anchor_file_path(&os_vault_b, &init_b.vault_id_hex);
        assert!(old_anchor_a.exists());
        assert!(anchor_b.exists());

        let old_bytes = fs::read(&os_vault_a).expect("read old dpapi vault a");
        let new_a = os_store_a.init(new_pass, true).expect("dpapi force reset a");
        let new_anchor_a = dpapi_anchor_file_path(&os_vault_a, &new_a.vault_id_hex);

        assert!(!old_anchor_a.exists(), "stale DPAPI anchor must be deleted on --force");
        assert!(new_anchor_a.exists(), "fresh DPAPI anchor must be created on --force");
        assert!(anchor_b.exists(), "unrelated Vault B DPAPI anchor must be preserved");
        assert_ne!(new_a.vault_id_hex, old_a.vault_id_hex);

        let new_rec = parse_recovery_key(new_a.recovery_key.as_str()).expect("new dpapi rec");
        assert_eq!(decrypt_rkv1(&old_bytes, new_pass, &new_rec), Err(VaultError::DecryptionFailed));

        let cfg = SlotPreset::Gemini
            .build_config("GEMINI_API_KEY", Vec::new(), None, None, Vec::new(), Vec::new(), Vec::new(), false)
            .expect("gemini preset");
        os_store_a
            .add_slot(new_pass, None, cfg.clone(), Zeroizing::new("AIzaSyNewResetKey".to_string()))
            .expect("add slot after dpapi reset");
        os_store_b
            .add_slot(pass_b, None, cfg, Zeroizing::new("AIzaSySiblingKey".to_string()))
            .expect("add slot to sibling vault b");

        assert_eq!(
            os_store_a.open_sealed_runtime(new_pass, None).unwrap().unseal_slot("GEMINI_API_KEY").unwrap().as_str(),
            "AIzaSyNewResetKey"
        );
        assert_eq!(
            os_store_b.open_sealed_runtime(pass_b, None).unwrap().unseal_slot("GEMINI_API_KEY").unwrap().as_str(),
            "AIzaSySiblingKey"
        );

        let _ = fs::remove_dir_all(&os_dir_a);
        let _ = fs::remove_dir_all(&os_dir_b);
    }
}
