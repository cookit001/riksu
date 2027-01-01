use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), n));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_with_stdin(bin: &str, args: &[&str], input: &str) -> std::process::Output {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn riksu");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait riksu")
}

#[test]
fn cli_rejects_raw_secret_flags_and_supports_vault_lifecycle_and_gate_info() {
    let bin = env!("CARGO_BIN_EXE_riksu");
    let dir = temp_dir("riksu_cli_vault_gate");
    let vault = dir.join(".riksu/vault.enc");
    let keyfile = dir.join("anchor.key");
    let vault_s = vault.to_str().unwrap();
    let kf_s = keyfile.to_str().unwrap();

    // 1. Raw secret/passphrase CLI flags MUST be rejected before touching disk.
    for (sub, bad_args) in [
        ("vault", vec!["vault", "add", "OPENAI_API_KEY", "--preset", "openai", "--secret", "sk-leak"]),
        ("vault", vec!["vault", "init", "--passphrase", "my-pass"]),
        ("vault", vec!["vault", "add", "OPENAI_API_KEY", "--api-key", "sk-leak"]),
        ("gate", vec!["gate", "exec", "--policy", "agent.rk", "--passphrase", "my-pass", "--", "echo"]),
        ("gate", vec!["gate", "exec", "--policy", "agent.rk", "--token", "tok", "--", "echo"]),
    ] {
        let out = Command::new(bin).args(&bad_args).output().expect("run riksu");
        assert!(!out.status.success(), "{} {:?} must fail", sub, bad_args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("NEVER accepted via CLI"),
            "unexpected stderr for {:?}: {}",
            bad_args,
            stderr
        );
    }

    // 2. `riksu gate info` reports active TLS provider honestly.
    let info_out = Command::new(bin).args(["gate", "info"]).output().expect("gate info");
    assert!(info_out.status.success());
    let info_stdout = String::from_utf8_lossy(&info_out.stdout);
    assert!(
        info_stdout.contains("aws-lc-rs (hybrid PQ X25519MLKEM768 preferred)")
            || info_stdout.contains("ring"),
        "unexpected gate info: {}",
        info_stdout
    );

    // 3. `riksu vault init -> add -> list (no secrets!) -> remove` using --keyfile and stdin.
    let pass = "cli-vault-passphrase-123";
    let secret = "sk-cli-super-secret-value-never-print";

    let init_out = run_with_stdin(
        bin,
        &["vault", "init", "--vault", vault_s, "--keyfile", kf_s],
        &format!("{}\n", pass),
    );
    assert!(init_out.status.success(), "init failed: {}", String::from_utf8_lossy(&init_out.stderr));
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    assert!(init_stdout.contains("rkv1-rec-"), "expected one-time recovery key");

    let add_out = run_with_stdin(
        bin,
        &[
            "vault", "add", "OPENAI_API_KEY", "--preset", "openai",
            "--vault", vault_s, "--keyfile", kf_s,
        ],
        &format!("{}\n{}\n", pass, secret),
    );
    assert!(add_out.status.success(), "add failed: {}", String::from_utf8_lossy(&add_out.stderr));
    assert!(!String::from_utf8_lossy(&add_out.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&add_out.stderr).contains(secret));

    let list_out = run_with_stdin(
        bin,
        &["vault", "list", "--vault", vault_s, "--keyfile", kf_s],
        &format!("{}\n", pass),
    );
    assert!(list_out.status.success(), "list failed: {}", String::from_utf8_lossy(&list_out.stderr));
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("OPENAI_API_KEY"));
    assert!(list_stdout.contains("api.openai.com"));
    assert!(!list_stdout.contains(secret), "vault list MUST NEVER print secrets");

    let rm_out = run_with_stdin(
        bin,
        &["vault", "remove", "OPENAI_API_KEY", "--vault", vault_s, "--keyfile", kf_s],
        &format!("{}\n", pass),
    );
    assert!(rm_out.status.success(), "remove failed: {}", String::from_utf8_lossy(&rm_out.stderr));

    let list_empty = run_with_stdin(
        bin,
        &["vault", "list", "--vault", vault_s, "--keyfile", kf_s],
        &format!("{}\n", pass),
    );
    assert!(list_empty.status.success());
    assert!(String::from_utf8_lossy(&list_empty.stdout).contains("(vault is empty)"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_vault_init_force_yes_clean_reset_and_scoped_anchor_isolation() {
    let bin = env!("CARGO_BIN_EXE_riksu");
    let dir_a = temp_dir("riksu_cli_force_reset_a");
    let dir_b = temp_dir("riksu_cli_force_reset_b");
    let vault_a = dir_a.join(".riksu/vault.enc");
    let keyfile_a = dir_a.join("anchor_a.key");
    let vault_b = dir_b.join(".riksu/vault.enc");
    let keyfile_b = dir_b.join("anchor_b.key");

    let va = vault_a.to_str().unwrap();
    let ka = keyfile_a.to_str().unwrap();
    let vb = vault_b.to_str().unwrap();
    let kb = keyfile_b.to_str().unwrap();

    let extract_field = |stdout: &str, prefix: &str| -> String {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(prefix).map(|v| v.trim().to_string()))
            .unwrap_or_default()
    };

    // 1. Keyfile mode: init A and B, add slots to both.
    let init_a1 = run_with_stdin(bin, &["vault", "init", "--vault", va, "--keyfile", ka], "old-pass-a\n");
    assert!(init_a1.status.success(), "init a1 failed: {}", String::from_utf8_lossy(&init_a1.stderr));
    let id_a1 = extract_field(&String::from_utf8_lossy(&init_a1.stdout), "Vault ID: ");
    let rec_a1 = String::from_utf8_lossy(&init_a1.stdout)
        .lines()
        .find(|l| l.starts_with("rkv1-rec-"))
        .unwrap_or("")
        .to_string();
    assert!(!id_a1.is_empty() && rec_a1.starts_with("rkv1-rec-"));

    let init_b = run_with_stdin(bin, &["vault", "init", "--vault", vb, "--keyfile", kb], "pass-b\n");
    assert!(init_b.status.success());

    let add_a1 = run_with_stdin(
        bin,
        &["vault", "add", "OPENAI_API_KEY", "--preset", "openai", "--vault", va, "--keyfile", ka],
        "old-pass-a\nsk-old-dummy-a\n",
    );
    assert!(add_a1.status.success());
    let add_b = run_with_stdin(
        bin,
        &["vault", "add", "ANTHROPIC_API_KEY", "--preset", "anthropic", "--vault", vb, "--keyfile", kb],
        "pass-b\nsk-dummy-b\n",
    );
    assert!(add_b.status.success());

    // 2. Re-init without --force must fail with helpful recovery & --force instructions, leaving vault A intact.
    let old_bytes_a = fs::read(&vault_a).expect("read old vault a");
    let no_force = run_with_stdin(bin, &["vault", "init", "--vault", va, "--keyfile", ka], "new-pass-a\n");
    assert!(!no_force.status.success(), "vault init without --force must fail");
    let nf_err = String::from_utf8_lossy(&no_force.stderr);
    assert!(nf_err.contains("rkv1-rec-"), "missing recovery hint: {}", nf_err);
    assert!(nf_err.contains("riksu vault init --force"), "missing --force hint: {}", nf_err);
    assert_eq!(fs::read(&vault_a).unwrap(), old_bytes_a);

    // 3. Re-init with --force --yes rotates Vault ID, recovery key, and keyfile; warns clearly.
    let reset_a = run_with_stdin(
        bin,
        &["vault", "init", "--vault", va, "--keyfile", ka, "--force", "--yes"],
        "new-pass-a\n",
    );
    assert!(reset_a.status.success(), "force reset failed: {}", String::from_utf8_lossy(&reset_a.stderr));
    let reset_stderr = String::from_utf8_lossy(&reset_a.stderr);
    assert!(reset_stderr.contains("PERMANENTLY DESTROYED"), "missing wipe warning: {}", reset_stderr);

    let reset_stdout = String::from_utf8_lossy(&reset_a.stdout);
    let id_a2 = extract_field(&reset_stdout, "Vault ID: ");
    let rec_a2 = reset_stdout
        .lines()
        .find(|l| l.starts_with("rkv1-rec-"))
        .unwrap_or("")
        .to_string();
    assert_ne!(id_a2, id_a1);
    assert_ne!(rec_a2, rec_a1);

    // Old passphrase must fail; new vault starts empty and accepts + lists new slots.
    let old_open = run_with_stdin(bin, &["vault", "list", "--vault", va, "--keyfile", ka], "old-pass-a\n");
    assert!(!old_open.status.success());

    let new_empty = run_with_stdin(bin, &["vault", "list", "--vault", va, "--keyfile", ka], "new-pass-a\n");
    assert!(new_empty.status.success());
    assert!(String::from_utf8_lossy(&new_empty.stdout).contains("(vault is empty)"));

    let add_a2 = run_with_stdin(
        bin,
        &["vault", "add", "GEMINI_API_KEY", "--preset", "gemini", "--vault", va, "--keyfile", ka],
        "new-pass-a\nAIzaSyNewDummyKey\n",
    );
    assert!(add_a2.status.success());
    let list_a2 = run_with_stdin(bin, &["vault", "list", "--vault", va, "--keyfile", ka], "new-pass-a\n");
    assert!(list_a2.status.success());
    let list_a2_out = String::from_utf8_lossy(&list_a2.stdout);
    assert!(list_a2_out.contains("GEMINI_API_KEY") && !list_a2_out.contains("OPENAI_API_KEY"));

    // Unrelated Vault B remains intact and unlocked.
    let list_b = run_with_stdin(bin, &["vault", "list", "--vault", vb, "--keyfile", kb], "pass-b\n");
    assert!(list_b.status.success());
    assert!(String::from_utf8_lossy(&list_b.stdout).contains("ANTHROPIC_API_KEY"));

    // 4. On Windows, verify default OS DPAPI keystore anchor file is deleted and rotated cleanly.
    #[cfg(windows)]
    {
        let os_dir = temp_dir("riksu_cli_dpapi_force_reset");
        let os_vault = os_dir.join(".riksu/vault.enc");
        let ov = os_vault.to_str().unwrap();

        let i1 = run_with_stdin(bin, &["vault", "init", "--vault", ov], "dpapi-old\n");
        assert!(i1.status.success(), "dpapi init failed: {}", String::from_utf8_lossy(&i1.stderr));
        let oid1 = extract_field(&String::from_utf8_lossy(&i1.stdout), "Vault ID: ");
        let old_dpapi = riksu_vault::dpapi_anchor_file_path(&os_vault, &oid1);
        assert!(old_dpapi.exists());

        let i2 = run_with_stdin(bin, &["vault", "init", "--vault", ov, "--force", "--yes"], "dpapi-new\n");
        assert!(i2.status.success(), "dpapi reset failed: {}", String::from_utf8_lossy(&i2.stderr));
        let oid2 = extract_field(&String::from_utf8_lossy(&i2.stdout), "Vault ID: ");
        let new_dpapi = riksu_vault::dpapi_anchor_file_path(&os_vault, &oid2);

        assert_ne!(oid1, oid2);
        assert!(!old_dpapi.exists(), "old DPAPI anchor file must be deleted");
        assert!(new_dpapi.exists(), "new DPAPI anchor file must exist");

        let add = run_with_stdin(
            bin,
            &["vault", "add", "OPENAI_API_KEY", "--preset", "openai", "--vault", ov],
            "dpapi-new\nsk-dpapi-new-dummy\n",
        );
        assert!(add.status.success(), "dpapi add failed: {}", String::from_utf8_lossy(&add.stderr));
        let list = run_with_stdin(bin, &["vault", "list", "--vault", ov], "dpapi-new\n");
        assert!(list.status.success());
        assert!(String::from_utf8_lossy(&list.stdout).contains("OPENAI_API_KEY"));

        let _ = fs::remove_dir_all(&os_dir);
    }

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}
