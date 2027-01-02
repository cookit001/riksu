use std::io::IsTerminal;
use std::path::PathBuf;

use riksu_vault::{
    read_secret_from_stdin, read_tty_confirmation, AnchorBackend, InjectMode, SlotPreset,
    VaultStore, DEFAULT_VAULT_REL_PATH,
};
use zeroize::Zeroizing;

const FORBIDDEN_SECRET_FLAGS: &[&str] = &[
    "--secret",
    "--value",
    "--passphrase",
    "--api-key",
    "--token",
    "--key",
];

fn reject_secret_flag(arg: &str) -> bool {
    let flag_name = arg.split('=').next().unwrap_or(arg);
    FORBIDDEN_SECRET_FLAGS.contains(&flag_name)
}

fn build_store(vault_path: PathBuf, keyfile: Option<PathBuf>) -> VaultStore {
    let anchor = match keyfile {
        Some(kf) => AnchorBackend::Keyfile(kf),
        None => AnchorBackend::OsKeystore,
    };
    VaultStore::new(vault_path, anchor)
}

pub fn cmd_vault(args: &[String]) -> i32 {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_vault_help();
        return if args.is_empty() { 1 } else { 0 };
    }

    for arg in args {
        if reject_secret_flag(arg) {
            eprintln!(
                "error: raw secrets and passphrases are NEVER accepted via CLI flag `{}`; pass them via masked stdin/TTY only",
                arg.split('=').next().unwrap_or(arg)
            );
            return 1;
        }
    }

    match args[0].as_str() {
        "init" => cmd_vault_init(&args[1..]),
        "add" => cmd_vault_add(&args[1..]),
        "list" => cmd_vault_list(&args[1..]),
        "remove" | "rm" => cmd_vault_remove(&args[1..]),
        other => {
            eprintln!("error: unknown vault subcommand `{}`", other);
            print_vault_help();
            1
        }
    }
}

pub fn print_vault_help() {
    println!("Usage:");
    println!("  riksu vault init [--vault <path>] [--keyfile <path>] [--force] [--yes]");
    println!("  riksu vault add <SLOT> --preset <openai|anthropic|gemini|opencode|openship|openshift|custom> [--host <host>] [--port <port>] [--inject-header <Name:Template> | --inject-query <name> | --inject-basic <user>] [--method <M>] [--path-prefix <P>] [--extra-header <H>] [--allow-private-network] [--vault <path>] [--keyfile <path>]");
    println!("  riksu vault list [--vault <path>] [--keyfile <path>]");
    println!("  riksu vault remove <SLOT> [--vault <path>] [--keyfile <path>]");
    println!();
    println!("Security:");
    println!("  Passphrases and API secrets are read from masked stdin/TTY only (never CLI flags).");
}

fn cmd_vault_init(args: &[String]) -> i32 {
    let mut vault_path = PathBuf::from(DEFAULT_VAULT_REL_PATH);
    let mut keyfile: Option<PathBuf> = None;
    let mut force = false;
    let mut yes = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vault" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --vault requires a path");
                    return 1;
                };
                vault_path = PathBuf::from(v);
                i += 2;
            }
            "--keyfile" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --keyfile requires a path");
                    return 1;
                };
                keyfile = Some(PathBuf::from(v));
                i += 2;
            }
            "--force" | "-f" => {
                force = true;
                i += 1;
            }
            "--yes" | "-y" => {
                yes = true;
                i += 1;
            }
            "-h" | "--help" => {
                print_vault_help();
                return 0;
            }
            other => {
                eprintln!("error: unknown option `{}` for `riksu vault init`", other);
                return 1;
            }
        }
    }

    if vault_path.exists() && !force {
        eprintln!("error: vault already exists at `{}`", vault_path.display());
        eprintln!("  To recover after losing the OS keystore anchor: put your saved `rkv1-rec-...` recovery key in an owner-only file and pass `--keyfile <path>` with your passphrase.");
        eprintln!("  To permanently destroy and re-initialize this vault: run `riksu vault init --force`.");
        return 1;
    }

    if force {
        eprintln!(
            "WARNING: All existing encrypted credentials in `{}` and its OS keystore anchor will be PERMANENTLY DESTROYED and replaced with a brand-new RKV1 vault and anchor.",
            vault_path.display()
        );
        if !yes && std::io::stdin().is_terminal() {
            let confirm = match read_tty_confirmation("Type RESET to confirm permanent vault wipe: ") {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return 1;
                }
            };
            if confirm != "RESET" {
                eprintln!("error: vault reset aborted (confirmation did not match 'RESET')");
                return 1;
            }
        }
    }

    let passphrase = match read_secret_from_stdin("New vault passphrase: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    if passphrase.is_empty() {
        eprintln!("error: passphrase must not be empty");
        return 1;
    }

    let store = build_store(vault_path, keyfile);
    match store.init(passphrase.as_bytes(), force) {
        Ok(res) => {
            println!("Initialized RKV1 vault at {}", res.vault_path.display());
            println!("Vault ID: {}", res.vault_id_hex);
            println!("One-time recovery key (store offline! Shown once):");
            println!("{}", res.recovery_key.as_str());
            0
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

fn cmd_vault_add(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("error: `riksu vault add` requires <SLOT>");
        return 1;
    }
    let slot = args[0].clone();
    let mut preset_str = String::from("custom");
    let mut hosts = Vec::new();
    let mut port: Option<u16> = None;
    let mut inject: Option<InjectMode> = None;
    let mut methods = Vec::new();
    let mut prefixes = Vec::new();
    let mut extra_headers = Vec::new();
    let mut allow_private_network = false;
    let mut vault_path = PathBuf::from(DEFAULT_VAULT_REL_PATH);
    let mut keyfile: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--preset" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --preset requires a value");
                    return 1;
                };
                preset_str = v.clone();
                i += 2;
            }
            "--host" | "--allow-host" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --host requires a hostname");
                    return 1;
                };
                hosts.push(v.clone());
                i += 2;
            }
            "--port" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --port requires a port number");
                    return 1;
                };
                match v.parse::<u16>() {
                    Ok(p) => port = Some(p),
                    Err(_) => {
                        eprintln!("error: invalid --port `{}`", v);
                        return 1;
                    }
                }
                i += 2;
            }
            "--inject-header" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --inject-header requires `Name:Template`");
                    return 1;
                };
                let Some((name, template)) = v.split_once(':') else {
                    eprintln!("error: --inject-header must be formatted as `HeaderName:Template containing {{secret}}`");
                    return 1;
                };
                inject = Some(InjectMode::Header {
                    name: name.trim().to_string(),
                    template: template.trim().to_string(),
                });
                i += 2;
            }
            "--inject-query" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --inject-query requires a parameter name");
                    return 1;
                };
                inject = Some(InjectMode::QueryParam { name: v.clone() });
                i += 2;
            }
            "--inject-basic" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --inject-basic requires a username");
                    return 1;
                };
                inject = Some(InjectMode::Basic { username: v.clone() });
                i += 2;
            }
            "--method" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --method requires an HTTP method");
                    return 1;
                };
                methods.push(v.clone());
                i += 2;
            }
            "--path-prefix" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --path-prefix requires a prefix starting with `/`");
                    return 1;
                };
                prefixes.push(v.clone());
                i += 2;
            }
            "--extra-header" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --extra-header requires a header name");
                    return 1;
                };
                extra_headers.push(v.clone());
                i += 2;
            }
            "--allow-private-network" => {
                allow_private_network = true;
                i += 1;
            }
            "--vault" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --vault requires a path");
                    return 1;
                };
                vault_path = PathBuf::from(v);
                i += 2;
            }
            "--keyfile" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --keyfile requires a path");
                    return 1;
                };
                keyfile = Some(PathBuf::from(v));
                i += 2;
            }
            "-h" | "--help" => {
                print_vault_help();
                return 0;
            }
            other => {
                eprintln!("error: unknown option `{}` for `riksu vault add`", other);
                return 1;
            }
        }
    }

    let preset = match SlotPreset::parse(&preset_str) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    let config = match preset.build_config(
        &slot,
        hosts,
        port,
        inject,
        methods,
        prefixes,
        extra_headers,
        allow_private_network,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };

    let passphrase = match read_secret_from_stdin("Vault passphrase: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    let secret: Zeroizing<String> =
        match read_secret_from_stdin(&format!("Secret value for {}: ", config.slot)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: {}", e);
                return 1;
            }
        };

    let store = build_store(vault_path, keyfile);
    match store.add_slot(passphrase.as_bytes(), None, config.clone(), secret) {
        Ok(()) => {
            println!(
                "Stored slot `{}` (hosts: {}, port: {}, private_net: {})",
                config.slot,
                config.hosts.join(", "),
                config.port,
                config.allow_private_network
            );
            0
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

fn cmd_vault_list(args: &[String]) -> i32 {
    let mut vault_path = PathBuf::from(DEFAULT_VAULT_REL_PATH);
    let mut keyfile: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vault" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --vault requires a path");
                    return 1;
                };
                vault_path = PathBuf::from(v);
                i += 2;
            }
            "--keyfile" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --keyfile requires a path");
                    return 1;
                };
                keyfile = Some(PathBuf::from(v));
                i += 2;
            }
            "-h" | "--help" => {
                print_vault_help();
                return 0;
            }
            other => {
                eprintln!("error: unknown option `{}` for `riksu vault list`", other);
                return 1;
            }
        }
    }

    let passphrase = match read_secret_from_stdin("Vault passphrase: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    let store = build_store(vault_path, keyfile);
    match store.list_slots(passphrase.as_bytes(), None) {
        Ok(slots) => {
            if slots.is_empty() {
                println!("(vault is empty)");
            } else {
                for s in slots {
                    println!(
                        "{}\thosts={}\tport={}\tmethods={}\tprefixes={}\tprivate_net={}",
                        s.slot,
                        s.hosts.join(","),
                        s.port,
                        s.allowed_methods.join(","),
                        s.allowed_path_prefixes.join(","),
                        s.allow_private_network
                    );
                }
            }
            0
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

fn cmd_vault_remove(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("error: `riksu vault remove` requires <SLOT>");
        return 1;
    }
    let slot = args[0].clone();
    let mut vault_path = PathBuf::from(DEFAULT_VAULT_REL_PATH);
    let mut keyfile: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--vault" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --vault requires a path");
                    return 1;
                };
                vault_path = PathBuf::from(v);
                i += 2;
            }
            "--keyfile" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --keyfile requires a path");
                    return 1;
                };
                keyfile = Some(PathBuf::from(v));
                i += 2;
            }
            "-h" | "--help" => {
                print_vault_help();
                return 0;
            }
            other => {
                eprintln!("error: unknown option `{}` for `riksu vault remove`", other);
                return 1;
            }
        }
    }

    let passphrase = match read_secret_from_stdin("Vault passphrase: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    let store = build_store(vault_path, keyfile);
    match store.remove_slot(passphrase.as_bytes(), None, &slot) {
        Ok(()) => {
            println!("Removed slot `{}`", slot);
            0
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}
