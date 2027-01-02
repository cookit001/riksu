use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use riksu_vault::SealedVaultRuntime;
use tokio::process::{Child, Command};

use crate::error::GateError;

/// Known secret-bearing environment variable name patterns scrubbed from child agents.
const SENSITIVE_ENV_EXACT: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "CLAUDE_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENCODE_API_KEY",
    "OPENSHIP_TOKEN",
    "OPENSHIFT_TOKEN",
    "STRIPE_API_KEY",
    "STRIPE_SECRET_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "SUPABASE_SERVICE_ROLE_KEY",
    "SUPABASE_KEY",
    "RIKSU_SIGNING_KEY",
    "RIKSU_VAULT_PASSPHRASE",
];

fn looks_secret_env_name(name: &str) -> bool {
    let up = name.to_ascii_uppercase();
    if SENSITIVE_ENV_EXACT.contains(&up.as_str()) {
        return true;
    }
    up.ends_with("_API_KEY")
        || up.ends_with("_SECRET_KEY")
        || up.ends_with("_ACCESS_TOKEN")
        || up.ends_with("_AUTH_TOKEN")
        || up.ends_with("_PRIVATE_KEY")
        || up.starts_with("RIKSU_GATE_")
}

/// Builds a scrubbed environment for the child agent process.
/// Strips:
/// - All slot identifiers configured in `vault`
/// - Known API key / token / secret env var names
/// - Any env var whose value exactly equals a vaulted secret
/// Injects ONLY:
/// - `RIKSU_GATE_URL`
/// - `RIKSU_GATE_TOKEN`
/// - Optional `RIKSU_GATE_SOCKET`
/// - Optional indistinguishable env canary
pub fn build_scrubbed_env(
    vault: &SealedVaultRuntime,
    gate_url: &str,
    session_token: &str,
    unix_socket: Option<&str>,
    canary: Option<(&str, &str)>,
) -> Vec<(OsString, OsString)> {
    let slot_names: BTreeSet<String> = vault
        .slot_names()
        .into_iter()
        .map(|s| s.to_ascii_uppercase())
        .collect();

    let mut out = Vec::new();
    for (k, v) in env::vars_os() {
        let k_str = k.to_string_lossy();
        let k_up = k_str.to_ascii_uppercase();
        if slot_names.contains(&k_up) || looks_secret_env_name(&k_str) {
            continue;
        }
        let v_str = v.to_string_lossy();
        if vault.matches_any_secret(&v_str) {
            continue;
        }
        out.push((k, v));
    }

    out.push((OsString::from("RIKSU_GATE_URL"), OsString::from(gate_url)));
    out.push((OsString::from("RIKSU_GATE_TOKEN"), OsString::from(session_token)));
    if let Some(sock) = unix_socket {
        out.push((OsString::from("RIKSU_GATE_SOCKET"), OsString::from(sock)));
    }
    if let Some((env_name, env_val)) = canary {
        out.push((OsString::from(env_name), OsString::from(env_val)));
    }
    out
}

/// Handle controlling an entire child process tree container:
/// - Windows: Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
/// - Unix: dedicated process group (`setpgid(0, 0)`).
#[derive(Clone)]
pub struct ChildTreeHandle {
    inner: Arc<Mutex<ChildTreeInner>>,
}

struct ChildTreeInner {
    #[cfg(windows)]
    job_handle: isize,
    #[cfg(unix)]
    pgid: u32,
    killed: bool,
}

impl Drop for ChildTreeInner {
    fn drop(&mut self) {
        self.terminate_inner();
    }
}

impl ChildTreeInner {
    fn terminate_inner(&mut self) {
        if self.killed {
            return;
        }
        self.killed = true;
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::JobObjects::TerminateJobObject;
            if self.job_handle != 0 {
                let h = self.job_handle as windows_sys::Win32::Foundation::HANDLE;
                let _ = TerminateJobObject(h, 1);
                let _ = CloseHandle(h);
                self.job_handle = 0;
            }
        }
        #[cfg(unix)]
        unsafe {
            if self.pgid > 0 && self.pgid <= libc::pid_t::MAX as u32 {
                let _ = libc::kill(-(self.pgid as libc::pid_t), libc::SIGKILL);
            }
        }
    }
}

impl ChildTreeHandle {
    /// Atomically terminates the entire child process tree.
    pub fn kill_tree(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.terminate_inner();
        }
    }
}

/// Spawns `cmd` inside a dedicated process tree container with scrubbed environment.
pub fn spawn_contained_child(
    program: &str,
    args: &[String],
    scrubbed_env: Vec<(OsString, OsString)>,
) -> Result<(Child, ChildTreeHandle), GateError> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .envs(scrubbed_env)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);

    #[cfg(unix)]
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = command
        .spawn()
        .map_err(|e| GateError::Io(format!("failed spawning child `{}`: {}", program, e)))?;

    #[cfg(windows)]
    let tree_inner = {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(GateError::Io(format!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let set_ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &mut info as *mut _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if set_ok == 0 {
            unsafe { CloseHandle(job) };
            return Err(GateError::Io(format!(
                "SetInformationJobObject failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if let Some(pid) = child.id() {
            let proc_handle =
                unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            if !proc_handle.is_null() {
                let assigned = unsafe { AssignProcessToJobObject(job, proc_handle) };
                unsafe { CloseHandle(proc_handle) };
                if assigned == 0 {
                    // Best-effort: process may already have exited cleanly.
                }
            }
        }
        ChildTreeInner {
            job_handle: job as isize,
            killed: false,
        }
    };

    #[cfg(unix)]
    let tree_inner = ChildTreeInner {
        pgid: child.id().unwrap_or(0),
        killed: false,
    };

    Ok((
        child,
        ChildTreeHandle {
            inner: Arc::new(Mutex::new(tree_inner)),
        },
    ))
}
