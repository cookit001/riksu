use std::io::{self, BufRead, IsTerminal, Write};

use zeroize::Zeroizing;

use crate::error::VaultError;

/// Reads a passphrase or secret from stdin (echo disabled when attached to a TTY).
/// Raw secrets MUST NEVER be accepted via CLI arguments.
pub fn read_secret_from_stdin(prompt: &str) -> Result<Zeroizing<String>, VaultError> {
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    if is_tty {
        let mut stderr = io::stderr();
        let _ = write!(stderr, "{}", prompt);
        let _ = stderr.flush();
    }

    let line = if is_tty {
        read_masked_tty_line()?
    } else {
        let mut buf = Zeroizing::new(String::new());
        stdin
            .lock()
            .read_line(&mut *buf)
            .map_err(|e| VaultError::TtyError(format!("failed reading stdin: {}", e)))?;
        buf
    };

    if is_tty {
        let _ = writeln!(io::stderr());
    }

    let trimmed = line.trim_end_matches(|c| c == '\r' || c == '\n');
    Ok(Zeroizing::new(trimmed.to_string()))
}

/// Reads a non-masked confirmation line (echo enabled) from stdin after printing `prompt` to stderr.
pub fn read_tty_confirmation(prompt: &str) -> Result<String, VaultError> {
    let mut stderr = io::stderr();
    let _ = write!(stderr, "{}", prompt);
    let _ = stderr.flush();
    let mut buf = String::new();
    io::stdin()
        .lock()
        .read_line(&mut buf)
        .map_err(|e| VaultError::TtyError(format!("failed reading confirmation: {}", e)))?;
    Ok(buf.trim().to_string())
}

#[cfg(windows)]
fn read_masked_tty_line() -> Result<Zeroizing<String>, VaultError> {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };

    struct ConsoleModeGuard {
        handle: windows_sys::Win32::Foundation::HANDLE,
        original_mode: u32,
    }
    impl Drop for ConsoleModeGuard {
        fn drop(&mut self) {
            unsafe {
                SetConsoleMode(self.handle, self.original_mode);
            }
        }
    }

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode: u32 = 0;
    let ok = unsafe { GetConsoleMode(handle, &mut mode) };
    if ok == 0 {
        return Err(VaultError::TtyError("GetConsoleMode failed".to_string()));
    }
    let _guard = ConsoleModeGuard {
        handle,
        original_mode: mode,
    };
    let set_ok = unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) };
    if set_ok == 0 {
        return Err(VaultError::TtyError("failed disabling console echo".to_string()));
    }

    let mut buf = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .read_line(&mut *buf)
        .map_err(|e| VaultError::TtyError(format!("failed reading masked input: {}", e)))?;
    Ok(buf)
}

#[cfg(unix)]
fn read_masked_tty_line() -> Result<Zeroizing<String>, VaultError> {
    use std::os::unix::io::AsRawFd;
    let stdin = io::stdin();
    let fd = stdin.as_raw_fd();
    let mut termios: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut termios) } != 0 {
        return Err(VaultError::TtyError("tcgetattr failed".to_string()));
    }
    let original = termios;
    struct TermiosGuard {
        fd: i32,
        original: libc::termios,
    }
    impl Drop for TermiosGuard {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            }
        }
    }
    let _guard = TermiosGuard { fd, original };
    termios.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &termios) } != 0 {
        return Err(VaultError::TtyError("failed disabling terminal echo".to_string()));
    }

    let mut buf = Zeroizing::new(String::new());
    stdin
        .lock()
        .read_line(&mut *buf)
        .map_err(|e| VaultError::TtyError(format!("failed reading masked input: {}", e)))?;
    Ok(buf)
}

#[cfg(not(any(unix, windows)))]
fn read_masked_tty_line() -> Result<Zeroizing<String>, VaultError> {
    Err(VaultError::TtyError("masked TTY input unsupported on this platform".to_string()))
}
