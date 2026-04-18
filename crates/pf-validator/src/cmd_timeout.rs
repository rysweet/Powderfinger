//! Bounded process execution helper.
//!
//! Wraps `std::process::Command` so blocking external CLIs (terraform, az)
//! cannot hang the validator thread indefinitely. On timeout the child is
//! SIGKILLed and an `ErrorKind::TimedOut` error is returned.

use std::io::{self, Read};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::Duration;

use wait_timeout::ChildExt;

/// Default timeout for short-lived `az` / `terraform output` style queries.
pub const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(60);

/// Longer timeout for `terraform init` (network downloads providers).
pub const TF_INIT_TIMEOUT: Duration = Duration::from_secs(180);

/// Run `cmd` with a wall-clock timeout. Captures stdout/stderr.
///
/// Returns `ErrorKind::TimedOut` if the child does not exit within `timeout`;
/// the child is killed before returning.
pub fn output_with_timeout(mut cmd: Command, timeout: Duration) -> io::Result<Output> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // Drain stdout/stderr in worker threads so a chatty child can't deadlock
    // by filling its pipe buffers while we are waiting.
    let mut stdout_pipe = child.stdout.take().expect("piped stdout");
    let mut stderr_pipe = child.stderr.take().expect("piped stderr");
    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        // best-effort drain; partial reads still return the bytes captured,
        // and the caller decides based on exit status returned below.
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        // best-effort drain; see stdout note above.
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let status = match child.wait_timeout(timeout) {
        Ok(Some(s)) => s,
        Ok(None) => {
            // Timed out: best-effort teardown — we are about to surface the
            // timeout error and cannot recover by reporting cleanup failures.
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("command timed out after {:?}", timeout),
            ));
        }
        Err(e) => {
            // Wait failed: best-effort teardown before surfacing original error.
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(e);
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_output_for_fast_command() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo hello"]);
        let out = output_with_timeout(cmd, Duration::from_secs(5)).unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hello");
    }

    #[test]
    fn times_out_on_hang() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 10"]);
        let err = output_with_timeout(cmd, Duration::from_millis(150)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn captures_stderr() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo oops 1>&2; exit 3"]);
        let out = output_with_timeout(cmd, Duration::from_secs(5)).unwrap();
        assert!(!out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "oops");
    }
}
