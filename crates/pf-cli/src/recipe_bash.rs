//! Bash step execution for the recipe runner.

use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::time::Duration;
use wait_timeout::ChildExt;

use super::recipe_cmd::{
    RecipeStep, StepResult, expand_template, first_line, validate_bash_command,
};

pub(crate) fn execute_bash_step(
    step: &RecipeStep,
    ctx: &HashMap<String, String>,
    dry_run: bool,
) -> Result<StepResult> {
    let command = step.command.as_deref().unwrap_or("");
    let expanded = expand_template(command, ctx);

    // Validate expanded command for injection patterns
    validate_bash_command(&expanded)?;

    if dry_run {
        return Ok(StepResult {
            step_id: step.id.clone(),
            success: true,
            output: format!("[dry-run] would execute: {}", first_line(&expanded)),
            skipped: false,
        });
    }

    /// Maximum duration for a single bash step (5 minutes).
    const BASH_STEP_TIMEOUT: Duration = Duration::from_secs(300);

    let mut child = std::process::Command::new("sh")
        .arg("-c")
        .arg(&expanded)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to spawn bash step '{}'", step.id))?;

    // Drain stdout/stderr in threads BEFORE waiting, to prevent pipe-buffer
    // deadlock when a chatty step fills the OS buffer (~64 KB).
    let stdout_handle = child.stdout.take().map(|mut so| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut so, &mut buf).ok();
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut se| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut se, &mut buf).ok();
            buf
        })
    });

    let status = match child.wait_timeout(BASH_STEP_TIMEOUT) {
        Ok(Some(s)) => s,
        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "Bash step '{}' timed out after {:?}",
                step.id,
                BASH_STEP_TIMEOUT
            );
        }
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e).with_context(|| format!("Failed to wait on bash step '{}'", step.id));
        }
    };

    let stdout_buf = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_buf = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_buf).to_string();
    let stderr = String::from_utf8_lossy(&stderr_buf).to_string();
    let combined = if stderr.is_empty() {
        stdout
    } else {
        format!("{stdout}\n{stderr}")
    };

    Ok(StepResult {
        step_id: step.id.clone(),
        success: status.success(),
        output: combined,
        skipped: false,
    })
}
