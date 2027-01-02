//! The docker commands. Through the command line, so the same unit drives Docker or Podman.

use std::process::Stdio;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::process::{Child, Command};

use super::BoxSection;

/// Marks the containers that are ours to remove, with which box of the machine they belong to.
fn label(cfg: &BoxSection) -> String {
    format!("modlix.agents-box={}", if cfg.instance.is_empty() { "1" } else { &cfg.instance })
}

pub fn name(cfg: &BoxSection, key: &str) -> String {
    let of = if cfg.instance.is_empty() { String::new() } else { format!("{}-", cfg.instance) };
    format!("agents-box-{of}{}", &key[..24.min(key.len())])
}

/// Everything that seals the container, in one place.
pub fn start_args(cfg: &BoxSection, container: &str) -> Vec<String> {
    let work = format!("/work:rw,nosuid,nodev,uid=10001,gid=10001,mode=0700,size={}m", cfg.work_mb);
    let files = format!("/files:rw,nosuid,nodev,noexec,uid=10001,gid=10001,mode=0700,size={}m", cfg.files_mb);
    let memory = format!("{}m", cfg.memory_mb);
    [
        "run", "--detach", "--name", container, "--label", &label(cfg),
        "--runtime", &cfg.runtime,
        // No network at all: its only way out is the runner's own pipe.
        "--network", "none",
        "--read-only", "--tmpfs", &work, "--tmpfs", &files,
        // gVisor mounts a /tmp of its own, with no limit, when there is none.
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=32m",
        "--user", "10001:10001", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--memory", &memory, "--memory-swap", &memory,
        "--cpus", &cfg.cpus.to_string(),
        "--pids-limit", &cfg.processes.to_string(),
        "--ipc", "private", "--hostname", "sandbox", "--log-driver", "none", "--pull", "never",
        &cfg.image,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

async fn output(cfg: &BoxSection, args: &[&str], seconds: u64) -> Result<String> {
    let run = Command::new(&cfg.docker).args(args).stdin(Stdio::null()).kill_on_drop(true).output();
    let out = tokio::time::timeout(Duration::from_secs(seconds), run).await.context("docker did not answer")??;
    if !out.status.success() {
        bail!("docker {}: {}", args[0], String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub async fn ping(cfg: &BoxSection) -> Result<()> {
    output(cfg, &["version", "--format", "{{.Server.Version}}"], 5).await.map(|_| ())
}

pub async fn start(cfg: &BoxSection, container: &str) -> Result<()> {
    let args = start_args(cfg, container);
    output(cfg, &args.iter().map(String::as_str).collect::<Vec<_>>(), 60).await.map(|_| ())
}

pub async fn alive(cfg: &BoxSection, container: &str) -> bool {
    output(cfg, &["inspect", "--format", "{{.State.Running}}", container], 10).await.is_ok_and(|s| s == "true")
}

pub async fn remove(cfg: &BoxSection, container: &str) {
    if let Err(e) = output(cfg, &["rm", "--force", container], 30).await {
        if !format!("{e}").contains("No such container") {
            tracing::warn!(container, error = %e, "container not removed");
        }
    }
}

/// Removes every container of this box: a restart knows none of its sessions.
pub async fn remove_all(cfg: &BoxSection) -> Result<()> {
    let filter = format!("label={}", label(cfg));
    let ids = output(cfg, &["ps", "--all", "--quiet", "--filter", &filter], 20).await?;
    for id in ids.lines() {
        remove(cfg, id).await;
    }
    Ok(())
}

pub fn runner(cfg: &BoxSection, container: &str) -> Result<Child> {
    Ok(Command::new(&cfg.docker)
        .args(["exec", "--interactive", container, "python", "-I", "/opt/modlix/runner.py"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?)
}

/// Ends the running script and everything it started, leaving the container and its `/work`.
/// Ending the `docker exec` alone would leave the script running inside. When even this does not
/// work (a script that used up every process), the container goes.
pub async fn end_script(cfg: &BoxSection, container: &str) {
    let all = ["exec", container, "python", "-I", "-c", "import os, signal; os.kill(-1, signal.SIGKILL)"];
    // `kill(-1)` spares the container's first process, which waits and reaps (image/Dockerfile);
    // that is why it is not started with `--init`.
    let _ = output(cfg, &all, 10).await;
    if !alive(cfg, container).await {
        remove(cfg, container).await;
    }
}
