//! The embedded node owns network state for one Herdr installation, not one
//! terminal, session, or TUI. Only explicit setup and saved connections start it.
use crate::ipc::LocalStream;
use sha2::{Digest, Sha256};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(feature = "tailscale")]
const IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/herdr-tailnet"));
#[cfg(not(feature = "tailscale"))]
const IMAGE: &[u8] = &[];

fn install(dir: &Path) -> io::Result<PathBuf> {
    static DIGEST: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| format!("{:x}", Sha256::digest(IMAGE)));
    let dest = dir.join(format!("node-{}{}", &*DIGEST, std::env::consts::EXE_SUFFIX));
    if !dest.try_exists()? {
        let tmp = dir.join(format!(
            ".node-{}",
            crate::client::endpoint::ProfileId::generate()
        ));
        let write = || -> io::Result<()> {
            let mut file = crate::platform::create_private_state_file(&tmp)?;
            file.write_all(IMAGE)?;
            crate::platform::make_node_executable(&file)?;
            file.sync_all()?;
            drop(file);
            match std::fs::hard_link(&tmp, &dest) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                result => result,
            }
        };
        let result = write();
        let _ = std::fs::remove_file(&tmp);
        result?;
    }
    if !std::fs::symlink_metadata(&dest)?.is_file() {
        return Err(io::Error::other("invalid Tailscale program path"));
    }
    crate::checksum::verify_sha256(&dest, &DIGEST)?;
    Ok(dest)
}

pub(super) fn configured() -> bool {
    let base = crate::config::state_dir().join("tailscale");
    base.join("control.sock").exists() || base.join("tailscaled.state").is_file()
}

pub(super) fn connect(stop: &AtomicBool) -> io::Result<LocalStream> {
    use std::process::{Command, Stdio};
    if !cfg!(feature = "tailscale") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Herdr was built without Tailscale",
        ));
    }
    let dir = std::path::absolute(crate::config::state_dir().join("tailscale"))?;
    crate::platform::private_node_dir(&dir)?;
    let path = dir.join("control.sock");
    let deadline = Instant::now() + Duration::from_secs(12);
    let dial = || crate::ipc::connect_local_stream_cancellable(&path, stop, deadline);
    if let Ok(stream) = dial() {
        return Ok(stream);
    }
    let lock =
        crate::platform::create_private_state_file(&dir.join("start.lock")).or_else(|e| {
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(dir.join("start.lock"))
        })?;
    loop {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Err(io::Error::other("Tailscale startup cancelled or timed out"));
        }
        match lock.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
    if let Ok(stream) = dial() {
        return Ok(stream);
    }
    let mut cmd = Command::new(install(&dir)?);
    cmd.arg(&dir)
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (k, _) in std::env::vars_os() {
        let key = k.to_string_lossy().to_ascii_uppercase();
        if key.starts_with("TS_") || key.starts_with("TSNET_") || key.starts_with("HERDR_") {
            cmd.env_remove(k);
        }
    }
    crate::platform::detach_server_daemon_command(&mut cmd);
    let mut child = cmd.spawn()?;
    let (tx, rx) = std::sync::mpsc::channel();
    crate::thread_spawn::spawn_named("tailnet-node", move || {
        let _ = tx.send(child.wait());
    })?;
    loop {
        if let Ok(stream) = dial() {
            return Ok(stream);
        }
        if rx.try_recv().is_ok() || Instant::now() >= deadline || stop.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "Tailscale node did not start; check the state directory and network",
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(all(test, feature = "tailscale"))]
mod tests {
    use super::*;
    #[test]
    fn embedded_node_rejects_modified_or_substituted_programs() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-node-{}",
            crate::client::endpoint::ProfileId::generate()
        ));
        crate::platform::private_node_dir(&dir).unwrap();
        let path = install(&dir).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 0);
        std::fs::write(&path, b"changed").unwrap();
        assert!(install(&dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
