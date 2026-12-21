//! Shared local management client for the CLI and client-owned TUI.
//! The private control stream turns into an endpoint stream only after open.
mod node;
use crate::ipc::LocalStream;
use serde::{Deserialize, Serialize};
use std::io::{self, Read as _, Write as _};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const VERSION: &str = "herdr.tailnet.v1";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub owner: String,
    pub peer: String,
    pub share: String,
}
impl Binding {
    pub(crate) fn valid(&self) -> bool {
        identifier(&self.peer)
            && self.owner.len() <= 512
            && !self.owner.is_empty()
            && !self.owner.chars().any(char::is_control)
            && self.share.len() == 32
            && self.share.bytes().all(|b| b.is_ascii_hexdigit())
    }
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct Device {
    pub id: String,
    pub name: String,
    pub os: String,
}
impl Device {
    pub fn label(&self) -> String {
        format!("{} · {} · {}", self.name, self.os, self.id)
    }
    fn valid(&self) -> bool {
        identifier(&self.id)
            && [&self.name, &self.os]
                .iter()
                .all(|s| s.len() <= 256 && !s.chars().any(char::is_control))
    }
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct Request {
    pub device: Device,
    pub id: String,
    pub code: String,
    pub expires: i64,
}
#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Reply {
    version: String,
    error: String,
    pub state: String,
    pub login: String,
    #[serde(rename = "self")]
    pub local: Option<Device>,
    pub devices: Vec<Device>,
    pub requests: Vec<Request>,
    pub code: String,
    pub session: String,
    binding: Option<Binding>,
}

fn read(stream: &mut LocalStream, stop: &AtomicBool, secs: u64) -> io::Result<Reply> {
    crate::ipc::set_local_stream_polling(stream, true)?;
    let mut reader = crate::client::EndpointReader {
        stream,
        stopped: stop,
        deadline: Some(Instant::now() + Duration::from_secs(secs)),
    };
    let mut head = [0; 4];
    reader.read_exact(&mut head)?;
    let size = u32::from_be_bytes(head) as usize;
    if size > 1024 * 1024 {
        return Err(io::Error::other("oversized Tailscale reply"));
    }
    let mut buf = vec![0; size];
    reader.read_exact(&mut buf)?;
    crate::ipc::set_local_stream_polling(stream, false)?;
    let r: Reply = serde_json::from_slice(&buf).map_err(io::Error::other)?;
    if r.version != VERSION
        || r.error.chars().any(char::is_control)
        || r.state.chars().any(char::is_control)
        || (!r.session.is_empty() && crate::session::validate_name(&r.session).is_err())
        || r.local.iter().chain(&r.devices).any(|d| !d.valid())
        || r.requests
            .iter()
            .any(|p| !identifier(&p.id) || !p.device.valid() || !valid_code(&p.code))
        || (!r.code.is_empty() && !valid_code(&r.code))
        || (!r.login.is_empty()
            && (!r.login.starts_with("https://login.tailscale.com/")
                || r.login.chars().any(char::is_control)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid or incompatible Tailscale node response",
        ));
    }
    if !r.error.is_empty() {
        let kind = if r.error.contains("identity") || r.error.contains("not granted") {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::ConnectionRefused
        };
        return Err(io::Error::new(kind, r.error));
    }
    Ok(r)
}
fn valid_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}
fn start(
    op: &str,
    id: &str,
    binding: Option<&Binding>,
    stop: &AtomicBool,
) -> io::Result<LocalStream> {
    let mut msg = serde_json::json!({"version":VERSION,"op":op});
    if op == "share" {
        let name = crate::session::parse_target_name(id).map_err(io::Error::other)?;
        msg["session"] = id.into();
        msg["socket"] =
            serde_json::to_value(crate::session::client_socket_path_for(name.as_deref()))?;
    } else if !id.is_empty() {
        msg["id"] = id.into();
    }
    if let Some(binding) = binding {
        msg["binding"] = serde_json::to_value(binding)?;
    }
    let bytes = serde_json::to_vec(&msg)?;
    if bytes.len() > 8192 {
        return Err(io::Error::other("Tailscale request too large"));
    }
    let mut stream = node::connect(stop)?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    Ok(stream)
}
pub(crate) fn call(op: &str, id: &str, stop: &AtomicBool) -> io::Result<Reply> {
    // Opening the dialog or checking status must not silently enroll a node.
    if cfg!(feature = "tailscale") && matches!(op, "status" | "requests") && !node::configured() {
        return Ok(Reply {
            state: "NeedsLogin".into(),
            ..Reply::default()
        });
    }
    read(&mut start(op, id, None, stop)?, stop, 16)
}
pub(crate) fn open(binding: &Binding, stop: &AtomicBool) -> io::Result<LocalStream> {
    let mut stream = start("open", "", Some(binding), stop)?;
    let reply = read(&mut stream, stop, 16)?;
    if reply.state != "ready" {
        return Err(io::Error::other("Tailscale endpoint not ready"));
    }
    Ok(stream)
}
pub(crate) fn probe(binding: &Binding, stop: &AtomicBool) -> io::Result<()> {
    let mut stream = open(binding, stop)?;
    crate::client::probe_remote_snapshot(&mut stream, stop)
}

pub(crate) fn pair(
    peer: &Device,
    label: Option<&str>,
    stop: &AtomicBool,
    mut show: impl FnMut(String),
) -> io::Result<crate::client::endpoint::ProfileId> {
    let mut stream = start("pair", &peer.id, None, stop)?;
    let mut r = read(&mut stream, stop, 16)?;
    if !r.code.is_empty() {
        let me = r
            .local
            .ok_or_else(|| io::Error::other("missing local node identity"))?;
        show(format!(
            "Match {} on {} for {}. Approve within 90 seconds.",
            r.code,
            peer.name,
            me.label()
        ));
        r = read(&mut stream, stop, 96)?;
    }
    let binding = r
        .binding
        .filter(|b| b.valid() && b.peer == peer.id)
        .ok_or_else(|| io::Error::other("invalid Tailscale pairing"))?;
    crate::session::validate_name(&r.session).map_err(io::Error::other)?;
    show("Approved. Checking the remote Herdr session…".into());
    probe(&binding, stop)?;
    if stop.load(std::sync::atomic::Ordering::Acquire) {
        return Err(io::Error::other("pairing cancelled"));
    }
    crate::client::endpoint::save_tailscale(label.unwrap_or(&peer.name), &r.session, binding)
}
