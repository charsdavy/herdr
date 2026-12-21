//! Local transport preface for a trusted user-owned bridge. The four-byte
//! markers cannot be legal frame lengths. Never examine the network stream for
//! markers again after the local bridge has selected the restricted path.
use crate::ipc::LocalStream;
use crate::protocol::{self, ClientMessage, MAX_FRAME_SIZE};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::sync::LazyLock;

pub(super) static BOOT_ID: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    )
});

pub(super) fn hello(stream: &mut LocalStream) -> io::Result<Option<(ClientMessage, bool)>> {
    let mut prefix = [0; 4];
    if let Err(err) = stream.read_exact(&mut prefix) {
        return if err.kind() == io::ErrorKind::UnexpectedEof {
            Ok(None)
        } else {
            Err(err)
        };
    }
    let restricted = &prefix == b"HRE1";
    if restricted || &prefix == b"HRL1" {
        stream.write_all(&Sha256::digest(BOOT_ID.as_bytes()))?;
        if !restricted {
            super::client_transport::wait_for_lease_end(stream)?;
            return Ok(None);
        }
    }
    let head = if restricted {
        &[][..]
    } else {
        prefix.as_slice()
    };
    let hello = match protocol::read_message(&mut head.chain(stream), MAX_FRAME_SIZE) {
        Ok(hello) => hello,
        Err(protocol::FramingError::UnexpectedEof) => return Ok(None),
        Err(err) => return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string())),
    };
    if restricted
        && !matches!(&hello, ClientMessage::EndpointControl { kind,.. } if kind==protocol::endpoint::ENDPOINT_HELLO_KIND)
    {
        return Ok(None);
    }
    Ok(Some((hello, restricted)))
}

pub(super) fn allowed(msg: &ClientMessage) -> bool {
    matches!(
        msg,
        ClientMessage::ClientShellResize { .. }
            | ClientMessage::ClientShellHostTheme { .. }
            | ClientMessage::ClientShellFocus { .. }
            | ClientMessage::ClientShellMouseCapture { .. }
            | ClientMessage::ClientShellPaneInput { .. }
            | ClientMessage::ClientShellPopupInput { .. }
            | ClientMessage::ClientShellEndpointRequest { .. }
            | ClientMessage::EndpointControl { .. }
            | ClientMessage::GraphicsTransmissionResult { .. }
            | ClientMessage::GraphicsTransmissionStarted { .. }
            | ClientMessage::ClipboardImage { .. }
            | ClientMessage::Detach
    )
}
