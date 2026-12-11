//! Synchronous NDJSON client for `agent.sock` and `admin.sock`.

use latch_protocol::{
    AdminEnvelope, AdminRequest, AdminResponse, AgentEnvelope, AgentRequest, AgentResponse,
    PROTOCOL_VERSION, decode_ndjson_line, encode_ndjson_line,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("unable to connect to socket `{path}`: {source}")]
    Connect {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("socket I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] latch_protocol::ProtocolError),
    #[error("daemon closed connection without replying")]
    EmptyReply,
    #[error("refusing to connect to untrusted socket `{path}`: {detail}")]
    UntrustedSocket { path: String, detail: String },
}

pub fn default_runtime_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("latch");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        #[cfg(target_os = "macos")]
        {
            return PathBuf::from(home).join("Library/Caches/latch");
        }
        #[cfg(not(target_os = "macos"))]
        {
            return PathBuf::from(home).join(".cache/latch");
        }
    }
    // S19: Per-UID fallback directory instead of shared `/tmp/latch`.
    PathBuf::from(format!("/tmp/latch-{}", latch_platform::current_uid()))
}

fn verify_socket_safety(socket_path: &Path, require_self_owner: bool) -> Result<(), ClientError> {
    let in_tmp = socket_path.starts_with("/tmp") || socket_path.starts_with("/private/tmp");
    if require_self_owner || in_tmp {
        let uid = latch_platform::current_uid();
        latch_platform::verify_socket_owner(socket_path, uid).map_err(|e| {
            ClientError::UntrustedSocket {
                path: socket_path.display().to_string(),
                detail: e.to_string(),
            }
        })?;
    }
    Ok(())
}

pub fn send_agent_request(
    socket_path: &Path,
    session_id: &str,
    request: AgentRequest,
) -> Result<AgentResponse, ClientError> {
    verify_socket_safety(socket_path, false)?;
    let env = AgentEnvelope {
        v: PROTOCOL_VERSION,
        id: "cli-1".to_owned(),
        session_id: session_id.to_owned(),
        request,
    };
    roundtrip_ndjson(socket_path, &env)
}

pub fn send_admin_request(
    socket_path: &Path,
    request: AdminRequest,
) -> Result<AdminResponse, ClientError> {
    verify_socket_safety(socket_path, true)?;
    let env = AdminEnvelope {
        v: PROTOCOL_VERSION,
        id: "adm-1".to_owned(),
        request,
    };
    roundtrip_ndjson(socket_path, &env)
}

fn roundtrip_ndjson<Req: Serialize, Resp: DeserializeOwned>(
    socket_path: &Path,
    request: &Req,
) -> Result<Resp, ClientError> {
    let mut stream = UnixStream::connect(socket_path).map_err(|source| ClientError::Connect {
        path: socket_path.display().to_string(),
        source,
    })?;
    let line = encode_ndjson_line(request)?;
    stream.write_all(line.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut reply_line = String::new();
    let n = reader.read_line(&mut reply_line)?;
    if n == 0 {
        return Err(ClientError::EmptyReply);
    }
    Ok(decode_ndjson_line(&reply_line)?)
}
