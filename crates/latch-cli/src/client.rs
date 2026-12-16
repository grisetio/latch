//! Synchronous NDJSON client for `agent.sock` and `admin.sock`.

use latch_protocol::{
    AdminEnvelope, AdminRequest, AdminResponse, AgentEnvelope, AgentRequest, AgentResponse,
    MAX_RPC_RESPONSE_BYTES, PROTOCOL_VERSION, ProtocolError, decode_ndjson_line_with_limit,
    encode_ndjson_line,
};
use serde::de::DeserializeOwned;
use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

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

fn agent_envelope_line(
    session_id: &str,
    id: String,
    request: AgentRequest,
) -> Result<Zeroizing<String>, ClientError> {
    let env = AgentEnvelope {
        v: PROTOCOL_VERSION,
        id,
        session_id: session_id.to_owned(),
        request,
    };
    Ok(Zeroizing::new(encode_ndjson_line(&env)?))
}

pub fn send_agent_request(
    socket_path: &Path,
    session_id: &str,
    request: AgentRequest,
) -> Result<AgentResponse, ClientError> {
    verify_socket_safety(socket_path, false)?;
    let line = agent_envelope_line(session_id, "cli-1".to_owned(), request)?;
    let mut stream = connect(socket_path)?;
    write_line(&mut stream, line)?;
    LineReader::default().read_reply(&mut stream)
}

pub fn send_admin_request(
    socket_path: &Path,
    request: AdminRequest,
) -> Result<AdminResponse, ClientError> {
    let env = AdminEnvelope {
        v: PROTOCOL_VERSION,
        id: "adm-1".to_owned(),
        request,
    };
    // Secret-bearing admin requests zeroize themselves when `env` drops here.
    let line = encode_ndjson_line(&env).map(Zeroizing::new);
    drop(env);
    verify_socket_safety(socket_path, true)?;
    let line = line?;
    let mut stream = connect(socket_path)?;
    write_line(&mut stream, line)?;
    LineReader::default().read_reply(&mut stream)
}

/// One `agent.sock` connection held open for the life of a `latch run`.
///
/// `latchd` ties a run grant (`run_open` → `run_begin` → `run_close`) to the connection that
/// opened it, not to the session string or a PID. Keeping this stream open while the child
/// runs is what keeps the grant alive; dropping it (normal exit, early return, or a crash of
/// this process) closes the socket, so `latchd` revokes the grant and releases the run's
/// process-tree taint even when `run_close` is never sent.
pub struct AgentControlSession {
    stream: UnixStream,
    reader: LineReader,
    session_id: String,
    next_id: u64,
}

impl AgentControlSession {
    pub fn connect(socket_path: &Path, session_id: &str) -> Result<Self, ClientError> {
        verify_socket_safety(socket_path, false)?;
        Ok(Self {
            stream: connect(socket_path)?,
            reader: LineReader::default(),
            session_id: session_id.to_owned(),
            next_id: 1,
        })
    }

    /// Sends one request on the held connection and waits for its reply.
    pub fn request(&mut self, request: AgentRequest) -> Result<AgentResponse, ClientError> {
        let id = format!("cli-run-{}", self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        let line = agent_envelope_line(&self.session_id, id, request)?;
        write_line(&mut self.stream, line)?;
        self.reader.read_reply(&mut self.stream)
    }
}

impl Drop for AgentControlSession {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

fn connect(socket_path: &Path) -> Result<UnixStream, ClientError> {
    UnixStream::connect(socket_path).map_err(|source| ClientError::Connect {
        path: socket_path.display().to_string(),
        source,
    })
}

fn write_line(stream: &mut UnixStream, line: Zeroizing<String>) -> Result<(), ClientError> {
    stream.write_all(line.as_bytes())?;
    drop(line);
    stream.flush()?;
    Ok(())
}

/// Reads NDJSON replies straight into a zeroizing buffer. Replies can carry released
/// secrets (`exec_env`, inject values), so no copy is left behind in a `BufReader`.
struct LineReader {
    pending: Zeroizing<Vec<u8>>,
}

impl Default for LineReader {
    /// Typical replies fit without reallocating, so no stale unzeroized copy is left behind.
    fn default() -> Self {
        Self {
            pending: Zeroizing::new(Vec::with_capacity(64 * 1024)),
        }
    }
}

impl LineReader {
    fn read_reply<Resp: DeserializeOwned>(
        &mut self,
        stream: &mut UnixStream,
    ) -> Result<Resp, ClientError> {
        let line = self.read_line(stream)?;
        let text = std::str::from_utf8(&line)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid UTF-8"))?;
        Ok(decode_ndjson_line_with_limit(text, MAX_RPC_RESPONSE_BYTES)?)
    }

    fn read_line(&mut self, stream: &mut UnixStream) -> Result<Zeroizing<Vec<u8>>, ClientError> {
        let mut chunk = Zeroizing::new([0u8; 8192]);
        loop {
            if let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
                let rest = Zeroizing::new(self.pending.split_off(pos + 1));
                let line = std::mem::replace(&mut self.pending, rest);
                return Ok(line);
            }
            if self.pending.len() > MAX_RPC_RESPONSE_BYTES + 1 {
                return Err(ClientError::Protocol(ProtocolError::LineTooLarge {
                    max: MAX_RPC_RESPONSE_BYTES,
                    actual: self.pending.len(),
                }));
            }
            let n = stream.read(&mut *chunk)?;
            if n == 0 {
                return Err(ClientError::EmptyReply);
            }
            self.pending
                .extend_from_slice(chunk.get(..n).unwrap_or_default());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latch_protocol::{
        AdminResponsePayload, DecisionCode, MAX_NDJSON_LINE_BYTES, VaultItemKind, VaultItemSummary,
        encode_ndjson_line_with_limit,
    };
    use std::collections::BTreeMap;
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::net::UnixListener;

    #[test]
    fn send_admin_request_reads_large_secret_list_response()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let sock_path = dir.path().join("admin.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let items: Vec<VaultItemSummary> = (0..500)
            .map(|i| VaultItemSummary {
                id: format!("item-uuid-{i:04}-0000-0000-0000-000000000000"),
                name: format!("service-{i:04}.example.com"),
                kind: VaultItemKind::Login,
                uris: vec![format!("https://service-{i:04}.example.com/login")],
                field_names: Vec::new(),
                browser_fillable: true,
            })
            .collect();
        let resp = AdminResponse {
            v: PROTOCOL_VERSION,
            id: "adm-1".to_owned(),
            ok: true,
            code: DecisionCode::Ok,
            message: Some("vault items".to_owned()),
            details: BTreeMap::new(),
            payload: Some(AdminResponsePayload::SecretList { items }),
        };
        let wire = encode_ndjson_line_with_limit(&resp, MAX_RPC_RESPONSE_BYTES)?;
        assert!(wire.len() > MAX_NDJSON_LINE_BYTES);

        let server = std::thread::spawn(move || -> Result<(), std::io::Error> {
            let (mut stream, _) = listener.accept()?;
            let mut reader = BufReader::new(stream.try_clone()?);
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line)?;
            stream.write_all(wire.as_bytes())?;
            stream.flush()?;
            Ok(())
        });

        let got = send_admin_request(&sock_path, AdminRequest::SecretList)?;
        server
            .join()
            .map_err(|_| std::io::Error::other("mock server thread panicked"))??;
        assert!(got.ok);
        assert!(matches!(
            got.payload,
            Some(AdminResponsePayload::SecretList { ref items }) if items.len() == 500
        ));
        Ok(())
    }
}
