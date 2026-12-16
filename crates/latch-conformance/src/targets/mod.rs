//! Read-only probes. The CLI applies one deadline to the entire selected probe.
pub mod agent;
pub mod approver;
pub mod browser;
pub mod vault_exec;

use crate::Result;
use latch_protocol::{
    ApproverTransportMessage, ApproverTransportRequest, VaultExecRequest, VaultExecResponse,
    decode_ndjson_line_with_limit, encode_ndjson_line,
};
use serde::{Serialize, de::DeserializeOwned};
use std::path::Path;
use std::process::Stdio;
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
};
use tokio::net::UnixStream;
use tokio::process::Command;

fn decode<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T> {
    let line = std::str::from_utf8(bytes)?;
    decode_ndjson_line_with_limit(line, limit).map_err(|_| "invalid NDJSON response".into())
}

async fn socket<T: DeserializeOwned>(
    path: &Path,
    request: &impl Serialize,
    limit: usize,
) -> Result<T> {
    let mut stream = UnixStream::connect(path).await?;
    stream
        .write_all(encode_ndjson_line(request)?.as_bytes())
        .await?;
    let mut frame = Vec::new();
    BufReader::new(stream.take((limit + 2) as u64))
        .read_until(b'\n', &mut frame)
        .await?;
    if !frame.ends_with(b"\n") {
        return Err("incomplete or oversized reply".into());
    }
    decode(&frame, limit)
}

pub struct Helper<'a> {
    pub program: &'a Path,
    pub args: &'a [String],
}

// Keep each request paired with its decoder and the limit applied by
// the production caller. Vault helpers return a single JSON document.
// Approvers return a terminated NDJSON line.
trait Exchange: Serialize {
    type Reply;
    const MAX_OUTPUT: usize;
    /// Interactive NDJSON channels (such as `approval-v1`) treat stdin EOF as cancellation, so
    /// keep stdin open until a single newline-terminated reply line has been read.
    const KEEP_STDIN_OPEN: bool;
    fn parse(bytes: &[u8]) -> Result<Self::Reply>;
}

impl Exchange for VaultExecRequest {
    type Reply = VaultExecResponse;
    const MAX_OUTPUT: usize = latch_vault::exec::MAX_OUTPUT_BYTES;
    const KEEP_STDIN_OPEN: bool = false;
    fn parse(bytes: &[u8]) -> Result<Self::Reply> {
        serde_json::from_slice(bytes).map_err(|_| "invalid vault reply".into())
    }
}

impl Exchange for ApproverTransportRequest {
    type Reply = ApproverTransportMessage;
    const MAX_OUTPUT: usize = 256 * 1024 + 2;
    const KEEP_STDIN_OPEN: bool = true;
    fn parse(bytes: &[u8]) -> Result<Self::Reply> {
        if !bytes.ends_with(b"\n") {
            return Err("unterminated approval reply".into());
        }
        decode(bytes, Self::MAX_OUTPUT - 2)
    }
}

impl Helper<'_> {
    async fn exchange<T: Exchange>(&self, request: &T) -> Result<(bool, T::Reply)> {
        let mut cmd = Command::new(self.program);
        cmd.args(self.args).env_clear();
        for name in [
            "HOME", "PATH", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR",
        ] {
            if let Some(value) = std::env::var_os(name) {
                cmd.env(name, value);
            }
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().ok_or("missing helper stdin")?;
        let stdout = child.stdout.take().ok_or("missing helper stdout")?;
        let reply = exchange_io(request, stdin, stdout).await?;
        let status = child.wait().await?;
        Ok((status.success(), reply))
    }
}

async fn read_bounded_line(
    mut stdout: impl AsyncRead + Unpin,
    max_output: usize,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = stdout.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let Some(chunk) = buf.get(..n) else {
            break;
        };
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            if let Some(prefix) = chunk.get(..=pos) {
                bytes.extend_from_slice(prefix);
            }
            break;
        }
        bytes.extend_from_slice(chunk);
        if bytes.len() > max_output {
            break;
        }
    }
    Ok(bytes)
}

async fn exchange_io<T: Exchange>(
    request: &T,
    mut stdin: impl AsyncWrite + Unpin,
    stdout: impl AsyncRead + Unpin,
) -> Result<T::Reply> {
    // A helper can answer without reading the request.
    let line = encode_ndjson_line(request)?;
    match stdin.write_all(line.as_bytes()).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => return Err(e.into()),
    }
    match stdin.flush().await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => return Err(e.into()),
    }
    let mut bytes = if T::KEEP_STDIN_OPEN {
        let out = read_bounded_line(stdout, T::MAX_OUTPUT).await?;
        drop(stdin);
        out
    } else {
        drop(stdin);
        let mut out = Vec::new();
        stdout
            .take((T::MAX_OUTPUT + 1) as u64)
            .read_to_end(&mut out)
            .await?;
        out
    };
    let result = if bytes.len() > T::MAX_OUTPUT {
        Err("oversized helper reply".into())
    } else {
        T::parse(&bytes)
    };
    bytes.fill(0);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn early_stdin_close_still_requires_a_valid_reply() -> Result {
        // Drop the reader before the write so the test cannot race the helper.
        let closed_stdin = || tokio::io::duplex(1).0;
        let request = VaultExecRequest::list();
        let reply = exchange_io(&request, closed_stdin(), br#"{"items":[]}"#.as_slice()).await?;
        assert_eq!(reply.items, Some(Vec::new()));

        let err = exchange_io(&request, closed_stdin(), b"invalid".as_slice())
            .await
            .err()
            .ok_or("accepted malformed reply")?;
        assert_eq!(err.to_string(), "invalid vault reply");
        Ok(())
    }

    #[tokio::test]
    async fn approval_exchange_keeps_stdin_open_until_reply_line() -> Result {
        let (stdin_tx, mut stdin_rx) = tokio::io::duplex(1024);
        let (mut stdout_tx, stdout_rx) = tokio::io::duplex(1024);

        let helper = tokio::spawn(async move {
            let mut req_buf = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let n = stdin_rx.read(&mut byte).await?;
                if n == 0 {
                    return Err::<(), Box<dyn std::error::Error + Send + Sync>>(
                        "stdin closed before request completed".into(),
                    );
                }
                req_buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            // Stdin must remain open while the approver prepares its reply (EOF means cancel).
            let mut probe = [0u8; 1];
            tokio::select! {
                read = stdin_rx.read(&mut probe) => {
                    if matches!(read, Ok(0)) {
                        return Err("stdin closed prematurely before approval reply".into());
                    }
                }
                () = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
            stdout_tx
                .write_all(b"{\"type\":\"cancel\",\"reason\":\"ok\"}\n")
                .await?;
            stdout_tx.flush().await?;
            Ok(())
        });

        let request = ApproverTransportRequest::new("payload".to_owned());
        let reply = exchange_io(&request, stdin_tx, stdout_rx).await?;
        assert!(matches!(reply, ApproverTransportMessage::Cancel { .. }));
        helper
            .await
            .map_err(|e| format!("helper panicked: {e}"))??;
        Ok(())
    }
}
