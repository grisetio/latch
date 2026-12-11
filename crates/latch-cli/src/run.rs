//! `latch run <cap> -- <cmd...>`: ephemeral in-memory env injection with chunk-buffered
//! stdout/stderr secret masking and 100ms tail hold.

use latch_proxy::StreamingRedactor;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

const TAIL_HOLD_MS: u64 = 100;

/// Runs `cmd` with ephemeral in-memory `env` injection and masks any occurrences of
/// `scrub_values` (raw, URL-encoded, base64, JSON-escaped) across arbitrary stdout/stderr
/// chunk boundaries with a 100ms tail hold.
pub fn run_with_masked_output(
    cmd: &[String],
    env: &BTreeMap<String, String>,
    scrub_values: &[String],
) -> Result<i32, std::io::Error> {
    let Some((program, args)) = cmd.split_first() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "missing command to execute after `--`",
        ));
    };

    let mut child = Command::new(program)
        .args(args)
        .env_remove("LATCH_LEASE_TOKEN")
        .envs(env)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let scrub_out = scrub_values.to_vec();
    let stdout_handle = child_stdout
        .map(|pipe| thread::spawn(move || pump_masked_stream(pipe, std::io::stdout(), &scrub_out)));

    let scrub_err = scrub_values.to_vec();
    let stderr_handle = child_stderr
        .map(|pipe| thread::spawn(move || pump_masked_stream(pipe, std::io::stderr(), &scrub_err)));

    let status = child.wait()?;

    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }

    Ok(status.code().unwrap_or(1))
}

fn pump_masked_stream<R, W>(mut reader: R, mut writer: W, scrub_values: &[String])
where
    R: Read + Send + 'static,
    W: Write,
{
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let read_thread = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(slice) = buf.get(..n)
                        && tx.send(slice.to_vec()).is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut redactor = StreamingRedactor::from_raw_secrets(scrub_values);
    let hold = Duration::from_millis(TAIL_HOLD_MS);

    loop {
        match rx.recv_timeout(hold) {
            Ok(chunk) => {
                let emitted = redactor.push_chunk(&chunk);
                if !emitted.is_empty() {
                    let _ = writer.write_all(&emitted);
                    let _ = writer.flush();
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if redactor.has_pending() {
                    let flushed = redactor.flush_idle();
                    if !flushed.is_empty() {
                        let _ = writer.write_all(&flushed);
                        let _ = writer.flush();
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                let tail = redactor.finish();
                if !tail.is_empty() {
                    let _ = writer.write_all(&tail);
                    let _ = writer.flush();
                }
                break;
            }
        }
    }

    let _ = read_thread.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pump_masks_secret_split_across_reads() {
        let secret = "sk-live-secret-987654";
        let data = format!("before {secret} after");
        let cursor = std::io::Cursor::new(data.into_bytes());
        let mut sink = Vec::new();
        pump_masked_stream(cursor, &mut sink, &[secret.to_owned()]);
        let out = String::from_utf8(sink).unwrap_or_default();
        assert!(!out.contains(secret));
        assert_eq!(out, format!("before {} after", "*".repeat(secret.len())));
    }
}
