//! `deadbolt` provider: a Live adapter over a local Deadbolt daemon (`daemon.sock`).
//!
//! Speaks Deadbolt's control protocol (v48): one JSON line per connection,
//! `{"v":48,"cmd":"resolve","refs":[...],"purpose":...}` answered by
//! `{"type":"ok","reply":{"reply":"secrets","secrets":[{vault,item,title,field,value,file}]}}` or
//! `{"type":"error","code":...,"message":...}`; and `{"v":48,"cmd":"status"}`. Deadbolt resolves
//! titles and short IDs itself and returns the current code for one-time password fields.
//!
//! Nothing Deadbolt returns is written to Latch's store. Before connecting, the socket must be a
//! real socket owned by this user, and after connecting the peer must run as this user. Lines are
//! capped at 64 KiB, the whole exchange at 10 seconds, and every buffer that held a reply is
//! zeroized.

use crate::error::VaultError;
use crate::model::{
    NeutralItemMeta, ResolvePurpose, ResolvedField, VaultCapabilities, VaultStorageMode,
};
use crate::uri::{DEADBOLT_SCHEME, FieldSelector, percent_encode};
use latch_crypto::secret::SecretString;
use latch_platform::{current_uid, peer_identity, verify_socket_owner};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::time::{Instant, timeout_at};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEADBOLT_PROTOCOL_VERSION: u32 = 48;
pub const MAX_LINE_BYTES: usize = 64 * 1024;
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);

const READ_CHUNK: usize = 4096;
/// Event or change lines tolerated before the final reply.
const MAX_SKIPPED_MESSAGES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadboltProviderConfig {
    /// Latch vault ID (registry ID).
    pub id: String,
    /// Deadbolt's `daemon.sock`; `None` uses Deadbolt's default for its default store.
    pub socket_path: Option<PathBuf>,
    /// Deadbolt vault name or ID used when a reference names none; `None` is Deadbolt's default.
    pub vault: Option<String>,
    /// Limit for one whole exchange (connect, write, and read).
    pub io_timeout: Duration,
}

impl DeadboltProviderConfig {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            socket_path: None,
            vault: None,
            io_timeout: DEFAULT_IO_TIMEOUT,
        }
    }
}

/// What Deadbolt's `status` reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadboltStatus {
    pub protocol: u32,
    pub version: String,
    pub initialized: bool,
    pub unlocked: bool,
}

pub struct DeadboltVaultProvider {
    config: DeadboltProviderConfig,
    socket_path: PathBuf,
    expected_uid: u32,
}

impl DeadboltVaultProvider {
    pub fn new(config: DeadboltProviderConfig) -> Result<Self, VaultError> {
        if config.id.trim().is_empty() {
            return Err(VaultError::Config(
                "Deadbolt vault ID must not be empty".to_owned(),
            ));
        }
        let socket_path = match &config.socket_path {
            Some(path) => path.clone(),
            None => default_socket_path()?,
        };
        if !socket_path.is_absolute() {
            return Err(VaultError::Config(format!(
                "Deadbolt socket path `{}` must be absolute",
                socket_path.display()
            )));
        }
        Ok(Self {
            config,
            socket_path,
            expected_uid: current_uid(),
        })
    }

    pub fn id(&self) -> &str {
        &self.config.id
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn capabilities(&self) -> VaultCapabilities {
        VaultCapabilities {
            read: true,
            write: false,
            sync: false,
            passkeys: false,
            storage_mode: VaultStorageMode::Live,
        }
    }

    pub async fn status(&self) -> Result<DeadboltStatus, VaultError> {
        let reply = self.exchange(&WireRequest::status()).await?;
        if reply.kind != "status" {
            return Err(unexpected_reply(&reply.kind));
        }
        match (reply.protocol, reply.initialized, reply.unlocked) {
            (Some(protocol), Some(initialized), Some(unlocked)) => Ok(DeadboltStatus {
                protocol,
                version: reply.version.clone().unwrap_or_default(),
                initialized,
                unlocked,
            }),
            _ => Err(VaultError::Protocol(
                "Deadbolt status reply is missing fields".to_owned(),
            )),
        }
    }

    /// Fails unless the daemon speaks protocol v48 and is set up and unlocked.
    pub async fn check_ready(&self) -> Result<DeadboltStatus, VaultError> {
        let status = self.status().await?;
        if status.protocol != DEADBOLT_PROTOCOL_VERSION {
            return Err(VaultError::Protocol(format!(
                "Deadbolt daemon speaks protocol v{}, Latch speaks v{DEADBOLT_PROTOCOL_VERSION}",
                status.protocol
            )));
        }
        if !status.initialized || !status.unlocked {
            return Err(VaultError::Locked);
        }
        Ok(status)
    }

    pub async fn resolve_field(
        &self,
        item_id_or_title: &str,
        field: &str,
    ) -> Result<ResolvedField, VaultError> {
        self.resolve_field_for(item_id_or_title, field, ResolvePurpose::Read)
            .await
    }

    pub async fn resolve_field_for(
        &self,
        item_id_or_title: &str,
        field: &str,
        purpose: ResolvePurpose,
    ) -> Result<ResolvedField, VaultError> {
        let selector = FieldSelector::parse(field)?;
        self.resolve_ref(None, item_id_or_title, &selector, purpose)
            .await
    }

    /// Resolves one value in Deadbolt vault `vault` (or the configured one).
    pub(crate) async fn resolve_ref(
        &self,
        vault: Option<&str>,
        item: &str,
        selector: &FieldSelector,
        purpose: ResolvePurpose,
    ) -> Result<ResolvedField, VaultError> {
        let reference = deadbolt_reference(vault.or(self.config.vault.as_deref()), item, selector)?;
        let mut reply = self
            .exchange(&WireRequest::resolve(&reference, purpose))
            .await?;
        if reply.kind != "secrets" {
            return Err(unexpected_reply(&reply.kind));
        }
        let secret = match reply.secrets.as_mut_slice() {
            [one] => std::mem::take(one),
            other => {
                return Err(VaultError::Protocol(format!(
                    "Deadbolt returned {} values for one reference",
                    other.len()
                )));
            }
        };
        if secret.file {
            return Err(VaultError::Unsupported(format!(
                "`{}` is a file field; Latch does not deliver Deadbolt file fields",
                secret.field
            )));
        }
        Ok(ResolvedField {
            vault_id: self.config.id.clone(),
            item_id: secret.item.clone(),
            item_name: secret.title.clone(),
            field: selector.spec(),
            value: SecretString::new(secret.value.clone()),
            totp_remaining_secs: None,
        })
    }

    /// A Live provider never exports whole items.
    pub async fn list_metadata(&self) -> Result<Vec<NeutralItemMeta>, VaultError> {
        Err(VaultError::Unsupported(
            "Deadbolt vaults are resolved by reference and never listed through Latch".to_owned(),
        ))
    }

    async fn exchange(&self, request: &WireRequest<'_>) -> Result<WireReply, VaultError> {
        let deadline = Instant::now() + self.config.io_timeout;
        let timed_out = || VaultError::Timeout(self.config.io_timeout);
        verify_socket_owner(&self.socket_path, self.expected_uid)?;
        let mut stream = timeout_at(deadline, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| timed_out())??;
        let peer = peer_identity(&stream)?;
        if peer.uid != self.expected_uid {
            return Err(VaultError::Forbidden(format!(
                "Deadbolt socket peer runs as uid {}, expected uid {}",
                peer.uid, self.expected_uid
            )));
        }

        let mut line = serde_json::to_vec(request)
            .map_err(|e| VaultError::Protocol(format!("cannot encode request: {e}")))?;
        line.push(b'\n');
        timeout_at(deadline, stream.write_all(&line))
            .await
            .map_err(|_| timed_out())??;

        let mut reader = LineReader::new(&mut stream);
        for _ in 0..=MAX_SKIPPED_MESSAGES {
            let line = timeout_at(deadline, reader.next_line())
                .await
                .map_err(|_| timed_out())??
                .ok_or_else(|| {
                    VaultError::Protocol(
                        "Deadbolt closed the connection without a reply".to_owned(),
                    )
                })?;
            let message: WireMessage = serde_json::from_slice(&line)
                .map_err(|e| VaultError::Protocol(format!("unreadable Deadbolt reply: {e}")))?;
            match message.kind.as_str() {
                "ok" => {
                    return message.reply.ok_or_else(|| {
                        VaultError::Protocol("Deadbolt `ok` without a reply".to_owned())
                    });
                }
                "error" => {
                    return Err(map_error(
                        message.code.as_deref().unwrap_or("failed"),
                        message.message.unwrap_or_default(),
                    ));
                }
                // Interactive events and change notices are never answered here.
                "event" | "change" => {}
                other => {
                    return Err(VaultError::Protocol(format!(
                        "unknown Deadbolt message type `{other}`"
                    )));
                }
            }
        }
        Err(VaultError::Protocol(
            "Deadbolt sent too many messages without a reply".to_owned(),
        ))
    }
}

/// `deadbolt://[vault/]item/field` for `selector`, in Deadbolt's field names.
fn deadbolt_reference(
    vault: Option<&str>,
    item: &str,
    selector: &FieldSelector,
) -> Result<String, VaultError> {
    if item.trim().is_empty() || vault.is_some_and(|v| v.trim().is_empty()) {
        return Err(VaultError::InvalidReference(
            "Deadbolt references need a non-empty vault and item".to_owned(),
        ));
    }
    let field = match selector {
        FieldSelector::Username => "username",
        FieldSelector::Password => "password",
        FieldSelector::Totp => "otp",
        FieldSelector::Custom(name) => name.as_str(),
    };
    let mut reference = DEADBOLT_SCHEME.to_owned();
    if let Some(vault) = vault {
        reference.push_str(&percent_encode(vault));
        reference.push('/');
    }
    reference.push_str(&percent_encode(item));
    reference.push('/');
    reference.push_str(&percent_encode(field));
    Ok(reference)
}

fn map_error(code: &str, message: String) -> VaultError {
    match code {
        "locked" => VaultError::Locked,
        "not-found" | "not_found" => VaultError::NotFound(message),
        "forbidden" | "not-enrolled" | "denied" | "cancelled" => VaultError::Forbidden(message),
        "version" => VaultError::Protocol(format!(
            "Deadbolt refused protocol v{DEADBOLT_PROTOCOL_VERSION}: {message}"
        )),
        other => VaultError::Provider {
            code: other.to_owned(),
            message,
        },
    }
}

fn unexpected_reply(kind: &str) -> VaultError {
    VaultError::Protocol(format!("unexpected Deadbolt reply `{kind}`"))
}

/// Deadbolt's socket for its default store: `$XDG_RUNTIME_DIR/deadbolt/daemon.sock`, else
/// `/run/user/<uid>/deadbolt/daemon.sock` when that directory is this user's, else
/// `$TMPDIR/deadbolt-<uid>/daemon.sock`.
pub fn default_socket_path() -> Result<PathBuf, VaultError> {
    let uid = current_uid();
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    let run_user = std::fs::metadata(&run_user)
        .ok()
        .filter(|meta| {
            use std::os::unix::fs::MetadataExt as _;
            meta.is_dir() && meta.uid() == uid
        })
        .map(|_| run_user);
    default_socket_path_with(
        |name| std::env::var_os(name),
        uid,
        &std::env::temp_dir(),
        run_user,
    )
}

/// [`default_socket_path`] for an explicit environment. A store Deadbolt keeps outside its
/// default location (`DEADBOLT_HOME`, or a non-default `XDG_DATA_HOME`) has a socket named after
/// a hash of the store path, so it must be configured explicitly.
pub fn default_socket_path_with(
    vars: impl Fn(&str) -> Option<OsString>,
    uid: u32,
    temp_dir: &Path,
    run_user_dir: Option<PathBuf>,
) -> Result<PathBuf, VaultError> {
    let var = |name: &str| vars(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let home = vars("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| temp_dir.to_path_buf());
    let default_data = home.join(".local").join("share").join("deadbolt");
    let data = var("DEADBOLT_HOME").unwrap_or_else(|| {
        var("XDG_DATA_HOME")
            .unwrap_or_else(|| home.join(".local").join("share"))
            .join("deadbolt")
    });
    if var("DEADBOLT_HOME").is_some() || data != default_data {
        return Err(VaultError::Config(format!(
            "Deadbolt keeps the store at `{}` outside its default location, so its daemon \
             socket name is derived from that path; set socket_path explicitly",
            data.display()
        )));
    }
    let runtime = match var("XDG_RUNTIME_DIR").or(run_user_dir) {
        Some(dir) => dir.join("deadbolt"),
        None => temp_dir.join(format!("deadbolt-{uid}")),
    };
    Ok(runtime.join("daemon.sock"))
}

#[derive(Serialize)]
struct WireRequest<'a> {
    v: u32,
    cmd: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refs: Option<[&'a str; 1]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    purpose: Option<ResolvePurpose>,
}

impl<'a> WireRequest<'a> {
    fn status() -> Self {
        Self {
            v: DEADBOLT_PROTOCOL_VERSION,
            cmd: "status",
            refs: None,
            purpose: None,
        }
    }

    fn resolve(reference: &'a str, purpose: ResolvePurpose) -> Self {
        Self {
            v: DEADBOLT_PROTOCOL_VERSION,
            cmd: "resolve",
            refs: Some([reference]),
            purpose: Some(purpose),
        }
    }
}

// Flat structs rather than tagged enums: serde buffers a tagged enum's whole content (secret
// values included) in its own unzeroized tree before dispatching on the tag.
#[derive(Deserialize)]
struct WireMessage {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    reply: Option<WireReply>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct WireReply {
    #[serde(rename = "reply")]
    kind: String,
    #[serde(default)]
    secrets: Vec<WireSecret>,
    #[serde(default)]
    protocol: Option<u32>,
    #[serde(default)]
    initialized: Option<bool>,
    #[serde(default)]
    unlocked: Option<bool>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Default, Deserialize, Zeroize, ZeroizeOnDrop)]
struct WireSecret {
    #[serde(default)]
    vault: String,
    item: String,
    #[serde(default)]
    title: String,
    field: String,
    value: String,
    #[serde(default)]
    file: bool,
}

/// Newline-delimited reader whose buffers never reallocate and are zeroized on drop.
struct LineReader<R> {
    inner: R,
    pending: Zeroizing<Vec<u8>>,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            pending: Zeroizing::new(Vec::with_capacity(MAX_LINE_BYTES + READ_CHUNK)),
        }
    }

    async fn next_line(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        let mut chunk = Zeroizing::new([0u8; READ_CHUNK]);
        loop {
            if let Some(end) = self.pending.iter().position(|b| *b == b'\n') {
                if end > MAX_LINE_BYTES {
                    return Err(line_too_long());
                }
                let line = Zeroizing::new(self.pending.get(..end).unwrap_or_default().to_vec());
                self.pending.drain(..=end);
                return Ok(Some(line));
            }
            if self.pending.len() > MAX_LINE_BYTES {
                return Err(line_too_long());
            }
            let n = self.inner.read(chunk.as_mut_slice()).await?;
            if n == 0 {
                return if self.pending.is_empty() {
                    Ok(None)
                } else {
                    Err(VaultError::Protocol(
                        "Deadbolt reply ended in the middle of a line".to_owned(),
                    ))
                };
            }
            self.pending
                .extend_from_slice(chunk.get(..n).unwrap_or_default());
        }
    }
}

fn line_too_long() -> VaultError {
    VaultError::Protocol(format!(
        "Deadbolt reply line exceeds {MAX_LINE_BYTES} bytes"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt as _, BufReader};
    use tokio::net::UnixListener;
    use tokio::task::JoinHandle;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    type MockDaemon = (PathBuf, JoinHandle<Option<Value>>);
    type ErrorCheck = fn(&VaultError) -> bool;

    /// One-connection mock daemon: records the request line and sends `replies` verbatim.
    fn mock_daemon(
        dir: &Path,
        replies: Vec<String>,
    ) -> Result<MockDaemon, Box<dyn std::error::Error>> {
        let path = dir.join("daemon.sock");
        let listener = UnixListener::bind(&path)?;
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.ok()?;
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            let request = lines.next_line().await.ok()??;
            for reply in replies {
                if write.write_all(reply.as_bytes()).await.is_err() {
                    break;
                }
            }
            let _ = write.shutdown().await;
            // Keep the connection open until the client hangs up.
            let _ = lines.next_line().await;
            serde_json::from_str(&request).ok()
        });
        Ok((path, task))
    }

    fn provider(path: PathBuf) -> Result<DeadboltVaultProvider, VaultError> {
        DeadboltVaultProvider::new(DeadboltProviderConfig {
            socket_path: Some(path),
            io_timeout: Duration::from_millis(500),
            ..DeadboltProviderConfig::new("db")
        })
    }

    fn line(value: &Value) -> String {
        format!("{value}\n")
    }

    fn secrets(field: &str, value: &str, file: bool) -> String {
        line(&json!({
            "type": "ok",
            "reply": {"reply": "secrets", "secrets": [{
                "vault": "personal", "item": "a1b2c3d4e5", "title": "GitHub",
                "field": field, "value": value, "file": file
            }]}
        }))
    }

    #[tokio::test]
    async fn resolves_through_the_v48_resolve_command() -> TestResult {
        let dir = tempfile::tempdir()?;
        let event = line(&json!({"type": "event", "event": {"event": "progress"}}));
        let (path, server) = mock_daemon(
            dir.path(),
            vec![event, secrets("token", "ghp_live_value", false)],
        )?;
        let db = provider(path)?;
        let resolved = db
            .resolve_ref(
                Some("personal"),
                "CI/CD key",
                &FieldSelector::Custom("token".to_owned()),
                ResolvePurpose::Run,
            )
            .await?;
        assert_eq!(resolved.value.as_str(), "ghp_live_value");
        assert_eq!(resolved.vault_id, "db");
        assert_eq!(resolved.item_id, "a1b2c3d4e5");
        assert_eq!(resolved.item_name, "GitHub");
        assert_eq!(resolved.field, "field:token");
        assert!(!format!("{resolved:?}").contains("ghp_live_value"));
        assert_eq!(
            server.await?,
            Some(json!({
                "v": 48, "cmd": "resolve",
                "refs": ["deadbolt://personal/CI%2FCD key/token"],
                "purpose": "run"
            }))
        );
        Ok(())
    }

    #[tokio::test]
    async fn totp_maps_to_deadbolts_otp_field_and_default_vault() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (path, server) = mock_daemon(dir.path(), vec![secrets("otp", "123456", false)])?;
        let mut config = DeadboltProviderConfig::new("db");
        config.socket_path = Some(path);
        config.vault = Some("work".to_owned());
        let db = DeadboltVaultProvider::new(config)?;
        let code = db.resolve_field("GitHub", "totp").await?;
        assert_eq!(code.value.as_str(), "123456");
        assert_eq!(code.field, "totp");
        let request = server.await?.ok_or("request")?;
        assert_eq!(request["refs"], json!(["deadbolt://work/GitHub/otp"]));
        assert_eq!(request["purpose"], "read");
        Ok(())
    }

    #[tokio::test]
    async fn maps_daemon_errors() -> TestResult {
        let cases: [(&str, ErrorCheck); 6] = [
            ("locked", |e| matches!(e, VaultError::Locked)),
            (
                "not-found",
                |e| matches!(e, VaultError::NotFound(m) if m == "no such item"),
            ),
            ("forbidden", |e| matches!(e, VaultError::Forbidden(_))),
            ("version", |e| matches!(e, VaultError::Protocol(_))),
            (
                "failed",
                |e| matches!(e, VaultError::Provider { code, .. } if code == "failed"),
            ),
            (
                "brand-new",
                |e| matches!(e, VaultError::Provider { code, .. } if code == "brand-new"),
            ),
        ];
        for (code, check) in cases {
            let dir = tempfile::tempdir()?;
            let reply = line(&json!({"type": "error", "code": code, "message": "no such item"}));
            let (path, _server) = mock_daemon(dir.path(), vec![reply])?;
            let err = provider(path)?
                .resolve_field("GitHub", "password")
                .await
                .err()
                .ok_or("expected an error")?;
            assert!(check(&err), "{code}: {err:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn refuses_files_oversized_lines_and_bad_replies() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (path, _s) = mock_daemon(dir.path(), vec![secrets("cert", "Y2VydA==", true)])?;
        assert!(matches!(
            provider(path)?.resolve_field("GitHub", "field:cert").await,
            Err(VaultError::Unsupported(_))
        ));

        let dir = tempfile::tempdir()?;
        let huge = secrets("token", &"x".repeat(MAX_LINE_BYTES + 1), false);
        let (path, _s) = mock_daemon(dir.path(), vec![huge])?;
        assert!(matches!(
            provider(path)?.resolve_field("GitHub", "password").await,
            Err(VaultError::Protocol(ref m)) if m.contains("exceeds")
        ));

        let dir = tempfile::tempdir()?;
        let two = line(&json!({"type": "ok", "reply": {"reply": "secrets", "secrets": []}}));
        let (path, _s) = mock_daemon(dir.path(), vec![two])?;
        assert!(matches!(
            provider(path)?.resolve_field("GitHub", "password").await,
            Err(VaultError::Protocol(_))
        ));

        let dir = tempfile::tempdir()?;
        let (path, _s) = mock_daemon(dir.path(), vec!["{\"type\":\"ok\"".to_owned()])?;
        assert!(matches!(
            provider(path)?.resolve_field("GitHub", "password").await,
            Err(VaultError::Protocol(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn times_out_on_a_silent_daemon() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&path)?;
        let _server = tokio::spawn(async move {
            let accepted = listener.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(accepted);
        });
        let err = provider(path)?.resolve_field("GitHub", "password").await;
        assert!(matches!(err, Err(VaultError::Timeout(_))), "{err:?}");
        Ok(())
    }

    #[tokio::test]
    async fn refuses_paths_that_are_not_sockets() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("daemon.sock");
        std::fs::write(&path, b"not a socket")?;
        assert!(matches!(
            provider(path)?.resolve_field("GitHub", "password").await,
            Err(VaultError::Platform(_))
        ));
        let missing = dir.path().join("missing.sock");
        assert!(provider(missing)?.status().await.is_err());
        assert!(provider(PathBuf::from("relative.sock")).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn reads_status() -> TestResult {
        let dir = tempfile::tempdir()?;
        let reply = line(&json!({"type": "ok", "reply": {
            "reply": "status", "pid": 42, "version": "0.9.0", "protocol": 48,
            "home": "/home/u/.local/share/deadbolt", "initialized": true, "unlocked": false,
            "locks_in_secs": null, "device": null
        }}));
        let (path, server) = mock_daemon(dir.path(), vec![reply])?;
        let db = provider(path)?;
        let status = db.status().await?;
        assert_eq!(
            status,
            DeadboltStatus {
                protocol: 48,
                version: "0.9.0".to_owned(),
                initialized: true,
                unlocked: false
            }
        );
        assert_eq!(server.await?, Some(json!({"v": 48, "cmd": "status"})));
        Ok(())
    }

    #[test]
    fn default_socket_path_follows_deadbolt() -> TestResult {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| OsString::from(v))
            }
        };
        let tmp = Path::new("/tmp/t");
        assert_eq!(
            default_socket_path_with(
                env(&[("HOME", "/home/u"), ("XDG_RUNTIME_DIR", "/run/me")]),
                501,
                tmp,
                None
            )?,
            Path::new("/run/me/deadbolt/daemon.sock")
        );
        assert_eq!(
            default_socket_path_with(
                env(&[("HOME", "/home/u")]),
                501,
                tmp,
                Some(PathBuf::from("/run/user/501"))
            )?,
            Path::new("/run/user/501/deadbolt/daemon.sock")
        );
        assert_eq!(
            default_socket_path_with(
                env(&[("HOME", "/home/u"), ("XDG_RUNTIME_DIR", "")]),
                501,
                tmp,
                None
            )?,
            Path::new("/tmp/t/deadbolt-501/daemon.sock")
        );
        // XDG_DATA_HOME spelling out the default keeps the default socket.
        assert!(
            default_socket_path_with(
                env(&[
                    ("HOME", "/home/u"),
                    ("XDG_DATA_HOME", "/home/u/.local/share")
                ]),
                501,
                tmp,
                None
            )
            .is_ok()
        );
        for custom in [
            env(&[("HOME", "/home/u"), ("DEADBOLT_HOME", "/srv/db")]),
            env(&[("HOME", "/home/u"), ("XDG_DATA_HOME", "/data")]),
        ] {
            assert!(matches!(
                default_socket_path_with(custom, 501, tmp, None),
                Err(VaultError::Config(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn references_escape_names_and_map_fields() -> TestResult {
        assert_eq!(
            deadbolt_reference(Some("a/b"), "100%", &FieldSelector::Password)?,
            "deadbolt://a%2Fb/100%25/password"
        );
        assert_eq!(
            deadbolt_reference(None, "GitHub", &FieldSelector::Username)?,
            "deadbolt://GitHub/username"
        );
        assert!(deadbolt_reference(Some(" "), "GitHub", &FieldSelector::Totp).is_err());
        Ok(())
    }
}
