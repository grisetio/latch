//! `exec` provider: a Live adapter over an administrator-configured helper program.
//!
//! The helper runs directly (no shell) with fixed arguments and a minimal environment. It reads
//! one JSON request line on stdin and writes one JSON object on stdout, as defined in
//! [`latch_protocol::vault_exec`].
//!
//! `value_kind` defaults to `totp_seed` for `totp` and `secret` otherwise. Latch turns TOTP seeds
//! into the current code, so a seed never leaves the provider. Before every run the program must
//! be an absolute path to an executable regular file owned by root or this user and not group- or
//! world-writable, reached only through directories with the same properties (sticky directories
//! such as `/nix/store` excepted), whether named directly or through symlinks. Runs are limited to
//! 10 seconds and 64 KiB of output, and the output buffer is zeroized.

use crate::error::VaultError;
use crate::mirror::totp_code;
use crate::model::{NeutralItemMeta, ResolvedField, VaultCapabilities, VaultStorageMode};
use crate::uri::FieldSelector;
use latch_crypto::secret::SecretString;
use latch_platform::current_uid;
pub use latch_protocol::vault_exec::VAULT_EXEC_PROTOCOL_VERSION as EXEC_PROTOCOL_VERSION;
use latch_protocol::vault_exec::{VaultExecRequest, VaultExecResponse, VaultExecValueKind};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zeroize::Zeroizing;

pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(10);

const READ_CHUNK: usize = 4096;
/// Variables passed through from `latchd`; everything else is cleared.
const PASSTHROUGH_ENV: &[&str] = &[
    "HOME", "PATH", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecProviderConfig {
    /// Latch vault ID (registry ID).
    pub id: String,
    /// Absolute path of the helper.
    pub program: PathBuf,
    /// Fixed arguments, passed verbatim (no shell).
    pub args: Vec<String>,
    /// Extra environment variables for the helper.
    pub env: BTreeMap<String, String>,
    /// Limit for one whole run.
    pub timeout: Duration,
}

impl ExecProviderConfig {
    pub fn new(id: impl Into<String>, program: impl Into<PathBuf>) -> Self {
        Self {
            id: id.into(),
            program: program.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            timeout: DEFAULT_EXEC_TIMEOUT,
        }
    }
}

pub struct ExecVaultProvider {
    config: ExecProviderConfig,
    expected_uid: u32,
}

impl ExecVaultProvider {
    /// Validates the configuration and the program now; the program is checked again before
    /// every run.
    pub fn new(config: ExecProviderConfig) -> Result<Self, VaultError> {
        if config.id.trim().is_empty() {
            return Err(VaultError::Config(
                "exec vault ID must not be empty".to_owned(),
            ));
        }
        let expected_uid = current_uid();
        verify_program(&config.program, expected_uid)?;
        Ok(Self {
            config,
            expected_uid,
        })
    }

    pub fn id(&self) -> &str {
        &self.config.id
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

    pub async fn list_metadata(&self) -> Result<Vec<NeutralItemMeta>, VaultError> {
        let mut response = self.run(&VaultExecRequest::list()).await?;
        let items = response.items.take().ok_or_else(|| {
            VaultError::Protocol("exec helper answered `list` without `items`".to_owned())
        })?;
        Ok(items
            .into_iter()
            .map(|item| NeutralItemMeta {
                item_id: item.id,
                vault_id: self.config.id.clone(),
                name: item.name,
                kind: item.kind,
                revision_date: item.revision_date.unwrap_or_default(),
                browser_fillable: item.browser_fillable,
                fields: item.fields,
                uris: item.uris,
                provider_meta: Vec::new(),
            })
            .collect())
    }

    pub async fn resolve_field(
        &self,
        item_id_or_title: &str,
        field: &str,
    ) -> Result<ResolvedField, VaultError> {
        let selector = FieldSelector::parse(field)?;
        self.resolve_selector(item_id_or_title, &selector).await
    }

    pub(crate) async fn resolve_selector(
        &self,
        item: &str,
        selector: &FieldSelector,
    ) -> Result<ResolvedField, VaultError> {
        if item.trim().is_empty() {
            return Err(VaultError::InvalidReference(
                "item reference must not be empty".to_owned(),
            ));
        }
        let spec = selector.spec();
        let mut response = self.run(&VaultExecRequest::resolve(item, &spec)).await?;
        let secret = SecretString::new(response.value.take().ok_or_else(|| {
            VaultError::Protocol("exec helper answered `resolve` without `value`".to_owned())
        })?);
        let value_kind = response.value_kind.unwrap_or(match selector {
            FieldSelector::Totp => VaultExecValueKind::TotpSeed,
            FieldSelector::Username | FieldSelector::Password | FieldSelector::Custom(_) => {
                VaultExecValueKind::Secret
            }
        });
        let (value, totp_remaining_secs) = match value_kind {
            VaultExecValueKind::Secret => (secret, None),
            VaultExecValueKind::TotpSeed => {
                let (code, remaining) = totp_code(&secret, crate::mirror::unix_now())?;
                (code, Some(remaining))
            }
            VaultExecValueKind::TotpCode => {
                let code = secret.as_str();
                if !(6..=10).contains(&code.len()) || !code.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(VaultError::Protocol(
                        "exec helper sent a malformed TOTP code".to_owned(),
                    ));
                }
                (secret, None)
            }
        };
        Ok(ResolvedField {
            vault_id: self.config.id.clone(),
            item_id: response
                .item_id
                .take()
                .unwrap_or_else(|| item.trim().to_owned()),
            item_name: response.name.take().unwrap_or_default(),
            field: spec,
            value,
            totp_remaining_secs,
        })
    }

    async fn run(&self, request: &VaultExecRequest) -> Result<VaultExecResponse, VaultError> {
        let program = verify_program(&self.config.program, self.expected_uid)?;
        let mut command = tokio::process::Command::new(&program);
        command.args(&self.config.args).env_clear();
        for key in PASSTHROUGH_ENV {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command
            .envs(&self.config.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = command.spawn()?;
        let mut line = serde_json::to_vec(request)
            .map_err(|e| VaultError::Protocol(format!("cannot encode request: {e}")))?;
        line.push(b'\n');
        let mut stdin = child.stdin.take();
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| VaultError::Protocol("exec helper has no stdout".to_owned()))?;

        let exchange = async {
            if let Some(stdin) = stdin.as_mut() {
                // A helper that answers without reading its input closes the pipe early.
                match stdin.write_all(&line).await {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                    Err(e) => return Err(VaultError::Io(e)),
                }
            }
            drop(stdin.take());
            let mut output = Zeroizing::new(Vec::with_capacity(MAX_OUTPUT_BYTES + READ_CHUNK));
            let mut chunk = Zeroizing::new([0u8; READ_CHUNK]);
            loop {
                let n = stdout.read(chunk.as_mut_slice()).await?;
                if n == 0 {
                    break;
                }
                if output.len() + n > MAX_OUTPUT_BYTES {
                    return Err(VaultError::Protocol(format!(
                        "exec helper wrote more than {MAX_OUTPUT_BYTES} bytes"
                    )));
                }
                output.extend_from_slice(chunk.get(..n).unwrap_or_default());
            }
            let status = child.wait().await?;
            Ok((status, output))
        };
        let (status, output) = tokio::time::timeout(self.config.timeout, exchange)
            .await
            .map_err(|_| VaultError::Timeout(self.config.timeout))??;
        parse_response(status, &output)
    }
}

fn parse_response(status: ExitStatus, output: &[u8]) -> Result<VaultExecResponse, VaultError> {
    let trimmed = output.trim_ascii();
    let parsed = if trimmed.is_empty() {
        None
    } else {
        Some(serde_json::from_slice::<VaultExecResponse>(trimmed))
    };
    match parsed {
        Some(Ok(response)) => {
            if let Some(error) = &response.error {
                return Err(map_error(&error.code, error.message.clone()));
            }
            if !status.success() {
                return Err(exit_error(status));
            }
            Ok(response)
        }
        // A failed run's unreadable output is reported as the exit status, never echoed.
        Some(Err(_)) | None if !status.success() => Err(exit_error(status)),
        Some(Err(e)) => Err(VaultError::Protocol(format!(
            "unreadable exec helper output at line {}, column {}",
            e.line(),
            e.column()
        ))),
        None => Err(VaultError::Protocol("exec helper wrote nothing".to_owned())),
    }
}

fn exit_error(status: ExitStatus) -> VaultError {
    VaultError::Provider {
        code: "exit".to_owned(),
        message: format!("exec helper failed: {status}"),
    }
}

fn map_error(code: &str, message: String) -> VaultError {
    match code {
        "locked" => VaultError::Locked,
        "not_found" | "not-found" => VaultError::NotFound(message),
        "forbidden" | "denied" => VaultError::Forbidden(message),
        "ambiguous" => VaultError::Provider {
            code: code.to_owned(),
            message,
        },
        "unsupported" => VaultError::Unsupported(message),
        other => VaultError::Provider {
            code: other.to_owned(),
            message,
        },
    }
}

/// Checks the helper and every directory leading to it; returns the resolved program path.
pub fn verify_program(program: &Path, uid: u32) -> Result<PathBuf, VaultError> {
    let insecure = |path: &Path, reason: &str| {
        VaultError::Config(format!(
            "exec helper `{}` is unsafe: `{}` {reason}",
            program.display(),
            path.display()
        ))
    };
    if !program.is_absolute() {
        return Err(insecure(program, "is not an absolute path"));
    }
    let target = std::fs::canonicalize(program)?;
    let meta = std::fs::metadata(&target)?;
    if !meta.is_file() {
        return Err(insecure(&target, "is not a regular file"));
    }
    if meta.uid() != 0 && meta.uid() != uid {
        return Err(insecure(&target, "is owned by another user"));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(insecure(&target, "is group- or world-writable"));
    }
    if meta.mode() & 0o100 == 0 {
        return Err(insecure(&target, "is not executable by its owner"));
    }
    // Directories of the resolved file, then those holding the configured path (whose symlinks
    // could otherwise be repointed).
    let literal_dirs = if target == program {
        None
    } else {
        Some(program.ancestors().skip(1))
    };
    for dir in target
        .ancestors()
        .skip(1)
        .chain(literal_dirs.into_iter().flatten())
    {
        let meta = std::fs::metadata(dir)?;
        if meta.uid() != 0 && meta.uid() != uid {
            return Err(insecure(dir, "is a directory owned by another user"));
        }
        if meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0 {
            return Err(insecure(
                dir,
                "is a group- or world-writable directory without the sticky bit",
            ));
        }
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use latch_protocol::VaultItemKind;
    use std::os::unix::fs::PermissionsExt as _;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A helper that answers by request content, in a private (0700) directory.
    const HELPER: &str = r#"#!/bin/sh
read -r request
case "$request" in
  *'"op":"list"'*)
    printf '%s\n' '{"items":[{"id":"i-1","name":"GitHub","kind":"login","fields":["username","password","totp"],"uris":["https://github.com"]},{"id":"i-2","name":"Deploy"}]}' ;;
  *'"item":"GitHub","field":"password"'*)
    printf '%s' '{"value":"hunter2","item_id":"i-1","name":"GitHub"}' ;;
  *'"field":"totp"'*)
    printf '%s\n' '{"value":"JBSWY3DPEHPK3PXP","item_id":"i-1"}' ;;
  *'"item":"Coded"'*)
    printf '%s\n' '{"value":"654321","value_kind":"totp_code"}' ;;
  *'"item":"Locked"'*)
    printf '%s\n' '{"error":{"code":"locked","message":"unlock first"}}'; exit 3 ;;
  *'"item":"Missing"'*)
    printf '%s\n' '{"error":{"code":"not_found","message":"no item Missing"}}' ;;
  *'"item":"Huge"'*)
    head -c 70000 /dev/zero | tr '\0' 'a' ;;
  *'"item":"Slow"'*)
    sleep 5 ;;
  *'"item":"Crash"'*)
    printf 'secret-ish garbage'; exit 2 ;;
  *'"item":"UnknownKind"'*)
    printf '%s' '{"value":"private-value","value_kind":"private-kind"}' ;;
  *)
    printf '%s\n' "{\"error\":{\"code\":\"unexpected\",\"message\":\"bad request\"}}" ;;
esac
"#;

    struct Fixture {
        _dir: tempfile::TempDir,
        program: PathBuf,
    }

    fn fixture(mode: u32) -> Result<Fixture, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let program = dir.path().join("helper.sh");
        std::fs::write(&program, HELPER)?;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(mode))?;
        Ok(Fixture { _dir: dir, program })
    }

    fn provider(fixture: &Fixture) -> Result<ExecVaultProvider, VaultError> {
        let mut config = ExecProviderConfig::new("ops", &fixture.program);
        config.timeout = Duration::from_millis(1500);
        ExecVaultProvider::new(config)
    }

    #[tokio::test]
    async fn resolves_lists_and_turns_seeds_into_codes() -> TestResult {
        let fixture = fixture(0o700)?;
        let ops = provider(&fixture)?;
        assert_eq!(ops.capabilities().storage_mode, VaultStorageMode::Live);

        let password = ops.resolve_field("GitHub", "password").await?;
        assert_eq!(password.value.as_str(), "hunter2");
        assert_eq!(
            (password.item_id.as_str(), password.item_name.as_str()),
            ("i-1", "GitHub")
        );
        assert_eq!(password.vault_id, "ops");

        let totp = ops.resolve_field("GitHub", "totp").await?;
        assert_eq!(totp.value.len(), 6);
        assert_ne!(totp.value.as_str(), "JBSWY3DPEHPK3PXP");
        assert!(totp.totp_remaining_secs.is_some());

        let coded = ops.resolve_field("Coded", "field:otp").await?;
        assert_eq!(coded.value.as_str(), "654321");
        assert_eq!(coded.item_id, "Coded");

        let items = ops.list_metadata().await?;
        assert_eq!(items.len(), 2);
        assert_eq!(items.first().map(|i| i.kind), Some(VaultItemKind::Login));
        assert_eq!(items.get(1).map(|i| i.kind), Some(VaultItemKind::Secret));
        Ok(())
    }

    #[tokio::test]
    async fn maps_failures_without_echoing_output() -> TestResult {
        let fixture = fixture(0o700)?;
        let ops = provider(&fixture)?;
        assert!(matches!(
            ops.resolve_field("Locked", "password").await,
            Err(VaultError::Locked)
        ));
        assert!(matches!(
            ops.resolve_field("Missing", "password").await,
            Err(VaultError::NotFound(ref m)) if m == "no item Missing"
        ));
        assert!(matches!(
            ops.resolve_field("Huge", "password").await,
            Err(VaultError::Protocol(ref m)) if m.contains("more than")
        ));
        let crash = ops.resolve_field("Crash", "password").await;
        assert!(
            matches!(&crash, Err(VaultError::Provider { code, message }) if code == "exit" && !message.contains("garbage")),
            "{crash:?}"
        );
        assert!(matches!(
            ops.resolve_field("UnknownKind", "password").await,
            Err(VaultError::Protocol(ref m)) if m.contains("unreadable") && !m.contains("private")
        ));
        assert!(matches!(
            ops.resolve_field("Slow", "password").await,
            Err(VaultError::Timeout(_))
        ));
        assert!(matches!(
            ops.resolve_field("GitHub", "field:latch.x").await,
            Err(VaultError::InvalidReference(_))
        ));
        Ok(())
    }

    #[test]
    fn refuses_writable_relative_or_symlinked_writable_programs() -> TestResult {
        let world = fixture(0o777)?;
        assert!(
            matches!(provider(&world), Err(VaultError::Config(ref m)) if m.contains("writable"))
        );
        let group = fixture(0o770)?;
        assert!(matches!(provider(&group), Err(VaultError::Config(_))));
        let not_exec = fixture(0o600)?;
        assert!(matches!(provider(&not_exec), Err(VaultError::Config(_))));

        // A safe symlink to a world-writable file is still refused.
        let link = world._dir.path().join("link.sh");
        std::os::unix::fs::symlink(&world.program, &link)?;
        let linked = Fixture {
            _dir: tempfile::tempdir()?,
            program: link,
        };
        assert!(matches!(provider(&linked), Err(VaultError::Config(_))));

        // A writable directory on the path is refused too.
        let open_dir = fixture(0o700)?;
        std::fs::set_permissions(open_dir._dir.path(), std::fs::Permissions::from_mode(0o777))?;
        assert!(
            matches!(provider(&open_dir), Err(VaultError::Config(ref m)) if m.contains("directory"))
        );

        let relative = ExecVaultProvider::new(ExecProviderConfig::new("ops", "helper.sh"));
        assert!(matches!(relative, Err(VaultError::Config(_))));
        Ok(())
    }

    #[tokio::test]
    async fn rechecks_the_program_before_every_run() -> TestResult {
        let fixture = fixture(0o700)?;
        let ops = provider(&fixture)?;
        std::fs::set_permissions(&fixture.program, std::fs::Permissions::from_mode(0o777))?;
        assert!(matches!(
            ops.resolve_field("GitHub", "password").await,
            Err(VaultError::Config(_))
        ));
        Ok(())
    }
}
