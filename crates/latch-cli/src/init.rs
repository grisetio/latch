use crate::profile::{
    create_dir_0700, generate_uuid_v4, write_file_0600_atomic_new, write_file_0600_new,
};
use crate::service::{
    PartialFiles, ProfileStartSummary, find_in_path, print_start_summary,
    provision_secure_enclave_files, start_profile_service,
};
use clap::ValueEnum;
use latch_daemon::{
    ApproverConfig, DaemonConfig, StarterApprover, StarterSpec, StarterUnseal, StarterVault,
};
use latch_platform::paths::{ProfilePaths, default_keys_dir_for_current_user};
use latch_protocol::{KeyFile, parse_key_file};
use serde::Serialize;
use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum VaultArg {
    Local,
    Bitwarden,
    Deadbolt,
}

impl VaultArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Bitwarden => "bitwarden",
            Self::Deadbolt => "deadbolt",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ApproverArg {
    Auto,
    Se,
    Fido2,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum UnsealArg {
    Auto,
    Se,
    Passphrase,
}

#[derive(Clone, Debug)]
pub struct InitArgs {
    pub vault: VaultArg,
    pub bitwarden_url: Option<String>,
    pub bitwarden_email: Option<String>,
    pub approver: ApproverArg,
    pub approver_socket: Option<PathBuf>,
    pub keys_dirs: Vec<PathBuf>,
    pub unseal: UnsealArg,
    pub config: Option<PathBuf>,
    pub start: bool,
    pub dry_run: bool,
    pub yes: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ResolvedApprover {
    Se { binary: PathBuf },
    Fido2,
    None,
}

impl ResolvedApprover {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Se { .. } => "se",
            Self::Fido2 => "fido2",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ResolvedUnseal {
    AgeSe {
        age_bin: PathBuf,
        age_plugin_se_bin: PathBuf,
    },
    Passphrase,
}

impl ResolvedUnseal {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::AgeSe { .. } => "se",
            Self::Passphrase => "passphrase",
        }
    }
}

#[derive(Serialize)]
struct InitSummary {
    profile: String,
    dry_run: bool,
    config_path: String,
    data_dir: String,
    runtime_dir: String,
    vault: &'static str,
    approver: &'static str,
    approvers: Vec<String>,
    unseal: &'static str,
    keys_dirs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending_key_file: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    install_commands: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<ProfileStartSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_toml: Option<String>,
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn find_helper(program: &str) -> Option<PathBuf> {
    if let Some(found) = find_in_path(program) {
        return Some(found);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(program);
        if is_executable_file(&sibling) {
            return Some(sibling);
        }
    }
    None
}

fn has_fido2_device() -> bool {
    let Ok(out) = Command::new("fido2-token")
        .arg("-L")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    String::from_utf8_lossy(&out.stdout).lines().any(|line| {
        line.split_once(": ")
            .is_some_and(|(dev, _)| !dev.trim().is_empty())
    })
}

fn resolve_approver_with(
    requested: ApproverArg,
    is_macos: bool,
    find_se: impl FnOnce() -> Option<PathBuf>,
    has_fido2: impl FnOnce() -> bool,
) -> Result<ResolvedApprover, String> {
    match requested {
        ApproverArg::None => Ok(ResolvedApprover::None),
        ApproverArg::Se => {
            if !is_macos {
                return Err(
                    "`--approver se` is only available on macOS with Secure Enclave".to_owned(),
                );
            }
            let binary = find_se()
                .ok_or_else(|| "`--approver se` requires `latch-se-approver` on PATH".to_owned())?;
            Ok(ResolvedApprover::Se { binary })
        }
        ApproverArg::Fido2 => Ok(ResolvedApprover::Fido2),
        ApproverArg::Auto => {
            if is_macos && let Some(binary) = find_se() {
                return Ok(ResolvedApprover::Se { binary });
            }
            if has_fido2() {
                return Ok(ResolvedApprover::Fido2);
            }
            Ok(ResolvedApprover::None)
        }
    }
}

fn resolve_unseal_with(
    requested: UnsealArg,
    is_macos: bool,
    find_age: impl FnOnce() -> Option<PathBuf>,
    find_se_plugin: impl FnOnce() -> Option<PathBuf>,
) -> Result<ResolvedUnseal, String> {
    match requested {
        UnsealArg::Passphrase => Ok(ResolvedUnseal::Passphrase),
        UnsealArg::Se => {
            if !is_macos {
                return Err(
                    "`--unseal se` is only available on macOS with Secure Enclave".to_owned(),
                );
            }
            let age_bin =
                find_age().ok_or_else(|| "`--unseal se` requires `age` on PATH".to_owned())?;
            let age_plugin_se_bin = find_se_plugin()
                .ok_or_else(|| "`--unseal se` requires `age-plugin-se` on PATH".to_owned())?;
            Ok(ResolvedUnseal::AgeSe {
                age_bin,
                age_plugin_se_bin,
            })
        }
        UnsealArg::Auto => {
            if is_macos
                && let (Some(age_bin), Some(age_plugin_se_bin)) = (find_age(), find_se_plugin())
            {
                return Ok(ResolvedUnseal::AgeSe {
                    age_bin,
                    age_plugin_se_bin,
                });
            }
            Ok(ResolvedUnseal::Passphrase)
        }
    }
}

fn resolve_bitwarden_url(
    explicit: Option<String>,
    yes: bool,
    interactive: bool,
) -> Result<String, String> {
    if let Some(url) = explicit
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        return Ok(url);
    }
    if yes || !interactive {
        return Err("`--vault bitwarden` requires `--bitwarden-url <URL>`".to_owned());
    }
    eprint!("Bitwarden server URL (e.g. https://vault.bitwarden.com): ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed reading Bitwarden URL from stdin: {e}"))?;
    let trimmed = line.trim().to_owned();
    if trimmed.is_empty() {
        return Err("`--vault bitwarden` requires a non-empty `--bitwarden-url <URL>`".to_owned());
    }
    Ok(trimmed)
}

fn resolve_bitwarden_email_from<R: std::io::BufRead>(
    explicit: Option<String>,
    interactive: bool,
    reader: &mut R,
) -> Result<Option<String>, String> {
    if let Some(email) = explicit {
        let trimmed = email.trim().to_owned();
        return Ok((!trimmed.is_empty()).then_some(trimmed));
    }
    if !interactive {
        return Ok(None);
    }
    eprint!("Bitwarden account email (leave blank to configure later): ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("failed reading Bitwarden email from stdin: {e}"))?;
    let trimmed = line.trim().to_owned();
    Ok((!trimmed.is_empty()).then_some(trimmed))
}

fn resolve_bitwarden_email(
    explicit: Option<String>,
    interactive: bool,
) -> Result<Option<String>, String> {
    let mut stdin = std::io::stdin().lock();
    resolve_bitwarden_email_from(explicit, interactive, &mut stdin)
}

fn shell_quote_str(text: &str) -> String {
    let safe = !text.is_empty()
        && text.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '+' | '@')
        });
    if safe {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

fn shell_quote(path: &Path) -> String {
    shell_quote_str(&path.display().to_string())
}

fn fido2_enroll_retry_command(helper: &Path, label: &str, pending_keys_dir: &Path) -> String {
    format!(
        "{} enroll --label {} --out {} --pin",
        shell_quote(helper),
        shell_quote_str(label),
        shell_quote(pending_keys_dir),
    )
}

fn root_install_commands(key_file: &Path, keys_dir: &Path) -> Vec<String> {
    let dir = shell_quote(keys_dir);
    let file = shell_quote(key_file);
    vec![
        format!("sudo install -d -o root -m 0755 {dir}"),
        format!("sudo install -o root -m 0644 {file} {dir}/"),
    ]
}

fn approver_label(profile: &str, kind: &str) -> String {
    format!("latch-{profile}-{kind}")
}

fn enrollment_commands(
    approver: &ResolvedApprover,
    keys_dir: &Path,
    pending_key: &Path,
    se_key: &Path,
    profile: &str,
) -> Vec<String> {
    match approver {
        ResolvedApprover::None => Vec::new(),
        ResolvedApprover::Se { binary } if keys_dir == default_keys_dir_for_current_user() => {
            vec![format!(
                "{} enroll --key-file {} --label {} --reuse-existing",
                shell_quote(binary),
                shell_quote(se_key),
                shell_quote_str(&approver_label(profile, "touch-id")),
            )]
        }
        ResolvedApprover::Se { .. } | ResolvedApprover::Fido2 => {
            root_install_commands(pending_key, keys_dir)
        }
    }
}

struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    fn create(parent: &Path, prefix: &str) -> Result<Self, String> {
        let unique = generate_uuid_v4()?;
        let path = parent.join(format!(".{prefix}-{}-{unique}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("failed creating staging dir `{}`: {e}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn publish_file_no_overwrite(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    std::fs::hard_link(src, dst)
}

fn enroll_se_key(
    binary: &Path,
    se_key_file: &Path,
    pending_keys_dir: &Path,
    profile: &str,
    rollback: &mut PartialFiles,
) -> Result<PathBuf, String> {
    if se_key_file.exists() {
        return Err(format!(
            "Secure Enclave approver key already exists at `{}`; move it aside or use a different profile",
            se_key_file.display()
        ));
    }
    let se_parent = se_key_file.parent().ok_or_else(|| {
        format!(
            "Secure Enclave key path `{}` has no parent directory",
            se_key_file.display()
        )
    })?;
    create_dir_0700(se_parent)?;
    create_dir_0700(pending_keys_dir)?;
    let stage = StagingDir::create(se_parent, "latch-se-stage")?;
    let staged_key_file = stage.path().join("se-approver.key");
    let label = approver_label(profile, "touch-id");
    let out = Command::new(binary)
        .args(["keygen", "--key-file"])
        .arg(&staged_key_file)
        .args(["--label", &label])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed spawning `{}`: {e}", binary.display()))?;
    if !out.status.success() {
        return Err(format!(
            "`{} keygen` failed ({}): {}",
            binary.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let parsed_json: KeyFile = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("invalid key file JSON from `{}`: {e}", binary.display()))?;
    let file_name = format!("{}.json", parsed_json.key_id);
    if parse_key_file(&file_name, &out.stdout).is_none() {
        return Err(format!(
            "`{}` produced a key file that failed validation",
            binary.display()
        ));
    }
    if let Err(err) = publish_file_no_overwrite(&staged_key_file, se_key_file) {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            return Err(format!(
                "Secure Enclave approver key already exists at `{}`; move it aside or use a different profile",
                se_key_file.display()
            ));
        }
        return Err(format!(
            "failed publishing Secure Enclave approver key `{}`: {err}",
            se_key_file.display()
        ));
    }
    rollback.track(se_key_file.to_path_buf());
    let pending_path = pending_keys_dir.join(&file_name);
    write_file_0600_new(&pending_path, &out.stdout)?;
    rollback.track(pending_path.clone());
    Ok(pending_path)
}

fn enroll_fido2_key_with(
    helper: &Path,
    pending_keys_dir: &Path,
    profile: &str,
    interactive: bool,
    rollback: &mut PartialFiles,
) -> Result<PathBuf, String> {
    create_dir_0700(pending_keys_dir)?;
    let stage = StagingDir::create(pending_keys_dir, "latch-fido2-stage")?;
    let label = approver_label(profile, "fido2");
    let mut cmd = Command::new(helper);
    cmd.args(["enroll", "--label", &label, "--out"])
        .arg(stage.path());
    if interactive {
        cmd.arg("--pin");
    }
    cmd.stdout(Stdio::null()).stderr(Stdio::inherit());
    if interactive {
        cmd.stdin(Stdio::inherit());
    } else {
        cmd.stdin(Stdio::null());
    }
    let status = cmd
        .status()
        .map_err(|e| format!("failed spawning `{}`: {e}", helper.display()))?;
    if !status.success() {
        let retry = fido2_enroll_retry_command(helper, &label, pending_keys_dir);
        return Err(format!(
            "`{} enroll` failed ({status}); retry in a terminal with: {retry}",
            helper.display()
        ));
    }
    let mut staged_files = list_json_files(stage.path())?;
    staged_files.sort();
    if staged_files.len() != 1 {
        let retry = fido2_enroll_retry_command(helper, &label, pending_keys_dir);
        return Err(format!(
            "`{} enroll` wrote {} key file(s) into staging dir (expected 1); retry in a terminal with: {retry}",
            helper.display(),
            staged_files.len()
        ));
    }
    let Some(staged_path) = staged_files.into_iter().next() else {
        return Err("missing staged FIDO2 key file".to_owned());
    };
    let file_name = staged_path.file_name().ok_or_else(|| {
        format!(
            "staged FIDO2 key path `{}` has no file name",
            staged_path.display()
        )
    })?;
    let pending_path = pending_keys_dir.join(file_name);
    if let Err(err) = publish_file_no_overwrite(&staged_path, &pending_path) {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            return Err(format!(
                "enrolled FIDO2 key already exists at `{}`; refusing to overwrite",
                pending_path.display()
            ));
        }
        return Err(format!(
            "failed publishing enrolled FIDO2 key `{}`: {err}",
            pending_path.display()
        ));
    }
    rollback.track(pending_path.clone());
    Ok(pending_path)
}

fn enroll_fido2_key(
    pending_keys_dir: &Path,
    profile: &str,
    interactive: bool,
    rollback: &mut PartialFiles,
) -> Result<PathBuf, String> {
    let helper = find_helper("latch-approve-fido2")
        .ok_or_else(|| "cannot find `latch-approve-fido2` next to `latch` or on PATH".to_owned())?;
    enroll_fido2_key_with(&helper, pending_keys_dir, profile, interactive, rollback)
}

fn list_json_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for entry in
        std::fs::read_dir(dir).map_err(|e| format!("failed reading `{}`: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("failed reading `{}`: {e}", dir.display()))?;
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "json") {
            files.push(path);
        }
    }
    Ok(files)
}

fn approver_kind_label(approver: &ApproverConfig) -> String {
    match approver {
        ApproverConfig::LocalSecureEnclave { .. } => "local_secure_enclave".to_owned(),
        ApproverConfig::LocalFido2 { .. } => "local_fido2".to_owned(),
        ApproverConfig::RelaySocket { .. } => "relay_socket".to_owned(),
        ApproverConfig::Exec { .. } => "exec".to_owned(),
    }
}

pub fn run_init(profile_name: &str, args: InitArgs, json_mode: bool) -> Result<(), String> {
    let paths = ProfilePaths::for_profile(profile_name)?;
    let custom_config = args.config.is_some();
    let config_path = args.config.unwrap_or_else(|| paths.config_file.clone());
    let interactive = !args.yes && std::io::stdin().is_terminal();

    let vault = match args.vault {
        VaultArg::Local => {
            if args.bitwarden_url.is_some() {
                return Err("`--bitwarden-url` is only valid with `--vault bitwarden`".to_owned());
            }
            if args.bitwarden_email.is_some() {
                return Err("`--bitwarden-email` is only valid with `--vault bitwarden`".to_owned());
            }
            StarterVault::Local
        }
        VaultArg::Bitwarden => {
            let base_url = resolve_bitwarden_url(args.bitwarden_url, args.yes, interactive)?;
            let email = resolve_bitwarden_email(args.bitwarden_email, interactive)?;
            StarterVault::Bitwarden {
                base_url,
                email,
                device_identifier: generate_uuid_v4()?,
            }
        }
        VaultArg::Deadbolt => {
            if args.bitwarden_url.is_some() {
                return Err("`--bitwarden-url` is only valid with `--vault bitwarden`".to_owned());
            }
            if args.bitwarden_email.is_some() {
                return Err("`--bitwarden-email` is only valid with `--vault bitwarden`".to_owned());
            }
            StarterVault::Deadbolt { socket_path: None }
        }
    };

    let resolved_approver = resolve_approver_with(
        args.approver,
        cfg!(target_os = "macos"),
        || find_helper("latch-se-approver"),
        has_fido2_device,
    )?;
    let resolved_unseal = resolve_unseal_with(
        args.unseal,
        cfg!(target_os = "macos"),
        || find_in_path("age"),
        || find_in_path("age-plugin-se"),
    )?;

    let keys_dirs = if args.keys_dirs.is_empty() {
        vec![default_keys_dir_for_current_user()]
    } else {
        args.keys_dirs
    };

    let se_key_file = paths.data_dir.join("se-approver.key");
    let mut approvers = Vec::new();
    match &resolved_approver {
        ResolvedApprover::None => {}
        ResolvedApprover::Se { binary } => {
            approvers.push(StarterApprover::SecureEnclave {
                binary: Some(binary.clone()),
                key_file: se_key_file.clone(),
            });
        }
        ResolvedApprover::Fido2 => {
            approvers.push(StarterApprover::Fido2 { device: None });
        }
    }
    if let Some(socket_path) = args.approver_socket {
        approvers.push(StarterApprover::Relay {
            name: "relay".to_owned(),
            socket_path,
        });
    }

    let starter_unseal = match &resolved_unseal {
        ResolvedUnseal::Passphrase => StarterUnseal::Passphrase,
        ResolvedUnseal::AgeSe { age_bin, .. } => StarterUnseal::AgeSe {
            age_identity_file: paths.se_identity_file.clone(),
            sealed_master_key_file: paths.sealed_master_key.clone(),
            age_bin: Some(age_bin.clone()),
        },
    };

    let spec = StarterSpec {
        paths: paths.clone(),
        vault,
        approvers,
        keys_dirs: keys_dirs.clone(),
        proxy_ports: None,
        allow_vault_browser_fill: false,
        enable_browser_socket: false,
        unseal: starter_unseal,
        backup: None,
    };
    let cfg = DaemonConfig::starter(spec).map_err(|e| e.to_string())?;
    let toml_text =
        toml::to_string_pretty(&cfg).map_err(|e| format!("failed serializing latch.toml: {e}"))?;

    let approver_kinds: Vec<String> = cfg.approvers.iter().map(approver_kind_label).collect();
    let target_keys_dir = keys_dirs
        .first()
        .cloned()
        .unwrap_or_else(default_keys_dir_for_current_user);
    let note = (args.vault == VaultArg::Bitwarden
        && cfg.bitwarden.as_ref().is_some_and(|bw| bw.email.is_none()))
    .then(|| {
        "set `[bitwarden].email` in `latch.toml` before running `latch vault sync`".to_owned()
    });

    let install_for = |pending_key: &Path| {
        enrollment_commands(
            &resolved_approver,
            &target_keys_dir,
            pending_key,
            &se_key_file,
            profile_name,
        )
    };
    if args.dry_run {
        let planned_install = install_for(&paths.pending_keys_dir.join("<keyId>.json"));
        let summary = InitSummary {
            profile: profile_name.to_owned(),
            dry_run: true,
            config_path: config_path.display().to_string(),
            data_dir: paths.data_dir.display().to_string(),
            runtime_dir: paths.runtime_dir.display().to_string(),
            vault: args.vault.as_str(),
            approver: resolved_approver.as_str(),
            approvers: approver_kinds,
            unseal: resolved_unseal.as_str(),
            keys_dirs: keys_dirs.iter().map(|p| p.display().to_string()).collect(),
            pending_key_file: None,
            install_commands: planned_install,
            service: None,
            note,
            config_toml: Some(toml_text),
        };
        print_summary(&summary, json_mode);
        return Ok(());
    }

    if config_path.exists() {
        return Err(format!(
            "config already exists at `{}`; refusing to overwrite",
            config_path.display()
        ));
    }

    if let Some(parent) = config_path.parent().filter(|p| !p.as_os_str().is_empty())
        && (!custom_config || !parent.exists())
    {
        create_dir_0700(parent)?;
    }
    create_dir_0700(&paths.data_dir)?;

    let mut enrolled_partial = PartialFiles::new();
    let pending_key_file = match &resolved_approver {
        ResolvedApprover::None => None,
        ResolvedApprover::Se { binary } => Some(enroll_se_key(
            binary,
            &se_key_file,
            &paths.pending_keys_dir,
            profile_name,
            &mut enrolled_partial,
        )?),
        ResolvedApprover::Fido2 => Some(enroll_fido2_key(
            &paths.pending_keys_dir,
            profile_name,
            interactive,
            &mut enrolled_partial,
        )?),
    };

    let mut se_partial = match &resolved_unseal {
        ResolvedUnseal::Passphrase => None,
        ResolvedUnseal::AgeSe {
            age_bin,
            age_plugin_se_bin,
        } => {
            let (_id, _sealed, partial) = provision_secure_enclave_files(
                &config_path,
                &paths.data_dir,
                age_plugin_se_bin,
                age_bin,
            )?;
            Some(partial)
        }
    };

    write_file_0600_atomic_new(&config_path, toml_text.as_bytes())?;
    enrolled_partial.disarm();
    if let Some(partial) = &mut se_partial {
        partial.disarm();
    }

    let install_commands = pending_key_file
        .as_deref()
        .map(install_for)
        .unwrap_or_default();

    let service = if args.start {
        let no_se = matches!(resolved_unseal, ResolvedUnseal::Passphrase);
        Some(start_profile_service(
            profile_name,
            Some(&config_path),
            no_se,
        )?)
    } else {
        None
    };

    let summary = InitSummary {
        profile: profile_name.to_owned(),
        dry_run: false,
        config_path: config_path.display().to_string(),
        data_dir: paths.data_dir.display().to_string(),
        runtime_dir: paths.runtime_dir.display().to_string(),
        vault: args.vault.as_str(),
        approver: resolved_approver.as_str(),
        approvers: approver_kinds,
        unseal: resolved_unseal.as_str(),
        keys_dirs: keys_dirs.iter().map(|p| p.display().to_string()).collect(),
        pending_key_file: pending_key_file.map(|p| p.display().to_string()),
        install_commands,
        service,
        note,
        config_toml: None,
    };
    print_summary(&summary, json_mode);
    Ok(())
}

fn print_summary(summary: &InitSummary, json_mode: bool) {
    if json_mode {
        if let Ok(s) = serde_json::to_string_pretty(summary) {
            println!("{s}");
        }
        return;
    }

    if summary.dry_run {
        println!(
            "DRY RUN — latch init plan for profile `{}` (no changes made):",
            summary.profile
        );
    } else {
        println!("initialized profile `{}`", summary.profile);
    }
    println!("  config: {}", summary.config_path);
    println!("  data dir: {}", summary.data_dir);
    println!("  runtime dir: {}", summary.runtime_dir);
    println!("  vault: {}", summary.vault);
    println!("  approver: {}", summary.approver);
    println!("  unseal: {}", summary.unseal);
    println!("  keys dirs: {}", summary.keys_dirs.join(", "));
    if let Some(pending) = &summary.pending_key_file {
        println!("  staged key file: {pending}");
    }
    if let Some(note) = &summary.note {
        println!("  note: {note}");
    }
    if !summary.install_commands.is_empty() {
        println!();
        println!(
            "Run as your user to install the public approval key (latch init never runs sudo):"
        );
        for cmd in &summary.install_commands {
            println!("  {cmd}");
        }
    }
    if let Some(service) = &summary.service {
        println!();
        print_start_summary(service);
    }
    if let Some(toml) = &summary.config_toml {
        println!();
        println!("# Rendered latch.toml:");
        print!("{toml}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approver_auto_prefers_se_on_macos_then_fido2_then_none() -> Result<(), String> {
        let se = resolve_approver_with(
            ApproverArg::Auto,
            true,
            || Some(PathBuf::from("/opt/latch-se-approver")),
            || true,
        )?;
        assert_eq!(
            se,
            ResolvedApprover::Se {
                binary: PathBuf::from("/opt/latch-se-approver")
            }
        );

        let fido_on_linux = resolve_approver_with(
            ApproverArg::Auto,
            false,
            || Some(PathBuf::from("/opt/latch-se-approver")),
            || true,
        )?;
        assert_eq!(fido_on_linux, ResolvedApprover::Fido2);

        let none_when_absent = resolve_approver_with(ApproverArg::Auto, false, || None, || false)?;
        assert_eq!(none_when_absent, ResolvedApprover::None);

        let explicit_se_on_linux = resolve_approver_with(
            ApproverArg::Se,
            false,
            || Some(PathBuf::from("/opt/latch-se-approver")),
            || false,
        );
        assert!(explicit_se_on_linux.is_err());
        Ok(())
    }

    #[test]
    fn unseal_auto_uses_se_only_on_macos_when_both_tools_exist() -> Result<(), String> {
        let macos_se = resolve_unseal_with(
            UnsealArg::Auto,
            true,
            || Some(PathBuf::from("/bin/age")),
            || Some(PathBuf::from("/bin/age-plugin-se")),
        )?;
        assert_eq!(
            macos_se,
            ResolvedUnseal::AgeSe {
                age_bin: PathBuf::from("/bin/age"),
                age_plugin_se_bin: PathBuf::from("/bin/age-plugin-se"),
            }
        );

        let linux_auto = resolve_unseal_with(
            UnsealArg::Auto,
            false,
            || Some(PathBuf::from("/bin/age")),
            || Some(PathBuf::from("/bin/age-plugin-se")),
        )?;
        assert_eq!(linux_auto, ResolvedUnseal::Passphrase);

        assert!(
            resolve_unseal_with(
                UnsealArg::Se,
                false,
                || Some(PathBuf::from("/bin/age")),
                || Some(PathBuf::from("/bin/age-plugin-se")),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn bitwarden_requires_url_when_non_interactive() {
        assert!(resolve_bitwarden_url(None, true, true).is_err());
        assert!(resolve_bitwarden_url(None, false, false).is_err());
        assert_eq!(
            resolve_bitwarden_url(Some(" https://vault.example ".to_owned()), true, false),
            Ok("https://vault.example".to_owned())
        );
    }

    #[test]
    fn enrollment_guidance_reuses_touch_id_only_for_the_standard_directory() {
        let se = ResolvedApprover::Se {
            binary: PathBuf::from("/opt/latch-se-approver"),
        };
        let standard = default_keys_dir_for_current_user();
        let custom = Path::new("/opt/custom keys");
        let local = Path::new("/Users/A B/profiles/work/se-approver.key");
        for pending in [
            Path::new("pending/<keyId>.json"),
            Path::new("pending/k.json"),
        ] {
            let commands =
                |approver, dir| enrollment_commands(approver, dir, pending, local, "work");
            assert_eq!(
                commands(&se, &standard),
                vec![
                    "/opt/latch-se-approver enroll --key-file '/Users/A B/profiles/work/se-approver.key' --label latch-work-touch-id --reuse-existing"
                ]
            );
            assert_eq!(
                commands(&se, custom),
                root_install_commands(pending, custom)
            );
            assert_eq!(
                commands(&ResolvedApprover::Fido2, &standard),
                root_install_commands(pending, &standard)
            );
            assert!(commands(&ResolvedApprover::None, &standard).is_empty());
        }
    }

    #[test]
    fn root_install_commands_format_plain_and_quoted_paths() {
        let plain = root_install_commands(
            Path::new("/home/alice/.local/share/latch/pending-keys/k1.json"),
            Path::new("/etc/latch/keys/alice"),
        );
        assert_eq!(
            plain,
            vec![
                "sudo install -d -o root -m 0755 /etc/latch/keys/alice",
                "sudo install -o root -m 0644 /home/alice/.local/share/latch/pending-keys/k1.json /etc/latch/keys/alice/",
            ]
        );
        let spaced = root_install_commands(
            Path::new("/tmp/a b/k1.json"),
            Path::new("/etc/latch/keys/alice smith"),
        );
        assert_eq!(
            spaced,
            vec![
                "sudo install -d -o root -m 0755 '/etc/latch/keys/alice smith'",
                "sudo install -o root -m 0644 '/tmp/a b/k1.json' '/etc/latch/keys/alice smith'/",
            ]
        );
    }

    fn write_test_script(path: &Path, body: &str) -> Result<(), Box<dyn std::error::Error>> {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 0755 \"$1\"", "sh"])
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(body.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(format!(
                "failed writing test script `{}`: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(())
    }

    #[test]
    fn fido2_enroll_passes_pin_only_when_interactive_and_retry_preserves_label()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let args_log = tmp.path().join("args.log");
        let mock_ok = tmp.path().join("mock-fido2-ok");
        write_test_script(
            &mock_ok,
            &format!(
                r#"#!/bin/sh
printf '%s\n' "$@" > '{}'
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--out" ]; then
    out="$2"
    shift 2
  else
    shift
  fi
done
printf '{{"version":1,"keyId":"k-pin"}}\n' > "$out/k-pin.json"
"#,
                args_log.display()
            ),
        )?;

        let interactive_dir = tmp.path().join("pending-interactive");
        let mut rb_interactive = PartialFiles::new();
        let enrolled_i = enroll_fido2_key_with(
            &mock_ok,
            &interactive_dir,
            "work",
            true,
            &mut rb_interactive,
        )?;
        rb_interactive.disarm();
        assert_eq!(enrolled_i, interactive_dir.join("k-pin.json"));
        let interactive_args: Vec<String> = std::fs::read_to_string(&args_log)?
            .lines()
            .map(str::to_owned)
            .collect();
        let Some(interactive_stage) = interactive_args.get(4) else {
            return Err("missing --out staging path".into());
        };
        assert_eq!(
            Path::new(interactive_stage).parent(),
            Some(interactive_dir.as_path())
        );
        assert!(
            Path::new(interactive_stage)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".latch-fido2-stage-"))
        );
        assert!(
            !Path::new(interactive_stage).exists(),
            "staging dir must be cleaned up after publish"
        );
        assert_eq!(
            interactive_args,
            vec![
                "enroll".to_owned(),
                "--label".to_owned(),
                "latch-work-fido2".to_owned(),
                "--out".to_owned(),
                interactive_stage.clone(),
                "--pin".to_owned(),
            ]
        );

        let batch_dir = tmp.path().join("pending-batch");
        let mut rb_batch = PartialFiles::new();
        let enrolled_b = enroll_fido2_key_with(&mock_ok, &batch_dir, "work", false, &mut rb_batch)?;
        rb_batch.disarm();
        assert_eq!(enrolled_b, batch_dir.join("k-pin.json"));
        let batch_args: Vec<String> = std::fs::read_to_string(&args_log)?
            .lines()
            .map(str::to_owned)
            .collect();
        let Some(batch_stage) = batch_args.get(4) else {
            return Err("missing --out staging path".into());
        };
        assert_eq!(Path::new(batch_stage).parent(), Some(batch_dir.as_path()));
        assert!(
            !Path::new(batch_stage).exists(),
            "staging dir must be cleaned up after publish"
        );
        assert_eq!(
            batch_args,
            vec![
                "enroll".to_owned(),
                "--label".to_owned(),
                "latch-work-fido2".to_owned(),
                "--out".to_owned(),
                batch_stage.clone(),
            ]
        );

        let mock_fail = tmp.path().join("mock-fido2-fail");
        write_test_script(&mock_fail, "#!/bin/sh\nexit 1\n")?;
        let fail_dir = tmp.path().join("pending dir");
        let mut rb_fail = PartialFiles::new();
        let err = enroll_fido2_key_with(&mock_fail, &fail_dir, "work", false, &mut rb_fail)
            .err()
            .ok_or("expected enroll failure")?;
        let expected_retry = format!(
            "{} enroll --label latch-work-fido2 --out {} --pin",
            shell_quote(&mock_fail),
            shell_quote(&fail_dir),
        );
        assert!(
            err.contains(&expected_retry),
            "retry guidance `{expected_retry}` missing from: {err}"
        );
        Ok(())
    }

    #[test]
    fn bitwarden_email_prompt_allows_empty_and_trims_input() -> Result<(), String> {
        let mut empty = std::io::Cursor::new(b"\n");
        assert_eq!(resolve_bitwarden_email_from(None, true, &mut empty)?, None);

        let mut entered = std::io::Cursor::new(b"  alice@example.com  \n");
        assert_eq!(
            resolve_bitwarden_email_from(None, true, &mut entered)?,
            Some("alice@example.com".to_owned())
        );

        let mut unused = std::io::Cursor::new(b"ignored@example.com\n");
        assert_eq!(
            resolve_bitwarden_email_from(None, false, &mut unused)?,
            None
        );
        assert_eq!(
            resolve_bitwarden_email_from(Some(" bob@example.com ".to_owned()), true, &mut unused)?,
            Some("bob@example.com".to_owned())
        );
        assert_eq!(
            resolve_bitwarden_email_from(Some("   ".to_owned()), true, &mut unused)?,
            None
        );
        Ok(())
    }

    #[test]
    fn se_enrollment_artifacts_roll_back_when_dropped_armed()
    -> Result<(), Box<dyn std::error::Error>> {
        use p256::pkcs8::EncodePublicKey as _;

        let tmp = tempfile::tempdir()?;
        let se_key_file = tmp.path().join("se-approver.key");
        let pending_dir = tmp.path().join("pending-keys");
        let mock_se = tmp.path().join("mock-se-approver");
        let sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let spki = sk.verifying_key().to_public_key_der()?;
        let kid = latch_protocol::key_id(spki.as_bytes());
        let key_file = KeyFile {
            version: 1,
            key_id: kid,
            alg: "es256".to_owned(),
            public_key: latch_protocol::b64::encode(spki.as_bytes()),
            label: "latch-personal-touch-id".to_owned(),
            security_level: "secure_enclave".to_owned(),
            enrolled_at: "2026-12-15T00:00:00Z".to_owned(),
            attestation_summary: None,
            webauthn: None,
            synced: false,
            aaguid: None,
        };
        let key_json = serde_json::to_string(&key_file)?;
        write_test_script(
            &mock_se,
            &format!(
                r#"#!/bin/sh
key_file=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--key-file" ]; then
    key_file="$2"
    shift 2
  else
    shift
  fi
done
printf 'sealed-se-key' > "$key_file"
printf '%s\n' '{key_json}'
"#
            ),
        )?;

        let pending_path = {
            let mut rollback = PartialFiles::new();
            let pending = enroll_se_key(
                &mock_se,
                &se_key_file,
                &pending_dir,
                "personal",
                &mut rollback,
            )?;
            assert!(se_key_file.exists());
            assert!(pending.exists());
            pending
        };
        assert!(
            !se_key_file.exists(),
            "se_key_file must be removed on rollback"
        );
        assert!(
            !pending_path.exists(),
            "pending_key_file must be removed on rollback"
        );

        let mut retry_rollback = PartialFiles::new();
        let retried = enroll_se_key(
            &mock_se,
            &se_key_file,
            &pending_dir,
            "personal",
            &mut retry_rollback,
        )?;
        retry_rollback.disarm();
        assert!(se_key_file.exists());
        assert!(retried.exists());
        Ok(())
    }

    #[test]
    fn concurrent_se_enrollment_rollback_preserves_winner_key()
    -> Result<(), Box<dyn std::error::Error>> {
        use p256::pkcs8::EncodePublicKey as _;

        let tmp = tempfile::tempdir()?;
        let se_key_file = tmp.path().join("se-approver.key");
        let pending_dir = tmp.path().join("pending-keys");
        let mock_se = tmp.path().join("mock-se-race");
        let sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let spki = sk.verifying_key().to_public_key_der()?;
        let kid = latch_protocol::key_id(spki.as_bytes());
        let key_file = KeyFile {
            version: 1,
            key_id: kid,
            alg: "es256".to_owned(),
            public_key: latch_protocol::b64::encode(spki.as_bytes()),
            label: "latch-personal-touch-id".to_owned(),
            security_level: "secure_enclave".to_owned(),
            enrolled_at: "2026-12-15T00:00:00Z".to_owned(),
            attestation_summary: None,
            webauthn: None,
            synced: false,
            aaguid: None,
        };
        let key_json = serde_json::to_string(&key_file)?;
        let winner_dest = shell_quote(&se_key_file);
        write_test_script(
            &mock_se,
            &format!(
                r#"#!/bin/sh
key_file=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--key-file" ]; then
    key_file="$2"
    shift 2
  else
    shift
  fi
done
printf 'winner-se-key' > {winner_dest}
printf 'loser-se-key' > "$key_file"
printf '%s\n' '{key_json}'
"#
            ),
        )?;

        let err = {
            let mut rollback = PartialFiles::new();
            enroll_se_key(
                &mock_se,
                &se_key_file,
                &pending_dir,
                "personal",
                &mut rollback,
            )
        };
        assert!(err.is_err(), "losing concurrent SE enrollment must fail");
        assert_eq!(
            std::fs::read_to_string(&se_key_file)?,
            "winner-se-key",
            "losing rollback must never delete or overwrite winner's se_key_file"
        );
        Ok(())
    }

    #[test]
    fn concurrent_fido2_enrollment_rollback_isolates_per_invocation_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let pending_dir = tmp.path().join("pending-keys");
        let mock_distinct = tmp.path().join("mock-fido2-distinct");
        let mock_collide = tmp.path().join("mock-fido2-collide");
        let winner_file = pending_dir.join("aaa-winner.json");
        let winner_quoted = shell_quote(&winner_file);

        write_test_script(
            &mock_distinct,
            &format!(
                r#"#!/bin/sh
out_dir=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--out" ]; then
    out_dir="$2"
    shift 2
  else
    shift
  fi
done
printf '{{"winner":true}}\n' > {winner_quoted}
printf '{{"loser":true}}\n' > "$out_dir/zzz-loser.json"
"#
            ),
        )?;

        let loser_path = {
            let mut rollback = PartialFiles::new();
            let path = enroll_fido2_key_with(
                &mock_distinct,
                &pending_dir,
                "personal",
                false,
                &mut rollback,
            )?;
            assert_eq!(
                path.file_name().and_then(|n| n.to_str()),
                Some("zzz-loser.json")
            );
            path
        };
        assert!(
            !loser_path.exists(),
            "loser's own staged key must roll back when dropped armed"
        );
        assert_eq!(
            std::fs::read_to_string(&winner_file)?,
            "{\"winner\":true}\n",
            "loser's rollback must never touch winner's key"
        );

        write_test_script(
            &mock_collide,
            r#"#!/bin/sh
out_dir=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--out" ]; then
    out_dir="$2"
    shift 2
  else
    shift
  fi
done
printf '{"loser_overwrite":true}\n' > "$out_dir/aaa-winner.json"
"#,
        )?;
        let err = {
            let mut rollback = PartialFiles::new();
            enroll_fido2_key_with(
                &mock_collide,
                &pending_dir,
                "personal",
                false,
                &mut rollback,
            )
        };
        assert!(
            err.is_err(),
            "colliding publish must fail without overwriting"
        );
        assert_eq!(
            std::fs::read_to_string(&winner_file)?,
            "{\"winner\":true}\n",
            "failed publish rollback must preserve existing winner key"
        );
        Ok(())
    }
}
