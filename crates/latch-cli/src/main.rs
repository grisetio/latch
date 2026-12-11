//! `latch` CLI — synchronous agent and admin interface to `latchd`.

mod backup;
mod client;
mod mcp;
mod plist;
mod profile;
mod run;
mod service;
mod sops;

use clap::parser::ValueSource;
use clap::{ArgMatches, CommandFactory as _, FromArgMatches as _, Parser, Subcommand, ValueEnum};
use client::{send_admin_request, send_agent_request};
use latch_daemon::{BackupKeyMode, DaemonConfig, VaultBackend};
use latch_policy::AuditLedger;
use latch_protocol::{
    AdminRequest, AdminResponsePayload, AgentRequest, AgentResponse, AgentResponsePayload,
    BackupMaterial, BitwardenSyncCredentials, CapId, CapVerb, DecisionCode, UnlockMaterial,
    VaultItemKind, format_latch_error,
};
use profile::{DEFAULT_PROFILE, ProfileCreateArgs, ProfilePaths, resolve_profile_paths};
use std::collections::BTreeMap;
use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroize as _;

const EXIT_OK: u8 = 0;
const EXIT_ERROR: u8 = 1;
const EXIT_LOCKED: u8 = 3;
const EXIT_DENIED: u8 = 4;

#[derive(Parser, Debug)]
#[command(name = "latch", version, about = "Agentic secret broker CLI")]
struct Cli {
    /// Named profile (defaults to `personal`).
    #[arg(long, env = "LATCH_PROFILE", global = true)]
    profile: Option<String>,
    /// Path to `agent.sock`.
    #[arg(long, env = "LATCH_AGENT_SOCKET", global = true)]
    agent_socket: Option<PathBuf>,
    /// Path to `admin.sock`.
    #[arg(long, env = "LATCH_ADMIN_SOCKET", global = true)]
    admin_socket: Option<PathBuf>,
    /// Session or T3 thread ID.
    #[arg(long, env = "LATCH_SESSION_ID", global = true)]
    session_id: Option<String>,
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// List value-free capabilities in the catalog.
    Catalog,
    /// Show daemon status, lock state, active leases, and proxy addresses.
    Status,
    /// Request an attenuated capability lease.
    Request {
        cap: String,
        #[arg(long)]
        why: String,
        #[arg(long)]
        verb: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, value_delimiter = ',')]
        methods: Option<Vec<String>>,
        #[arg(long)]
        ttl: Option<u64>,
        #[arg(long)]
        max_uses: Option<u32>,
    },
    /// Wait for a pending hardware-signed approval request.
    Wait {
        request_id: String,
        #[arg(long, default_value_t = 120)]
        timeout: u64,
    },
    /// Run a command with ephemeral in-memory env injection and masked stdout/stderr.
    Run {
        cap: String,
        #[arg(long, env = "LATCH_LEASE_TOKEN")]
        lease: Option<String>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Initiate upstream cookie/session re-authentication for a capability.
    Reauth { cap: String },
    /// Run broker health and security diagnostics.
    Doctor,
    /// Verify the tamper-evident audit ledger hash chain.
    Audit {
        #[command(subcommand)]
        action: AuditCommands,
    },
    /// Manage local vault lock, sync, and encrypted offline backups.
    Vault {
        #[command(subcommand)]
        action: VaultCommands,
    },
    /// Inspect or revoke active capability leases.
    Lease {
        #[command(subcommand)]
        action: LeaseCommands,
    },
    /// Serve the value-free MCP JSON-RPC server over stdio.
    Mcp,
    /// Run, list, restore, prune, or purge encrypted multi-target vault backups.
    Backup {
        #[command(subcommand)]
        action: BackupCommands,
    },
    /// Create, list, start, stop, inspect handover, or destroy isolated Latch profiles.
    Profile {
        #[command(subcommand)]
        action: ProfileCommands,
    },
    /// Manage local-backend vault secrets (`set`, `list`, `delete`, `import-sops`).
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum BackendArg {
    Local,
    Bitwarden,
}

impl BackendArg {
    const fn to_vault_backend(self) -> VaultBackend {
        match self {
            Self::Local => VaultBackend::Local,
            Self::Bitwarden => VaultBackend::Bitwarden,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum BackupModeArg {
    CryptoShred,
    Personal,
}

impl BackupModeArg {
    const fn to_backup_key_mode(self) -> BackupKeyMode {
        match self {
            Self::CryptoShred => BackupKeyMode::CryptoShred,
            Self::Personal => BackupKeyMode::Personal,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SecretKindArg {
    Login,
    SecureNote,
    Secret,
}

impl SecretKindArg {
    const fn to_item_kind(self) -> VaultItemKind {
        match self {
            Self::Login => VaultItemKind::Login,
            Self::SecureNote => VaultItemKind::SecureNote,
            Self::Secret => VaultItemKind::Secret,
        }
    }
}

#[derive(Subcommand, Debug)]
enum BackupCommands {
    /// Export, restore-verify, PQ-wrap, and upload encrypted vault backups to all configured targets.
    Run {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        target: Option<String>,
    },
    /// List backup stamps across configured targets.
    List {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        target: Option<String>,
    },
    /// Download, unwrap, and import a backup snapshot into the active daemon vault.
    Restore {
        /// Stamp (`YYYYMMDDTHHMMSSZ`) or `latest`.
        stamp: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long)]
        sealed_key: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Prune old backup stamps keeping the newest N (requires hardware-signed T3 approval unless `--dry-run`).
    Prune {
        #[arg(long)]
        keep: usize,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Purge all backup files for this profile (requires hardware-signed T3 approval unless `--dry-run`).
    Purge {
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum ProfileCommands {
    /// Create a new isolated Latch profile with non-colliding ports and optional PQ backup config.
    Create {
        name: String,
        #[arg(long, value_enum, default_value_t = BackendArg::Local)]
        backend: BackendArg,
        #[arg(long, value_enum)]
        backup_mode: Option<BackupModeArg>,
        #[arg(long)]
        backup_recipient: Option<String>,
        #[arg(long = "ssh-target")]
        ssh_targets: Vec<String>,
        #[arg(long = "rclone-target")]
        rclone_targets: Vec<String>,
        #[arg(long = "local-target")]
        local_targets: Vec<String>,
        #[arg(long)]
        betake_profile: Option<PathBuf>,
        #[arg(long)]
        t3_elevation_socket: Option<PathBuf>,
        #[arg(long)]
        keys_dir: Option<PathBuf>,
    },
    /// List `personal` and all named profiles with live running/locked status.
    List,
    /// Install and start a named profile's `latchd` service (launchd on macOS, systemd user unit on Linux).
    Start {
        name: String,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Skip first-start Secure Enclave sealing of the vault master key on macOS.
        #[arg(long)]
        no_se: bool,
    },
    /// Stop a named profile's `latchd` service.
    Stop {
        name: String,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Print value-free handover manifest and backup inventory, optionally exporting an age-encrypted bundle.
    Handover {
        name: String,
        #[arg(long, num_args = 2, value_names = ["AGE_PUBKEY", "OUT_AGE"])]
        export_to: Option<Vec<String>>,
        /// Allow classical (`age1...`) handover recipients instead of post-quantum (`age1pq1...`).
        #[arg(long)]
        allow_classical_recipient: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Destroy a profile locally and across all remote backup targets (requires hardware-signed T3 approval unless `--dry-run`).
    Destroy {
        name: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum SecretCommands {
    /// Store or update a secret in a `local` backend vault.
    Set {
        name: String,
        #[arg(long, value_enum)]
        kind: Option<SecretKindArg>,
        #[arg(long = "uri")]
        uris: Vec<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        value_stdin: bool,
        #[arg(long)]
        totp_stdin: bool,
        #[arg(long = "field")]
        fields: Vec<String>,
        /// Read a secret custom field value from stdin (never argv); repeatable.
        #[arg(long = "field-stdin", value_name = "NAME")]
        field_stdin: Vec<String>,
        #[arg(long)]
        browser_fillable: Option<bool>,
        /// Replace all omitted fields instead of merging into an existing item.
        #[arg(long)]
        replace: bool,
    },
    /// List value-free summaries of stored secrets.
    List,
    /// Delete a secret from a `local` backend vault by ID or name.
    Delete { id_or_name: String },
    /// Decrypt a SOPS file in memory (`sops-pq -d`, fallback `sops -d`) and store each top-level key via `SecretSet`.
    ImportSops { file: PathBuf },
}

#[derive(Subcommand, Debug)]
enum AuditCommands {
    Verify {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        head: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum VaultCommands {
    /// Unlock the local vault (reads passphrase from TTY without echo or `--passphrase-stdin`; never argv).
    Unlock {
        #[arg(long)]
        passphrase_stdin: bool,
    },
    Lock,
    /// Sync items from Bitwarden (pass master password via `--passphrase-stdin` or `--prompt`, or omit to reuse sealed vault credentials).
    Sync {
        #[arg(long)]
        passphrase_stdin: bool,
        #[arg(long)]
        api_client_id: Option<String>,
        #[arg(long)]
        api_secret_stdin: bool,
        #[arg(long)]
        prompt: bool,
        /// Do not cache API key + derived UserKey in encrypted vault metadata.
        #[arg(long)]
        no_save_credentials: bool,
        /// Forget any previously cached Bitwarden auto-sync credentials and exit.
        #[arg(long)]
        forget_credentials: bool,
    },
    /// Export an encrypted offline backup (requires explicit passphrase or 32-byte recovery key via TTY/stdin).
    Backup {
        output_path: PathBuf,
        #[arg(long, conflicts_with = "recovery_key_stdin")]
        passphrase_stdin: bool,
        #[arg(long, conflicts_with = "passphrase_stdin")]
        recovery_key_stdin: bool,
    },
    /// Import an encrypted offline backup (requires explicit passphrase or 32-byte recovery key via TTY/stdin).
    Import {
        input_path: PathBuf,
        #[arg(long, conflicts_with = "recovery_key_stdin")]
        passphrase_stdin: bool,
        #[arg(long, conflicts_with = "passphrase_stdin")]
        recovery_key_stdin: bool,
    },
    /// Copy every `[bitwarden].allowed_collection_ids` item into a personal Bitwarden folder,
    /// re-encrypted inside latchd with the sealed UserKey (non-destructive, idempotent, value-free output).
    MigrateToFolder {
        folder_name: String,
    },
}

#[derive(Subcommand, Debug)]
enum LeaseCommands {
    List,
    Revoke { lease_id: String },
    RevokeThread { thread_id: String },
}

#[derive(Clone, Debug)]
pub(crate) struct SocketArg {
    pub(crate) value: Option<PathBuf>,
    pub(crate) from_command_line: bool,
}

impl SocketArg {
    fn from_matches(matches: &ArgMatches, id: &str, value: Option<PathBuf>) -> Self {
        Self {
            value,
            from_command_line: matches.value_source(id) == Some(ValueSource::CommandLine),
        }
    }

    /// Returns this socket path only when it was passed on the command line or when
    /// `target_profile` is `personal` (whose sockets `LATCH_AGENT_SOCKET`/`LATCH_ADMIN_SOCKET` describe).
    pub(crate) fn for_profile(&self, target_profile: &str) -> Option<&Path> {
        if self.from_command_line || target_profile == DEFAULT_PROFILE {
            self.value.as_deref()
        } else {
            None
        }
    }

    pub(crate) fn cli_only(&self) -> Option<&Path> {
        if self.from_command_line {
            self.value.as_deref()
        } else {
            None
        }
    }

    pub(crate) fn env_personal(&self) -> Option<&Path> {
        if !self.from_command_line {
            self.value.as_deref()
        } else {
            None
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SocketSelection {
    agent_sock: PathBuf,
    admin_sock: PathBuf,
    explicit_admin_sock: Option<PathBuf>,
}

/// Picks the agent/admin sockets for `profile_name`. An explicit `--agent-socket` /
/// `--admin-socket` flag always wins. `LATCH_AGENT_SOCKET` / `LATCH_ADMIN_SOCKET` describe
/// the `personal` daemon, so they are honored only on that profile; a named profile resolves
/// its own sockets from its `latch.toml` (when loadable) or its default runtime paths.
fn select_sockets(
    profile_name: &str,
    agent: SocketArg,
    admin: SocketArg,
    profile_paths: &ProfilePaths,
    profile_config: Option<&DaemonConfig>,
) -> SocketSelection {
    let honor_env = profile_name == DEFAULT_PROFILE;
    let pick = |arg: SocketArg| arg.value.filter(|_| arg.from_command_line || honor_env);
    let (default_agent, default_admin) = match profile_config.filter(|_| !honor_env) {
        Some(cfg) => (
            cfg.daemon.agent_socket.clone(),
            cfg.daemon.admin_socket.clone(),
        ),
        None => (
            profile_paths.agent_socket.clone(),
            profile_paths.admin_socket.clone(),
        ),
    };
    let explicit_admin_sock = pick(admin);
    SocketSelection {
        agent_sock: pick(agent).unwrap_or(default_agent),
        admin_sock: explicit_admin_sock.clone().unwrap_or(default_admin),
        explicit_admin_sock,
    }
}

fn load_named_profile_config(profile_name: &str, paths: &ProfilePaths) -> Option<DaemonConfig> {
    if profile_name == DEFAULT_PROFILE || !paths.config_path.exists() {
        return None;
    }
    DaemonConfig::load_from_path(&paths.config_path).ok()
}

fn main() -> ExitCode {
    let matches = Cli::command().get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(e) => e.exit(),
    };
    let profile_name = cli
        .profile
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
    let profile_paths = match resolve_profile_paths(&profile_name) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("latch: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let agent_arg = SocketArg::from_matches(&matches, "agent_socket", cli.agent_socket);
    let admin_arg = SocketArg::from_matches(&matches, "admin_socket", cli.admin_socket);
    let profile_config = if agent_arg.from_command_line && admin_arg.from_command_line {
        None
    } else {
        load_named_profile_config(&profile_name, &profile_paths)
    };
    let sockets = select_sockets(
        &profile_name,
        agent_arg,
        admin_arg.clone(),
        &profile_paths,
        profile_config.as_ref(),
    );
    // S11: Prefer `T3CODE_THREAD_ID`, fall back to `T3_THREAD_ID`, then `"cli-session"`.
    let session_id = cli
        .session_id
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("T3CODE_THREAD_ID")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .or_else(|| std::env::var("T3_THREAD_ID").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "cli-session".to_owned());

    let code = dispatch(
        cli.command,
        &profile_name,
        &sockets.agent_sock,
        &sockets.admin_sock,
        &admin_arg,
        &session_id,
        cli.json,
    );
    ExitCode::from(code)
}

fn dispatch(
    cmd: Commands,
    profile_name: &str,
    agent_sock: &Path,
    admin_sock: &Path,
    admin_arg: &SocketArg,
    session_id: &str,
    json_mode: bool,
) -> u8 {
    match cmd {
        Commands::Catalog => {
            let resp = match send_agent_request(agent_sock, session_id, AgentRequest::Catalog) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
            } else if let Some(AgentResponsePayload::Catalog { entries }) = &resp.payload {
                for entry in entries {
                    println!(
                        "{}\t{}\t{:?}\t{:?}\t{}",
                        entry.id, entry.verb, entry.approval_tier, entry.state, entry.description
                    );
                }
            }
            decision_to_exit_code(&resp)
        }
        Commands::Status => {
            let resp = match send_agent_request(agent_sock, session_id, AgentRequest::Status) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
            } else if let Some(AgentResponsePayload::Status {
                locked,
                active_leases,
                reverse_proxy_addr,
                forward_proxy_addr,
                ssh_agent_socket,
                ..
            }) = &resp.payload
            {
                println!(
                    "locked={} active_leases={} reverse_proxy={} forward_proxy={} ssh_agent={}",
                    locked,
                    active_leases,
                    reverse_proxy_addr.as_deref().unwrap_or("-"),
                    forward_proxy_addr.as_deref().unwrap_or("-"),
                    ssh_agent_socket.as_deref().unwrap_or("-"),
                );
                if *locked {
                    eprintln!(
                        "{}",
                        format_latch_error(
                            DecisionCode::BrokerDown,
                            "vault locked",
                            None,
                            Some("run `latch vault unlock`")
                        )
                    );
                    return EXIT_LOCKED;
                }
            }
            decision_to_exit_code(&resp)
        }
        Commands::Request {
            cap,
            why,
            verb,
            host,
            methods,
            ttl,
            max_uses,
        } => {
            let cap_id = match CapId::new(cap) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("latch: invalid capability id: {e}");
                    return EXIT_DENIED;
                }
            };
            let resolved_verb = match verb {
                Some(v) => match serde_json::from_value::<CapVerb>(serde_json::Value::String(v)) {
                    Ok(parsed) => parsed,
                    Err(e) => {
                        eprintln!("latch: invalid verb: {e}");
                        return EXIT_DENIED;
                    }
                },
                None => lookup_verb_from_catalog(agent_sock, session_id, &cap_id)
                    .unwrap_or(CapVerb::HttpProxy),
            };
            let resp = match send_agent_request(
                agent_sock,
                session_id,
                AgentRequest::RequestApproval {
                    cap_id,
                    verb: resolved_verb,
                    purpose: why,
                    host,
                    methods,
                    ttl_secs: ttl,
                    max_uses,
                },
            ) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
            } else {
                match &resp.payload {
                    Some(AgentResponsePayload::LeaseGranted { lease, lease_token }) => {
                        if let Some(tok) = lease_token {
                            println!(
                                "granted lease_id={} cap={} ttl={}s lease_token={}",
                                lease.lease_id, lease.cap_id, lease.remaining_ttl_secs, tok
                            );
                        } else {
                            println!(
                                "granted lease_id={} cap={} ttl={}s",
                                lease.lease_id, lease.cap_id, lease.remaining_ttl_secs
                            );
                        }
                    }
                    Some(AgentResponsePayload::ApprovalPending {
                        request_id,
                        expires_at,
                    }) => {
                        println!("pending request_id={request_id} expires_at={expires_at}");
                    }
                    _ => {}
                }
            }
            decision_to_exit_code(&resp)
        }
        Commands::Wait {
            request_id,
            timeout,
        } => {
            let resp = match send_agent_request(
                agent_sock,
                session_id,
                AgentRequest::WaitApproval {
                    request_id,
                    timeout_secs: timeout,
                },
            ) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
            } else if let Some(AgentResponsePayload::LeaseGranted { lease, lease_token }) =
                &resp.payload
            {
                if let Some(tok) = lease_token {
                    println!(
                        "approved lease_id={} cap={} key_id={} lease_token={}",
                        lease.lease_id,
                        lease.cap_id,
                        lease.approved_by_key_id.as_deref().unwrap_or("-"),
                        tok
                    );
                } else {
                    println!(
                        "approved lease_id={} cap={} key_id={}",
                        lease.lease_id,
                        lease.cap_id,
                        lease.approved_by_key_id.as_deref().unwrap_or("-")
                    );
                }
            }
            decision_to_exit_code(&resp)
        }
        Commands::Run { cap, lease, cmd } => {
            let cap_id = match CapId::new(cap) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("latch: invalid capability id: {e}");
                    return EXIT_DENIED;
                }
            };
            let resp = match send_agent_request(
                agent_sock,
                session_id,
                AgentRequest::ExecEnv {
                    cap_ids: vec![cap_id],
                    command: cmd.clone(),
                    lease_token: lease,
                },
            ) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if resp.code != DecisionCode::Ok {
                return decision_to_exit_code(&resp);
            }
            let Some(AgentResponsePayload::ExecEnv(exec_env)) = resp.payload else {
                eprintln!("latch: missing exec_env payload from daemon");
                return EXIT_ERROR;
            };
            match run::run_with_masked_output(&cmd, &exec_env.env, &exec_env.scrub_values) {
                Ok(exit_code) => u8::try_from(exit_code).unwrap_or(1),
                Err(e) => {
                    eprintln!("latch: command execution failed: {e}");
                    EXIT_ERROR
                }
            }
        }
        Commands::Reauth { cap } => {
            let cap_id = match CapId::new(cap) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("latch: invalid capability id: {e}");
                    return EXIT_DENIED;
                }
            };
            let resp =
                match send_agent_request(agent_sock, session_id, AgentRequest::Reauth { cap_id }) {
                    Ok(r) => r,
                    Err(e) => return fail_broker_down(&e.to_string()),
                };
            if json_mode {
                print_json(&resp);
            } else {
                println!("{}", resp.message.as_deref().unwrap_or("reauth started"));
            }
            decision_to_exit_code(&resp)
        }
        Commands::Doctor => {
            let resp = match send_admin_request(admin_sock, AdminRequest::Doctor) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
            } else {
                println!(
                    "doctor: {} ({})",
                    resp.code,
                    serde_json::to_string(&resp.details).unwrap_or_default()
                );
            }
            admin_decision_exit_code(resp.code, resp.message.as_deref())
        }
        Commands::Audit { action } => match action {
            AuditCommands::Verify { path, head } => {
                if let Some(log_path) = path {
                    let head_path = head.unwrap_or_else(|| {
                        let mut p = log_path.clone();
                        p.set_extension("head");
                        p
                    });
                    match AuditLedger::verify_chain(&log_path, &head_path) {
                        Ok(summary) => {
                            if json_mode {
                                print_json(&serde_json::json!({
                                    "ok": true,
                                    "entries_verified": summary.entries_verified,
                                    "head_hash": summary.head_hash,
                                }));
                            } else {
                                println!(
                                    "audit verified: entries={} head_hash={}",
                                    summary.entries_verified, summary.head_hash
                                );
                            }
                            EXIT_OK
                        }
                        Err(e) => {
                            eprintln!(
                                "{}",
                                format_latch_error(
                                    DecisionCode::Denied,
                                    "audit verification failed",
                                    None,
                                    Some(&e.to_string())
                                )
                            );
                            EXIT_DENIED
                        }
                    }
                } else {
                    let resp = match send_admin_request(admin_sock, AdminRequest::AuditVerify) {
                        Ok(r) => r,
                        Err(e) => return fail_broker_down(&e.to_string()),
                    };
                    if json_mode {
                        print_json(&resp);
                    } else if resp.code == DecisionCode::Ok {
                        println!(
                            "audit verified: entries={} head_hash={}",
                            resp.details
                                .get("entries_verified")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0),
                            resp.details
                                .get("head_hash")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("-")
                        );
                    }
                    admin_decision_exit_code(resp.code, resp.message.as_deref())
                }
            }
        },
        Commands::Vault { action } => {
            let req = match action {
                VaultCommands::Unlock { passphrase_stdin } => {
                    let passphrase =
                        match read_secret_input(passphrase_stdin, "Vault unlock passphrase: ") {
                            Ok(p) if !p.is_empty() => p,
                            Ok(_) => {
                                eprintln!("latch: unlock passphrase must not be empty");
                                return EXIT_ERROR;
                            }
                            Err(e) => {
                                eprintln!("latch: failed reading passphrase: {e}");
                                return EXIT_ERROR;
                            }
                        };
                    AdminRequest::Unlock {
                        material: UnlockMaterial { passphrase },
                    }
                }
                VaultCommands::Lock => AdminRequest::Lock,
                VaultCommands::Sync {
                    passphrase_stdin,
                    api_client_id,
                    api_secret_stdin,
                    prompt,
                    no_save_credentials,
                    forget_credentials,
                } => {
                    if forget_credentials {
                        AdminRequest::ForgetSyncCredentials
                    } else {
                        let save_credentials =
                            (api_client_id.is_some() || api_secret_stdin) && !no_save_credentials;
                        let credentials = if passphrase_stdin
                            || api_client_id.is_some()
                            || api_secret_stdin
                            || prompt
                        {
                            let mut stdin_lines = if passphrase_stdin || api_secret_stdin {
                                Some(std::io::stdin().lock().lines())
                            } else {
                                None
                            };
                            let master_password = if passphrase_stdin {
                                match stdin_lines.as_mut().and_then(Iterator::next) {
                                    Some(Ok(line)) => Some(trim_line_endings(line)),
                                    Some(Err(e)) => {
                                        eprintln!("latch: failed reading master password: {e}");
                                        return EXIT_ERROR;
                                    }
                                    None => None,
                                }
                            } else if prompt {
                                match latch_platform::read_secret_line(
                                    "Bitwarden master password: ",
                                ) {
                                    Ok(p) if !p.is_empty() => Some(p),
                                    Ok(_) => None,
                                    Err(e) => {
                                        eprintln!("latch: failed reading master password: {e}");
                                        return EXIT_ERROR;
                                    }
                                }
                            } else {
                                None
                            };
                            let api_client_secret = if api_secret_stdin {
                                match stdin_lines.as_mut().and_then(Iterator::next) {
                                    Some(Ok(line)) => Some(trim_line_endings(line)),
                                    Some(Err(e)) => {
                                        eprintln!("latch: failed reading API client secret: {e}");
                                        return EXIT_ERROR;
                                    }
                                    None => None,
                                }
                            } else if prompt && api_client_id.is_some() {
                                match latch_platform::read_secret_line(
                                    "Bitwarden API client secret: ",
                                ) {
                                    Ok(s) if !s.is_empty() => Some(s),
                                    Ok(_) => None,
                                    Err(e) => {
                                        eprintln!("latch: failed reading API client secret: {e}");
                                        return EXIT_ERROR;
                                    }
                                }
                            } else {
                                None
                            };
                            Some(BitwardenSyncCredentials {
                                master_password,
                                api_client_id,
                                api_client_secret,
                            })
                        } else {
                            None
                        };
                        AdminRequest::Sync {
                            credentials,
                            save_credentials,
                        }
                    }
                }
                VaultCommands::Backup {
                    output_path,
                    passphrase_stdin,
                    recovery_key_stdin,
                } => {
                    let material = match read_backup_material(
                        passphrase_stdin,
                        recovery_key_stdin,
                        "Backup passphrase: ",
                    ) {
                        Ok(m) => m,
                        Err(msg) => {
                            eprintln!("latch: {msg}");
                            return EXIT_ERROR;
                        }
                    };
                    AdminRequest::Backup {
                        output_path: output_path.display().to_string(),
                        material,
                    }
                }
                VaultCommands::Import {
                    input_path,
                    passphrase_stdin,
                    recovery_key_stdin,
                } => {
                    let material = match read_backup_material(
                        passphrase_stdin,
                        recovery_key_stdin,
                        "Backup passphrase: ",
                    ) {
                        Ok(m) => m,
                        Err(msg) => {
                            eprintln!("latch: {msg}");
                            return EXIT_ERROR;
                        }
                    };
                    AdminRequest::ImportBackup {
                        input_path: input_path.display().to_string(),
                        material,
                    }
                }
                VaultCommands::MigrateToFolder { folder_name } => {
                    AdminRequest::MigrateCollectionsToFolder { folder_name }
                }
            };
            let resp = match send_admin_request(admin_sock, req) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
            } else if let Some(AdminResponsePayload::MigratedToFolder {
                folder_id,
                folder_name,
                items,
            }) = &resp.payload
            {
                println!("folder_id: {folder_id}");
                println!("folder_name: {folder_name}");
                for item in items {
                    let state = if item.created { "created" } else { "existing" };
                    println!("{} -> {} ({state}) {}", item.old_id, item.new_id, item.name);
                }
            } else {
                println!("{}", resp.message.as_deref().unwrap_or("ok"));
            }
            admin_decision_exit_code(resp.code, resp.message.as_deref())
        }
        Commands::Lease { action } => {
            let req = match action {
                LeaseCommands::List => AdminRequest::ListLeases,
                LeaseCommands::Revoke { lease_id } => AdminRequest::RevokeLease { lease_id },
                LeaseCommands::RevokeThread { thread_id } => {
                    AdminRequest::RevokeThread { thread_id }
                }
            };
            let resp = match send_admin_request(admin_sock, req) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
            } else {
                println!(
                    "{}: {}",
                    resp.message.as_deref().unwrap_or("ok"),
                    serde_json::to_string(&resp.details).unwrap_or_default()
                );
            }
            admin_decision_exit_code(resp.code, resp.message.as_deref())
        }
        Commands::Mcp => match mcp::serve_mcp_stdio(agent_sock, session_id) {
            Ok(()) => EXIT_OK,
            Err(e) => {
                eprintln!("latch: mcp server error: {e}");
                EXIT_ERROR
            }
        },
        Commands::Backup { action } => {
            let res = match action {
                BackupCommands::Run { config, target } => backup::backup_run(
                    config.as_deref(),
                    admin_arg,
                    profile_name,
                    target.as_deref(),
                    json_mode,
                ),
                BackupCommands::List { config, target } => backup::backup_list(
                    config.as_deref(),
                    profile_name,
                    target.as_deref(),
                    json_mode,
                ),
                BackupCommands::Restore {
                    stamp,
                    from,
                    identity,
                    sealed_key,
                    config,
                } => backup::backup_restore(
                    config.as_deref(),
                    admin_arg,
                    profile_name,
                    &stamp,
                    &from,
                    &identity,
                    sealed_key.as_deref(),
                    json_mode,
                ),
                BackupCommands::Prune {
                    keep,
                    target,
                    dry_run,
                    config,
                } => backup::backup_prune(
                    config.as_deref(),
                    admin_arg,
                    profile_name,
                    keep,
                    target.as_deref(),
                    dry_run,
                    json_mode,
                ),
                BackupCommands::Purge {
                    target,
                    dry_run,
                    config,
                } => backup::backup_purge(
                    config.as_deref(),
                    admin_arg,
                    profile_name,
                    target.as_deref(),
                    dry_run,
                    json_mode,
                ),
            };
            match res {
                Ok(()) => EXIT_OK,
                Err(msg) => {
                    eprintln!("latch: backup error: {msg}");
                    EXIT_DENIED
                }
            }
        }
        Commands::Profile { action } => {
            let res = match action {
                ProfileCommands::Create {
                    name,
                    backend,
                    backup_mode,
                    backup_recipient,
                    ssh_targets,
                    rclone_targets,
                    local_targets,
                    betake_profile,
                    t3_elevation_socket,
                    keys_dir,
                } => profile::profile_create(
                    ProfileCreateArgs {
                        name,
                        backend: backend.to_vault_backend(),
                        backup_mode: backup_mode.map(BackupModeArg::to_backup_key_mode),
                        backup_recipient,
                        ssh_targets,
                        rclone_targets,
                        local_targets,
                        betake_profile,
                        t3_elevation_socket,
                        keys_dir,
                    },
                    json_mode,
                ),
                ProfileCommands::List => profile::profile_list(json_mode),
                ProfileCommands::Start {
                    name,
                    config,
                    no_se,
                } => service::profile_start(&name, config.as_deref(), no_se, json_mode),
                ProfileCommands::Stop { name, config } => {
                    service::profile_stop(&name, config.as_deref(), json_mode)
                }
                ProfileCommands::Handover {
                    name,
                    export_to,
                    allow_classical_recipient,
                    config,
                } => {
                    let export_pair = match &export_to {
                        Some(vals) => match (vals.first(), vals.get(1)) {
                            (Some(r), Some(p)) => Some((r.as_str(), Path::new(p))),
                            _ => {
                                eprintln!("latch: --export-to requires <age-pubkey> and <out.age>");
                                return EXIT_ERROR;
                            }
                        },
                        None => None,
                    };
                    profile::profile_handover(
                        &name,
                        admin_arg,
                        config.as_deref(),
                        export_pair,
                        allow_classical_recipient,
                        json_mode,
                    )
                }
                ProfileCommands::Destroy {
                    name,
                    dry_run,
                    config,
                } => profile::profile_destroy(
                    &name,
                    admin_arg,
                    config.as_deref(),
                    dry_run,
                    json_mode,
                ),
            };
            match res {
                Ok(()) => EXIT_OK,
                Err(msg) => {
                    eprintln!("latch: profile error: {msg}");
                    EXIT_DENIED
                }
            }
        }
        Commands::Secret { action } => match action {
            SecretCommands::Set {
                name,
                kind,
                uris,
                username,
                password_stdin,
                value_stdin,
                totp_stdin,
                fields,
                field_stdin,
                browser_fillable,
                replace,
            } => {
                let mut stdin_lines =
                    if password_stdin || value_stdin || totp_stdin || !field_stdin.is_empty() {
                        Some(std::io::stdin().lock().lines())
                    } else {
                        None
                    };
                let password = if password_stdin {
                    match stdin_lines.as_mut().and_then(Iterator::next) {
                        Some(Ok(l)) => Some(trim_line_endings(l)),
                        Some(Err(e)) => {
                            eprintln!("latch: failed reading password: {e}");
                            return EXIT_ERROR;
                        }
                        None => None,
                    }
                } else {
                    None
                };
                let mut secret_value = if value_stdin {
                    match stdin_lines.as_mut().and_then(Iterator::next) {
                        Some(Ok(l)) => Some(trim_line_endings(l)),
                        Some(Err(e)) => {
                            eprintln!("latch: failed reading secret value: {e}");
                            return EXIT_ERROR;
                        }
                        None => None,
                    }
                } else {
                    None
                };
                let totp = if totp_stdin {
                    match stdin_lines.as_mut().and_then(Iterator::next) {
                        Some(Ok(l)) => Some(trim_line_endings(l)),
                        Some(Err(e)) => {
                            eprintln!("latch: failed reading totp: {e}");
                            return EXIT_ERROR;
                        }
                        None => None,
                    }
                } else {
                    None
                };

                let mut parsed_fields = BTreeMap::new();
                for pair in fields {
                    let Some((k, v)) = pair.split_once('=') else {
                        eprintln!("latch: invalid `--field`: expected `key=value`");
                        return EXIT_ERROR;
                    };
                    parsed_fields.insert(k.to_owned(), v.to_owned());
                }
                for field_name in field_stdin {
                    let trimmed = field_name.trim();
                    if trimmed.is_empty() {
                        eprintln!("latch: `--field-stdin` name must not be empty");
                        return EXIT_ERROR;
                    }
                    match stdin_lines.as_mut().and_then(Iterator::next) {
                        Some(Ok(l)) => {
                            parsed_fields.insert(trimmed.to_owned(), trim_line_endings(l));
                        }
                        Some(Err(e)) => {
                            eprintln!("latch: failed reading `--field-stdin {trimmed}`: {e}");
                            return EXIT_ERROR;
                        }
                        None => {
                            eprintln!("latch: missing stdin line for `--field-stdin {trimmed}`");
                            return EXIT_ERROR;
                        }
                    }
                }

                let resolved_kind = kind.map(SecretKindArg::to_item_kind);

                if password.is_none()
                    && secret_value.is_none()
                    && totp.is_none()
                    && parsed_fields.is_empty()
                    && username.is_none()
                    && uris.is_empty()
                    && browser_fillable.is_none()
                {
                    match latch_platform::read_secret_line("Secret value: ") {
                        Ok(v) if !v.is_empty() => secret_value = Some(v),
                        Ok(_) => {}
                        Err(e) => {
                            eprintln!("latch: failed reading secret value: {e}");
                            return EXIT_ERROR;
                        }
                    }
                }

                let resp = match send_admin_request(
                    admin_sock,
                    AdminRequest::SecretSet {
                        name,
                        kind: resolved_kind,
                        uris,
                        username,
                        password,
                        totp,
                        secret_value,
                        fields: parsed_fields,
                        browser_fillable,
                        replace,
                    },
                ) {
                    Ok(r) => r,
                    Err(e) => return fail_broker_down(&e.to_string()),
                };
                if json_mode {
                    print_json(&resp);
                } else if let Some(AdminResponsePayload::SecretSaved { item }) = &resp.payload {
                    println!(
                        "saved secret `{}` (id={}, kind={}, browser_fillable={})",
                        item.name,
                        item.id,
                        item.kind.as_str(),
                        item.browser_fillable
                    );
                } else {
                    println!("{}", resp.message.as_deref().unwrap_or("ok"));
                }
                admin_decision_exit_code(resp.code, resp.message.as_deref())
            }
            SecretCommands::List => {
                let resp = match send_admin_request(admin_sock, AdminRequest::SecretList) {
                    Ok(r) => r,
                    Err(e) => return fail_broker_down(&e.to_string()),
                };
                if json_mode {
                    print_json(&resp);
                } else if let Some(AdminResponsePayload::SecretList { items }) = &resp.payload {
                    for item in items {
                        println!(
                            "{}\t{}\t{}\tfillable={}\turis={}\tfields={}",
                            item.id,
                            item.name,
                            item.kind.as_str(),
                            item.browser_fillable,
                            item.uris.join(","),
                            item.field_names.join(",")
                        );
                    }
                }
                admin_decision_exit_code(resp.code, resp.message.as_deref())
            }
            SecretCommands::Delete { id_or_name } => {
                let resp =
                    match send_admin_request(admin_sock, AdminRequest::SecretDelete { id_or_name })
                    {
                        Ok(r) => r,
                        Err(e) => return fail_broker_down(&e.to_string()),
                    };
                if json_mode {
                    print_json(&resp);
                } else if let Some(AdminResponsePayload::SecretDeleted { item_id }) = &resp.payload
                {
                    println!("deleted secret `{item_id}`");
                }
                admin_decision_exit_code(resp.code, resp.message.as_deref())
            }
            SecretCommands::ImportSops { file } => {
                let mut pairs = match sops::decrypt_and_parse_sops_file(&file) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("latch: sops import failed: {e}");
                        return EXIT_ERROR;
                    }
                };
                let mut imported_names = Vec::with_capacity(pairs.len());
                for (key, mut value) in pairs.drain(..) {
                    let resp = match send_admin_request(
                        admin_sock,
                        AdminRequest::SecretSet {
                            name: key.clone(),
                            kind: Some(VaultItemKind::Secret),
                            uris: Vec::new(),
                            username: None,
                            password: None,
                            totp: None,
                            secret_value: Some(value.clone()),
                            fields: BTreeMap::new(),
                            browser_fillable: Some(false),
                            replace: true,
                        },
                    ) {
                        Ok(r) => r,
                        Err(e) => {
                            value.zeroize();
                            return fail_broker_down(&e.to_string());
                        }
                    };
                    value.zeroize();
                    if resp.code != DecisionCode::Ok {
                        return admin_decision_exit_code(resp.code, resp.message.as_deref());
                    }
                    imported_names.push(key);
                }
                if json_mode {
                    print_json(&serde_json::json!({
                        "imported_count": imported_names.len(),
                        "keys": imported_names,
                    }));
                } else {
                    println!(
                        "imported {} secrets from SOPS: {}",
                        imported_names.len(),
                        imported_names.join(", ")
                    );
                }
                EXIT_OK
            }
        },
    }
}

fn lookup_verb_from_catalog(
    agent_sock: &Path,
    session_id: &str,
    cap_id: &CapId,
) -> Option<CapVerb> {
    let resp = send_agent_request(agent_sock, session_id, AgentRequest::Catalog).ok()?;
    let Some(AgentResponsePayload::Catalog { entries }) = resp.payload else {
        return None;
    };
    entries
        .into_iter()
        .find(|e| e.id == *cap_id)
        .map(|e| e.verb)
}

fn fail_broker_down(detail: &str) -> u8 {
    eprintln!(
        "{}",
        format_latch_error(DecisionCode::BrokerDown, detail, None, None)
    );
    EXIT_LOCKED
}

fn decision_to_exit_code(resp: &AgentResponse) -> u8 {
    match resp.code {
        DecisionCode::Ok => EXIT_OK,
        DecisionCode::BrokerDown => {
            eprintln!(
                "{}",
                format_latch_error(
                    resp.code,
                    "",
                    resp.request_id.as_deref(),
                    resp.message.as_deref()
                )
            );
            EXIT_LOCKED
        }
        DecisionCode::NeedsApproval
        | DecisionCode::NoCapability
        | DecisionCode::Denied
        | DecisionCode::PathDenied
        | DecisionCode::OriginMismatch
        | DecisionCode::Expired
        | DecisionCode::ReauthRequired
        | DecisionCode::LeaseRevoked => {
            eprintln!(
                "{}",
                format_latch_error(
                    resp.code,
                    "",
                    resp.request_id.as_deref(),
                    resp.message.as_deref()
                )
            );
            EXIT_DENIED
        }
    }
}

fn admin_decision_exit_code(code: DecisionCode, message: Option<&str>) -> u8 {
    match code {
        DecisionCode::Ok => EXIT_OK,
        DecisionCode::BrokerDown => {
            eprintln!("{}", format_latch_error(code, "", None, message));
            EXIT_LOCKED
        }
        DecisionCode::NeedsApproval
        | DecisionCode::NoCapability
        | DecisionCode::Denied
        | DecisionCode::PathDenied
        | DecisionCode::OriginMismatch
        | DecisionCode::Expired
        | DecisionCode::ReauthRequired
        | DecisionCode::LeaseRevoked => {
            eprintln!("{}", format_latch_error(code, "", None, message));
            EXIT_DENIED
        }
    }
}

fn print_json<T: serde::Serialize>(val: &T) {
    if let Ok(s) = serde_json::to_string_pretty(val) {
        println!("{s}");
    }
}

fn trim_line_endings(mut s: String) -> String {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    s
}

fn read_secret_input(from_stdin: bool, prompt: &str) -> Result<String, String> {
    if from_stdin {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        Ok(trim_line_endings(line))
    } else {
        latch_platform::read_secret_line(prompt).map_err(|e| e.to_string())
    }
}

fn read_backup_material(
    passphrase_stdin: bool,
    recovery_key_stdin: bool,
    prompt: &str,
) -> Result<BackupMaterial, String> {
    if recovery_key_stdin {
        let key = read_secret_input(true, "")?;
        if key.trim().is_empty() {
            return Err("backup recovery key must not be empty".to_owned());
        }
        Ok(BackupMaterial {
            passphrase: None,
            raw_key_b64url: Some(key.trim().to_owned()),
        })
    } else {
        let pass = read_secret_input(passphrase_stdin, prompt)?;
        if pass.is_empty() {
            return Err("backup passphrase must not be empty".to_owned());
        }
        Ok(BackupMaterial {
            passphrase: Some(pass),
            raw_key_b64url: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn paths(runtime: &str) -> ProfilePaths {
        let runtime_dir = PathBuf::from(runtime);
        ProfilePaths {
            config_dir: PathBuf::from("/cfg"),
            config_path: PathBuf::from("/cfg/latch.toml"),
            data_dir: PathBuf::from("/data"),
            agent_socket: runtime_dir.join("agent.sock"),
            betake_socket: runtime_dir.join("betake.sock"),
            admin_socket: runtime_dir.join("admin.sock"),
            ssh_agent_socket: runtime_dir.join("ssh-agent.sock"),
            runtime_dir,
        }
    }

    fn env_arg(path: &str) -> SocketArg {
        SocketArg {
            value: Some(PathBuf::from(path)),
            from_command_line: false,
        }
    }

    fn cli_arg(path: &str) -> SocketArg {
        SocketArg {
            value: Some(PathBuf::from(path)),
            from_command_line: true,
        }
    }

    fn unset() -> SocketArg {
        SocketArg {
            value: None,
            from_command_line: false,
        }
    }

    fn acme_config() -> Result<DaemonConfig, toml::de::Error> {
        toml::from_str(
            r#"
[daemon]
agent_socket = "/acme-cfg/agent.sock"
betake_socket = "/acme-cfg/betake.sock"
admin_socket = "/acme-cfg/admin.sock"
ssh_agent_socket = "/acme-cfg/ssh.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "/acme-cfg/vault.db"
audit_log_path = "/acme-cfg/audit.jsonl"
audit_head_path = "/acme-cfg/audit.head"
keys_dir = "/acme-cfg/keys"
"#,
        )
    }

    #[test]
    fn named_profile_ignores_personal_socket_env() {
        let sel = select_sockets(
            "acme",
            env_arg("/personal/agent.sock"),
            env_arg("/personal/admin.sock"),
            &paths("/run/profiles/acme"),
            None,
        );
        assert_eq!(
            sel,
            SocketSelection {
                agent_sock: PathBuf::from("/run/profiles/acme/agent.sock"),
                admin_sock: PathBuf::from("/run/profiles/acme/admin.sock"),
                explicit_admin_sock: None,
            }
        );
    }

    #[test]
    fn named_profile_prefers_its_config_sockets_over_env() -> TestResult {
        let cfg = acme_config()?;
        let sel = select_sockets(
            "acme",
            env_arg("/personal/agent.sock"),
            env_arg("/personal/admin.sock"),
            &paths("/run/profiles/acme"),
            Some(&cfg),
        );
        assert_eq!(sel.agent_sock, PathBuf::from("/acme-cfg/agent.sock"));
        assert_eq!(sel.admin_sock, PathBuf::from("/acme-cfg/admin.sock"));
        assert_eq!(sel.explicit_admin_sock, None);
        Ok(())
    }

    #[test]
    fn explicit_cli_flags_win_on_named_profile() -> TestResult {
        let cfg = acme_config()?;
        let sel = select_sockets(
            "acme",
            cli_arg("/custom/agent.sock"),
            cli_arg("/custom/admin.sock"),
            &paths("/run/profiles/acme"),
            Some(&cfg),
        );
        assert_eq!(
            sel,
            SocketSelection {
                agent_sock: PathBuf::from("/custom/agent.sock"),
                admin_sock: PathBuf::from("/custom/admin.sock"),
                explicit_admin_sock: Some(PathBuf::from("/custom/admin.sock")),
            }
        );
        let mixed = select_sockets(
            "acme",
            cli_arg("/custom/agent.sock"),
            env_arg("/personal/admin.sock"),
            &paths("/run/profiles/acme"),
            Some(&cfg),
        );
        assert_eq!(mixed.agent_sock, PathBuf::from("/custom/agent.sock"));
        assert_eq!(mixed.admin_sock, PathBuf::from("/acme-cfg/admin.sock"));
        assert_eq!(mixed.explicit_admin_sock, None);
        Ok(())
    }

    #[test]
    fn personal_profile_honors_socket_env() -> TestResult {
        let cfg = acme_config()?;
        let sel = select_sockets(
            DEFAULT_PROFILE,
            env_arg("/personal/agent.sock"),
            env_arg("/personal/admin.sock"),
            &paths("/run"),
            Some(&cfg),
        );
        assert_eq!(
            sel,
            SocketSelection {
                agent_sock: PathBuf::from("/personal/agent.sock"),
                admin_sock: PathBuf::from("/personal/admin.sock"),
                explicit_admin_sock: Some(PathBuf::from("/personal/admin.sock")),
            }
        );
        let fallback = select_sockets(DEFAULT_PROFILE, unset(), unset(), &paths("/run"), None);
        assert_eq!(fallback.agent_sock, PathBuf::from("/run/agent.sock"));
        assert_eq!(fallback.admin_sock, PathBuf::from("/run/admin.sock"));
        assert_eq!(fallback.explicit_admin_sock, None);
        Ok(())
    }

    #[test]
    fn value_source_detects_command_line_flags_in_any_position() -> TestResult {
        for argv in [
            vec!["latch", "--agent-socket", "/custom/agent.sock", "status"],
            vec!["latch", "status", "--agent-socket", "/custom/agent.sock"],
        ] {
            let matches = Cli::command().try_get_matches_from(&argv)?;
            let cli = Cli::from_arg_matches(&matches)?;
            let agent = SocketArg::from_matches(&matches, "agent_socket", cli.agent_socket);
            assert!(agent.from_command_line, "{argv:?}");
            assert_eq!(agent.value, Some(PathBuf::from("/custom/agent.sock")));
            let admin = SocketArg::from_matches(&matches, "admin_socket", cli.admin_socket);
            assert!(!admin.from_command_line, "{argv:?}");
        }
        Ok(())
    }

    #[test]
    fn socket_arg_for_profile_scopes_env_to_personal_only() {
        let env_admin = env_arg("/personal/admin.sock");
        assert_eq!(
            env_admin.for_profile(DEFAULT_PROFILE),
            Some(Path::new("/personal/admin.sock"))
        );
        assert_eq!(env_admin.for_profile("acme"), None);
        assert_eq!(env_admin.cli_only(), None);
        assert_eq!(
            env_admin.env_personal(),
            Some(Path::new("/personal/admin.sock"))
        );

        let cli_admin = cli_arg("/custom/admin.sock");
        assert_eq!(
            cli_admin.for_profile(DEFAULT_PROFILE),
            Some(Path::new("/custom/admin.sock"))
        );
        assert_eq!(
            cli_admin.for_profile("acme"),
            Some(Path::new("/custom/admin.sock"))
        );
        assert_eq!(cli_admin.cli_only(), Some(Path::new("/custom/admin.sock")));
        assert_eq!(cli_admin.env_personal(), None);
    }
}
