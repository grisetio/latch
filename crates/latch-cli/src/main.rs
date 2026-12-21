mod approve;
mod client;
mod fleet;
mod generate;
mod init;
mod inject;
mod profile;
mod run;
mod service;
mod sops;

use clap::parser::ValueSource;
use clap::{
    ArgGroup, ArgMatches, CommandFactory as _, FromArgMatches as _, Parser, Subcommand, ValueEnum,
};
use client::{AgentControlSession, send_admin_request, send_agent_request};
use latch_daemon::{BackupKeyMode, DaemonConfig, VaultBackend};
use latch_platform::paths::{ProfilePaths, resolve_client_socket};
use latch_policy::AuditLedger;
use latch_protocol::{
    AdminRequest, AdminResponse, AdminResponsePayload, AgentRequest, AgentResponse,
    AgentResponsePayload, ApprovalTier, BackupMaterial, BitwardenSyncCredentials, BrowserFillState,
    CapId, CapVerb, CaptureMetadataField, CaptureSummary, DEFAULT_SESSION_ENV_VARS, DecisionCode,
    HttpRunMode, OriginItemSummary, UnlockMaterial, VaultDeleteOutcome, VaultDeletePlan,
    VaultDeleteResult, VaultItemKind, VaultItemListEntry, format_latch_error,
};
use profile::{DEFAULT_PROFILE, ProfileCreateArgs};
use std::collections::{BTreeMap, HashSet};
use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroize as _;

const EXIT_OK: u8 = 0;
const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_LOCKED: u8 = 3;
const EXIT_DENIED: u8 = 4;
const MAX_WAIT_SECS: u64 = 300;

#[derive(Parser, Debug)]
#[command(name = "latch", version, about = "Agentic secret broker CLI")]
struct Cli {
    #[arg(
        long,
        env = "LATCH_PROFILE",
        global = true,
        help = "Named profile (defaults to `personal`)"
    )]
    profile: Option<String>,
    #[arg(
        long,
        env = "LATCH_AGENT_SOCKET",
        global = true,
        help = "Path to `agent.sock`"
    )]
    agent_socket: Option<PathBuf>,
    #[arg(
        long,
        env = "LATCH_ADMIN_SOCKET",
        global = true,
        help = "Path to `admin.sock`"
    )]
    admin_socket: Option<PathBuf>,
    #[arg(
        long,
        env = "LATCH_SESSION_ID",
        global = true,
        help = "Session ID that owns leases and captures. Defaults to `LATCH_SESSION_ID`, then the first set variable named in `LATCH_SESSION_ENV_VARS` (default `SESSION_ID`), then `cli-<parent pid>` so commands from one shell share a session"
    )]
    session_id: Option<String>,
    #[arg(long, global = true, help = "Emit machine-readable JSON output")]
    json: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    #[command(
        about = "Initialize a starter `latch.toml` and optionally enroll an approval key and start the service"
    )]
    Init {
        #[arg(
            long,
            value_enum,
            default_value_t = init::VaultArg::Local,
            help = "Vault backend (`local`, `bitwarden`, or `deadbolt`)"
        )]
        vault: init::VaultArg,
        #[arg(
            long,
            value_name = "URL",
            help = "Bitwarden server base URL (required with `--vault bitwarden`)"
        )]
        bitwarden_url: Option<String>,
        #[arg(
            long,
            value_name = "EMAIL",
            help = "Bitwarden account email (optional with `--vault bitwarden`; required before `latch vault sync`)"
        )]
        bitwarden_email: Option<String>,
        #[arg(
            long,
            value_enum,
            default_value_t = init::ApproverArg::Auto,
            help = "Hardware approver mode (`auto`, `se`, `fido2`, or `none`)"
        )]
        approver: init::ApproverArg,
        #[arg(
            long,
            value_name = "PATH",
            help = "Optional relay approver socket (`[[approvers]] kind = \"relay_socket\"`)"
        )]
        approver_socket: Option<PathBuf>,
        #[arg(
            long = "keys-dir",
            value_name = "DIR",
            help = "Enrolled approval key directory (`keys_dirs`); repeatable"
        )]
        keys_dirs: Vec<PathBuf>,
        #[arg(
            long,
            value_enum,
            default_value_t = init::UnsealArg::Auto,
            help = "Vault master key unseal mode (`auto`, `se`, or `passphrase`)"
        )]
        unseal: init::UnsealArg,
        #[arg(
            long,
            value_name = "PATH",
            help = "Override the profile's `latch.toml` path"
        )]
        config: Option<PathBuf>,
        #[arg(
            long,
            help = "Install and start the user service after writing `latch.toml`"
        )]
        start: bool,
        #[arg(
            long,
            help = "Print the plan and rendered `latch.toml` without writing anything to disk"
        )]
        dry_run: bool,
        #[arg(
            long,
            visible_alias = "non-interactive",
            help = "Never prompt; fail clearly if a required input is missing"
        )]
        yes: bool,
    },
    #[command(about = "List value-free capabilities in the catalog")]
    Catalog,
    #[command(about = "Show daemon status, lock state, active leases, and proxy addresses")]
    Status,
    #[command(about = "Request an attenuated capability lease")]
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
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "300",
            value_name = "SECS",
            help = "When hardware approval is required, wait inline up to SECS (`--wait` or `--wait=SECS`, default 300, clamped to 1..=300)"
        )]
        wait: Option<u64>,
    },
    #[command(about = "List value-free summaries of vault logins saved for an HTTPS page origin")]
    Logins {
        #[arg(help = "Strict page origin, e.g. `https://dash.cloudflare.com`")]
        origin: String,
        #[arg(
            long = "field",
            value_name = "FIELD",
            help = "Only list logins that have this field (`username`, `password`, `totp`, `passkey`); repeatable"
        )]
        fields: Vec<String>,
        #[arg(long, help = "Sync from Bitwarden first (rate-limited by latchd)")]
        refresh: bool,
    },
    #[command(about = "Wait for a pending hardware-signed approval request")]
    Wait {
        request_id: String,
        #[arg(long, default_value_t = 120)]
        timeout: u64,
    },
    #[command(
        group(ArgGroup::new("delivery").args(["env", "stdin"]).multiple(true)),
        about = "Run an unmodified command with credentials and masked stdout/stderr",
        long_about = "Run an unmodified command with credentials and masked stdout/stderr.\n\nSources: configured `http`/`exec` capabilities (`latch run [--proxy] <CAP>... -- <cmd>`), ad-hoc routes (`--broker --route ALIAS=URL,...`), vault references (`--env NAME=latch://...`, `--env-file .env.tpl`), a blind capture (`--capture`), or one field of an unbound vault item (`--item`). HTTP capabilities reach the child as `*_BASE_URL` plus a placeholder key, or with `--proxy` as `HTTPS_PROXY` plus a per-run CA bundle; the child never needs Latch-specific code."
    )]
    Run {
        #[arg(
            value_name = "CAP",
            conflicts_with_all = ["capture", "item"],
            help = "Configured capabilities to use (omit with `--capture` or `--item`)"
        )]
        caps: Vec<String>,
        #[arg(
            long,
            value_name = "CAPTURE_ID",
            conflicts_with = "item",
            requires = "delivery",
            help = "Deliver a blind browser capture (see `latch capture list`) instead of a capability"
        )]
        capture: Option<String>,
        #[arg(
            long,
            value_name = "ITEM_ID",
            requires = "delivery",
            help = "Deliver one field of an unbound vault item (see `latch items`) instead of a capability"
        )]
        item: Option<String>,
        #[arg(
            long,
            value_name = "VAULT_ID",
            requires = "item",
            help = "Vault that owns `--item`, when several vaults hold the same item ID"
        )]
        vault: Option<String>,
        #[arg(
            long,
            value_name = "FIELD",
            help = "Vault item field for `--item`: `password` (login default), `username`, `totp`, or `field:<NAME>` (a secure note's single field by default)"
        )]
        field: Option<String>,
        #[arg(
            long,
            value_name = "VAR | NAME=VALUE",
            conflicts_with = "stdin",
            help = "With `--capture`/`--item`: the variable that receives the secret (`--env VAR`). Otherwise `NAME=latch://[vault/]item/field` (or `deadbolt://...`) resolved by latchd, or `NAME=literal` passed through unchanged. Repeatable"
        )]
        env: Vec<String>,
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = ["capture", "item", "stdin"],
            help = "Read `NAME=VALUE` bindings like `--env` from a `.env`-style file: `#` comments, optional `export `, simple quotes, no shell expansion. Repeatable; `--env` wins"
        )]
        env_file: Vec<PathBuf>,
        #[arg(
            long,
            help = "Deliver the secret on the command's stdin (exact bytes, then EOF). With capabilities, exactly one `exec` `<CAP>` is allowed"
        )]
        stdin: bool,
        #[arg(
            long,
            conflicts_with_all = ["capture", "item", "stdin"],
            help = "Expose HTTP capabilities through the forward proxy (`HTTPS_PROXY` plus a per-run CA bundle) even when a base-URL route is available"
        )]
        proxy: bool,
        #[arg(
            long,
            requires = "routes",
            conflicts_with_all = ["capture", "item", "stdin"],
            help = "Open a per-run broker for `--route` (Deadbolt-compatible)"
        )]
        broker: bool,
        #[arg(
            long = "route",
            value_name = "ALIAS=URL[,KEY=VALUE...]",
            requires = "broker",
            help = "Ad-hoc HTTP route `ALIAS=URL[,bearer=REF|header=NAME=REF|sigv4=REGION/SERVICE,...]` `[,env=NAME][,base-env=NAME][,method=M][,prefix=P][,glob=G][,max-body=BYTES]`"
        )]
        routes: Vec<String>,
        #[arg(
            long,
            conflicts_with = "item",
            help = "Keep the capture after a successful run (default: drop it when the command exits 0)"
        )]
        keep: bool,
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "300",
            value_name = "SECS",
            help = "When hardware approval is required, wait inline up to SECS (`--wait` or `--wait=SECS`, default 300, clamped to 1..=300)"
        )]
        wait: Option<u64>,
        #[arg(long, env = "LATCH_LEASE_TOKEN", allow_hyphen_values = true)]
        lease: Option<String>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    #[command(
        about = "Render `{{ latch://... }}` / `{{ deadbolt://... }}` placeholders in a template into an atomic `0600` file (or stdout). A file changed since latch rendered it is never overwritten without `--force`"
    )]
    Inject {
        #[arg(
            short = 'i',
            long = "input",
            value_name = "INPUT",
            help = "Template path (default stdin)"
        )]
        input: Option<PathBuf>,
        #[arg(
            short = 'o',
            long = "output",
            value_name = "OUTPUT",
            help = "Output path (default or `-`: stdout)"
        )]
        output: Option<PathBuf>,
        #[arg(
            long,
            help = "Overwrite an output file latch did not render or that changed since"
        )]
        force: bool,
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "300",
            value_name = "SECS",
            help = "When hardware approval is required, wait inline up to SECS (`--wait` or `--wait=SECS`, default 300, clamped to 1..=300)"
        )]
        wait: Option<u64>,
        #[arg(
            long,
            value_name = "TOKEN",
            allow_hyphen_values = true,
            help = "Lease token from `latch wait` after approving a pending request"
        )]
        lease: Option<String>,
    },
    #[command(about = "Browser-plane ceremonies (value-free)")]
    Browser {
        #[command(subcommand)]
        action: BrowserCommands,
    },
    #[command(
        about = "Approve a pending request from this terminal with a hardware-backed signature (FIDO2 security key via `fido2-assert`, a local Secure Enclave approver, or a configured `exec` approver). With no flags, the payload comes from latchd over `admin.sock` and the signer from the profile's `[[approvers]]` and enrolled keys"
    )]
    Approve {
        request_id: String,
        #[arg(
            long,
            value_name = "B64",
            allow_hyphen_values = true,
            help = "Canonical approval payload (unpadded base64url) shown by the approval request; `-` reads it from stdin. Default: fetched from latchd for REQUEST_ID"
        )]
        payload_b64url: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            help = "Enrolled key file (`<keyId>.json`) for FIDO2, or the key file passed to the Secure Enclave approver. Default: the profile's configured approver"
        )]
        key_file: Option<PathBuf>,
        #[arg(
            long,
            value_name = "DEV",
            help = "FIDO2 device path (default: first device from `fido2-token -L`)"
        )]
        fido2_device: Option<String>,
        #[arg(
            long,
            value_name = "ID",
            help = "Credential ID (base64url) overriding the key file's WebAuthn binding"
        )]
        fido2_cred: Option<String>,
        #[arg(
            long,
            value_name = "RP_ID",
            help = "Relying party ID overriding the key file's WebAuthn binding"
        )]
        rp_id: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            help = "Secure Enclave approver binary (default `latch-se-approver` on `PATH`)"
        )]
        approver_bin: Option<PathBuf>,
    },
    #[command(
        about = "Onboard email-alias providers inside latchd (tokens never reach this process)"
    )]
    Alias {
        #[command(subcommand)]
        action: AliasCommands,
    },
    #[command(
        about = "List value-free vault items that `latch run --item` can deliver (never their values)"
    )]
    Items {
        #[arg(help = "Case-insensitive filter on item name, URI, or host")]
        query: Option<String>,
        #[arg(long, help = "Sync from Bitwarden first (rate-limited by latchd)")]
        refresh: bool,
    },
    #[command(
        about = "Generate logins, secrets, and email aliases inside latchd without revealing them"
    )]
    Generate {
        #[command(subcommand)]
        command: generate::GenerateCommand,
    },
    #[command(about = "List, drop, or save blind browser captures held by latchd (value-free)")]
    Capture {
        #[command(subcommand)]
        action: CaptureCommands,
    },
    #[command(about = "Initiate upstream cookie/session re-authentication for a capability")]
    Reauth { cap: String },
    #[command(
        about = "Run broker health and security diagnostics and show the configured approval tiers"
    )]
    Doctor {
        #[arg(
            long,
            help = "`latch.toml` to read approval tiers from (defaults to the profile's config)"
        )]
        config: Option<PathBuf>,
    },
    #[command(about = "Verify the tamper-evident audit ledger hash chain")]
    Audit {
        #[command(subcommand)]
        action: AuditCommands,
    },
    #[command(about = "Manage local vault lock, sync, and encrypted offline backups")]
    Vault {
        #[command(subcommand)]
        action: VaultCommands,
    },
    #[command(about = "Inspect or revoke active capability leases")]
    Lease {
        #[command(subcommand)]
        action: LeaseCommands,
    },
    #[command(about = "Run, list, restore, prune, or purge encrypted multi-target vault backups")]
    #[cfg(feature = "backup")]
    Backup {
        #[command(subcommand)]
        action: BackupCommands,
    },
    #[command(
        about = "Create, list, start, stop, inspect handover, or destroy isolated Latch profiles"
    )]
    Profile {
        #[command(subcommand)]
        action: ProfileCommands,
    },
    #[command(
        about = "Manage local-backend vault secrets (`set`, `list`, `delete`, `import-sops`)"
    )]
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },
    #[command(
        about = "Propagate and receive Touch-ID-approved, recipient-bound credential slices across hosts"
    )]
    Fleet {
        #[command(subcommand)]
        action: fleet::FleetCommands,
    },
}

impl Cli {
    fn from_matches_validated(matches: &ArgMatches) -> Result<Self, clap::Error> {
        let mut cli = Self::from_arg_matches(matches)?;
        cli.command.validate()?;
        if let Commands::Run {
            capture,
            item,
            lease,
            ..
        } = &mut cli.command
            && (capture.is_some() || item.is_some())
        {
            let from_cli = matches
                .subcommand_matches("run")
                .and_then(|m| m.value_source("lease"))
                == Some(ValueSource::CommandLine);
            if !from_cli {
                *lease = None;
            }
        }
        Ok(cli)
    }
}

impl Commands {
    fn validate(&self) -> Result<(), clap::Error> {
        let Self::Run {
            caps,
            capture,
            item,
            field,
            env,
            env_file,
            stdin,
            proxy,
            routes,
            keep,
            wait,
            ..
        } = self
        else {
            return Ok(());
        };
        let usage = |kind, message: String| Err(Cli::command().error(kind, message));
        if field.is_some() && item.is_none() {
            return usage(
                clap::error::ErrorKind::MissingRequiredArgument,
                "`latch run --field` requires `--item <ITEM_ID>`".to_owned(),
            );
        }
        if capture.is_some() || item.is_some() {
            return match env.as_slice() {
                [] => Ok(()),
                [var] if !var.contains('=') => Ok(()),
                _ => usage(
                    clap::error::ErrorKind::ValueValidation,
                    "`latch run --capture/--item` takes one `--env VAR` naming the variable that receives the secret".to_owned(),
                ),
            };
        }
        if *keep {
            return usage(
                clap::error::ErrorKind::MissingRequiredArgument,
                "`latch run --keep` requires `--capture <CAPTURE_ID>`".to_owned(),
            );
        }
        if let Some(bad) = env.iter().find(|e| !e.contains('=')) {
            return usage(
                clap::error::ErrorKind::ValueValidation,
                format!(
                    "`latch run --env {bad}` needs `NAME=VALUE` (a bare variable name only applies to `--capture` or `--item`)"
                ),
            );
        }
        if *stdin {
            if caps.len() != 1 {
                return usage(
                    clap::error::ErrorKind::ArgumentConflict,
                    format!(
                        "`latch run --stdin` delivers exactly one capability, got {}",
                        caps.len()
                    ),
                );
            }
            if wait.is_some() {
                return usage(
                    clap::error::ErrorKind::ArgumentConflict,
                    "`latch run <CAP> --stdin` cannot wait inline; approve first with `latch request --wait`".to_owned(),
                );
            }
            return Ok(());
        }
        if caps.is_empty() && routes.is_empty() && env.is_empty() && env_file.is_empty() {
            return usage(
                clap::error::ErrorKind::MissingRequiredArgument,
                "`latch run` needs a source: `<CAP>...`, `--broker --route`, `--env NAME=REF`, `--env-file`, `--capture`, or `--item`".to_owned(),
            );
        }
        if *proxy && caps.is_empty() && routes.is_empty() {
            return usage(
                clap::error::ErrorKind::MissingRequiredArgument,
                "`latch run --proxy` needs an HTTP capability or `--broker --route`".to_owned(),
            );
        }
        Ok(())
    }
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

#[cfg(feature = "backup")]
#[derive(Subcommand, Debug)]
enum BackupCommands {
    #[command(
        about = "Export, restore-verify, PQ-wrap, and upload encrypted vault backups to all configured targets"
    )]
    Run {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        target: Option<String>,
    },
    #[command(about = "List backup stamps across configured targets")]
    List {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        target: Option<String>,
    },
    #[command(
        about = "Download, unwrap, and import a backup snapshot into the active daemon vault"
    )]
    Restore {
        #[arg(help = "Stamp (`YYYYMMDDTHHMMSSZ`) or `latest`")]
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
    #[command(
        about = "Prune old backup stamps keeping the newest N (requires hardware-signed approval unless `--dry-run`)"
    )]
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
    #[command(
        about = "Purge all backup files for this profile (requires hardware-signed approval unless `--dry-run`)"
    )]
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
    #[command(
        about = "Create a new isolated Latch profile with non-colliding ports and optional PQ backup config"
    )]
    Create {
        name: String,
        #[arg(long, value_enum, default_value_t = BackendArg::Local)]
        backend: BackendArg,
        #[arg(
            long,
            value_name = "URL",
            help = "Bitwarden server base URL (required with `--backend bitwarden`)"
        )]
        bitwarden_url: Option<String>,
        #[arg(
            long,
            value_name = "EMAIL",
            help = "Bitwarden account email (optional with `--backend bitwarden`; required before `latch vault sync`)"
        )]
        bitwarden_email: Option<String>,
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
        #[arg(
            long = "keys-dir",
            value_name = "DIR",
            help = "Enrolled approval key directory (`keys_dirs`); repeatable. Defaults to the `personal` profile's key directories"
        )]
        keys_dirs: Vec<PathBuf>,
        #[arg(
            long,
            value_name = "PATH",
            help = "Relay approver socket (`[[approvers]] kind = \"relay_socket\"`), for example an external `elevation.sock`. Defaults to the `personal` profile's approvers"
        )]
        approver_socket: Option<PathBuf>,
    },
    #[command(about = "List `personal` and all named profiles with live running/locked status")]
    List,
    #[command(
        about = "Install and start a profile's `latchd` service (launchd on macOS, systemd user unit on Linux)"
    )]
    Start {
        name: String,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(
            long,
            help = "Skip first-start Secure Enclave sealing of the vault master key on macOS"
        )]
        no_se: bool,
    },
    #[command(about = "Stop a profile's `latchd` service")]
    Stop {
        name: String,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    #[command(
        about = "Print value-free handover manifest and backup inventory, optionally exporting an age-encrypted bundle"
    )]
    Handover {
        name: String,
        #[arg(long, num_args = 2, value_names = ["AGE_PUBKEY", "OUT_AGE"])]
        export_to: Option<Vec<String>>,
        #[arg(
            long,
            help = "Allow classical (`age1...`) handover recipients instead of post-quantum (`age1pq1...`)"
        )]
        allow_classical_recipient: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    #[command(
        about = "Destroy a profile locally and across all remote backup targets (requires hardware-signed approval unless `--dry-run`)"
    )]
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
    #[command(about = "Store or update a secret in a `local` backend vault")]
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
        #[arg(
            long = "field-stdin",
            value_name = "NAME",
            help = "Read a secret custom field value from stdin (never argv); repeatable"
        )]
        field_stdin: Vec<String>,
        #[arg(long)]
        browser_fillable: Option<bool>,
        #[arg(
            long,
            help = "Replace all omitted fields instead of merging into an existing item"
        )]
        replace: bool,
    },
    #[command(about = "List value-free summaries of stored secrets")]
    List,
    #[command(about = "Delete a secret from a `local` backend vault by ID or name")]
    Delete { id_or_name: String },
    #[command(
        about = "Decrypt a SOPS file in memory (`<sops> -d --output-type json`) and store each key via `SecretSet`"
    )]
    ImportSops {
        file: PathBuf,
        #[arg(
            long,
            value_name = "PATH",
            help = "SOPS-compatible binary (default `$SOPS_BIN`, else `sops`)"
        )]
        sops_bin: Option<PathBuf>,
    },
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
    #[command(
        about = "Unlock the local vault (reads passphrase from TTY without echo or `--passphrase-stdin`; never argv)"
    )]
    Unlock {
        #[arg(long)]
        passphrase_stdin: bool,
    },
    Lock,
    #[command(
        about = "Sync items from Bitwarden (pass master password via `--passphrase-stdin` or `--prompt`, or omit to reuse sealed vault credentials)"
    )]
    Sync {
        #[arg(long)]
        passphrase_stdin: bool,
        #[arg(long)]
        api_client_id: Option<String>,
        #[arg(long)]
        api_secret_stdin: bool,
        #[arg(long)]
        prompt: bool,
        #[arg(
            long,
            help = "Do not cache API key + derived UserKey in encrypted vault metadata"
        )]
        no_save_credentials: bool,
        #[arg(
            long,
            help = "Forget any previously cached Bitwarden auto-sync credentials and exit"
        )]
        forget_credentials: bool,
    },
    #[command(
        about = "Export an encrypted offline backup (requires explicit passphrase or 32-byte recovery key via TTY/stdin)"
    )]
    Backup {
        output_path: PathBuf,
        #[arg(long, conflicts_with = "recovery_key_stdin")]
        passphrase_stdin: bool,
        #[arg(long, conflicts_with = "passphrase_stdin")]
        recovery_key_stdin: bool,
    },
    #[command(
        about = "Import an encrypted offline backup (requires explicit passphrase or 32-byte recovery key via TTY/stdin)"
    )]
    Import {
        input_path: PathBuf,
        #[arg(long, conflicts_with = "recovery_key_stdin")]
        passphrase_stdin: bool,
        #[arg(long, conflicts_with = "passphrase_stdin")]
        recovery_key_stdin: bool,
    },
    #[command(
        about = "Copy every `[bitwarden].allowed_collection_ids` item into a personal Bitwarden folder, re-encrypted inside latchd with the sealed UserKey (non-destructive, idempotent, value-free output)"
    )]
    MigrateToFolder {
        folder_name: String,
    },
    #[command(
        about = "Move one Bitwarden item to Trash (or purge it with `--permanent`) after a hardware-signed approval bound to the exact item. Output is value-free; `--dry-run` previews the plan"
    )]
    Delete {
        #[arg(
            value_name = "ITEM_ID",
            help = "Exact Bitwarden cipher ID (from `latch items`); names are never resolved"
        )]
        item_id: String,
        #[arg(
            long,
            value_name = "VAULT_ID",
            help = "Vault that owns ITEM_ID, when several vaults hold the same item ID"
        )]
        vault: Option<String>,
        #[arg(
            long,
            help = "Purge the item instead of moving it to Trash (works on already-trashed items)"
        )]
        permanent: bool,
        #[arg(
            long,
            help = "Allow deleting an item whose only configured bindings are `approval_tier = \"deny\"` static capabilities"
        )]
        retire_denied: bool,
        #[arg(
            long,
            help = "Print the value-free deletion plan and exact approval target; change nothing"
        )]
        dry_run: bool,
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "300",
            value_name = "SECS",
            help = "Wait inline up to SECS for the hardware approval (`--wait` or `--wait=SECS`, default 300, clamped to 1..=300)"
        )]
        wait: Option<u64>,
        #[arg(
            long,
            value_name = "REQUEST_ID",
            conflicts_with_all = ["approval_token", "dry_run"],
            help = "Pending admin approval request ID to wait on and consume in-process without printing a raw token"
        )]
        request_id: Option<String>,
        #[arg(
            long,
            value_name = "TOKEN",
            allow_hyphen_values = true,
            help = "Single-use admin approval token for this exact deletion (from `wait_admin_approval` on admin.sock)"
        )]
        approval_token: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum CaptureCommands {
    #[command(about = "List this session's captures (metadata only, never values)")]
    List,
    #[command(about = "Drop a capture from latchd memory")]
    Drop { capture_id: String },
    #[command(
        about = "Save a capture into the vault as a new Secure Note (create-only, idempotent on retry)"
    )]
    Save {
        capture_id: String,
        #[arg(long, help = "Vault item name")]
        name: String,
        #[arg(long, help = "Custom field holding the value (default `value`)")]
        field: Option<String>,
        #[arg(
            long,
            value_name = "NAME=VALUE",
            help = "Non-secret companion text field stored alongside the captured secret (for public metadata such as `client_id`, `app_id`, `installation_id`, `access_key_id`, or `username`; custom `username` is referenced as `field:username`; never pass secrets here; repeatable)"
        )]
        meta: Vec<String>,
        #[arg(long, help = "Drop the capture after a successful save")]
        drop: bool,
        #[arg(long, allow_hyphen_values = true)]
        lease: Option<String>,
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "300",
            value_name = "SECS",
            help = "When hardware approval is required, wait inline up to SECS (`--wait` or `--wait=SECS`, default 300, clamped to 1..=300)"
        )]
        wait: Option<u64>,
    },
}

#[derive(Subcommand, Debug)]
enum LeaseCommands {
    List,
    Revoke {
        lease_id: String,
    },
    #[command(about = "Revoke every lease of a session")]
    RevokeSession {
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
    },
}

#[derive(Subcommand, Debug)]
enum BrowserCommands {
    #[command(
        about = "Ask a registered browser host to sign in on an exact origin. Prints only the value-free `{request_id, state, reason}` result"
    )]
    Fill {
        #[arg(long, help = "Exact page origin, e.g. `https://app.example.com`")]
        origin: String,
        #[arg(
            long,
            value_name = "ITEM",
            help = "Vault item ID or exact name to fill (default: the single matching login)"
        )]
        item: Option<String>,
        #[arg(
            long,
            value_name = "VAULT_ID",
            requires = "item",
            help = "Vault that owns `--item`, when several vaults hold the same item ID"
        )]
        vault: Option<String>,
        #[arg(
            long = "match",
            value_name = "QUERY",
            help = "Case-insensitive item name filter when several logins match"
        )]
        match_query: Option<String>,
        #[arg(
            long,
            value_name = "WHY",
            help = "Why the sign-in is needed (shown on the approval)"
        )]
        purpose: String,
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "300",
            value_name = "SECS",
            help = "Wait up to SECS for approval and the sign-in outcome (`--wait` or `--wait=SECS`, default 300, clamped to 1..=300)"
        )]
        wait: Option<u64>,
    },
}

#[derive(Subcommand, Debug)]
enum AliasCommands {
    #[command(
        about = "Onboard an alias provider (`duckduckgo`): request a one-time passphrase, then rerun with `--otp-stdin` to store the provider token in the vault"
    )]
    Onboard {
        #[arg(help = "Provider kind, e.g. `duckduckgo`")]
        provider: String,
        #[arg(
            long,
            help = "Provider account (for DuckDuckGo: username or full @duck.com address)"
        )]
        user: String,
        #[arg(
            long,
            help = "Read the emailed one-time passphrase from stdin to finish onboarding"
        )]
        otp_stdin: bool,
        #[arg(long, help = "New vault item name for the token")]
        name: Option<String>,
        #[arg(long, help = "Hidden custom field for the token (default `token`)")]
        field: Option<String>,
    },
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

fn select_sockets(
    profile_name: &str,
    agent: SocketArg,
    admin: SocketArg,
    profile_paths: &ProfilePaths,
    profile_config: Option<&DaemonConfig>,
) -> SocketSelection {
    let agent_sock = resolve_client_socket(
        profile_name,
        agent.cli_only(),
        agent.env_personal(),
        profile_config.map(|cfg| cfg.daemon.agent_socket.as_path()),
        &profile_paths.agent_socket,
    );
    let admin_sock = resolve_client_socket(
        profile_name,
        admin.cli_only(),
        admin.env_personal(),
        profile_config.map(|cfg| cfg.daemon.admin_socket.as_path()),
        &profile_paths.admin_socket,
    );
    let explicit_admin_sock = admin.for_profile(profile_name).map(Path::to_path_buf);
    SocketSelection {
        agent_sock,
        admin_sock,
        explicit_admin_sock,
    }
}

fn load_profile_config(profile_name: &str) -> Option<DaemonConfig> {
    let cfg_path = profile::resolve_config_path(None, profile_name).ok()?;
    DaemonConfig::load_from_path(&cfg_path).ok()
}

fn main() -> ExitCode {
    let matches = Cli::command().get_matches();
    let cli = match Cli::from_matches_validated(&matches) {
        Ok(cli) => cli,
        Err(e) => e.exit(),
    };
    let profile_name = cli
        .profile
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
    let profile_paths = match ProfilePaths::for_profile(&profile_name) {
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
        load_profile_config(&profile_name)
    };
    let sockets = select_sockets(
        &profile_name,
        agent_arg,
        admin_arg.clone(),
        &profile_paths,
        profile_config.as_ref(),
    );
    let session_id = resolve_session_id(
        cli.session_id,
        |name| std::env::var(name).ok(),
        std::os::unix::process::parent_id(),
    );

    let ctx = DispatchContext {
        profile_name: &profile_name,
        profile_paths: &profile_paths,
        agent_sock: &sockets.agent_sock,
        admin_sock: &sockets.admin_sock,
        admin_arg: &admin_arg,
        session_id: &session_id,
        json_mode: cli.json,
    };
    ExitCode::from(dispatch(cli.command, &ctx))
}

fn resolve_session_id(
    explicit: Option<String>,
    env: impl Fn(&str) -> Option<String>,
    parent_pid: u32,
) -> String {
    if let Some(id) = explicit.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return id.to_owned();
    }
    let names = env("LATCH_SESSION_ENV_VARS")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_SESSION_ENV_VARS.to_owned());
    names
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .find_map(|name| {
            env(name)
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| format!("cli-{parent_pid}"))
}

struct DispatchContext<'a> {
    profile_name: &'a str,
    profile_paths: &'a ProfilePaths,
    agent_sock: &'a Path,
    admin_sock: &'a Path,
    admin_arg: &'a SocketArg,
    session_id: &'a str,
    json_mode: bool,
}

fn dispatch(cmd: Commands, ctx: &DispatchContext<'_>) -> u8 {
    let DispatchContext {
        profile_name,
        agent_sock,
        admin_sock,
        admin_arg,
        session_id,
        json_mode,
        ..
    } = *ctx;
    match cmd {
        Commands::Init {
            vault,
            bitwarden_url,
            bitwarden_email,
            approver,
            approver_socket,
            keys_dirs,
            unseal,
            config,
            start,
            dry_run,
            yes,
        } => {
            let args = init::InitArgs {
                vault,
                bitwarden_url,
                bitwarden_email,
                approver,
                approver_socket,
                keys_dirs,
                unseal,
                config,
                start,
                dry_run,
                yes,
            };
            match init::run_init(profile_name, args, json_mode) {
                Ok(()) => EXIT_OK,
                Err(msg) => {
                    eprintln!("latch: init failed: {msg}");
                    EXIT_ERROR
                }
            }
        }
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
                last_sync_unix,
                ..
            }) = &resp.payload
            {
                println!(
                    "locked={} active_leases={} reverse_proxy={} forward_proxy={} ssh_agent={}{}",
                    locked,
                    active_leases,
                    reverse_proxy_addr.as_deref().unwrap_or("-"),
                    forward_proxy_addr.as_deref().unwrap_or("-"),
                    ssh_agent_socket.as_deref().unwrap_or("-"),
                    last_sync_unix
                        .map(|ts| format!(" last_sync_unix={ts}"))
                        .unwrap_or_default(),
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
            wait,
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
                    .unwrap_or(CapVerb::Http),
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
            if let (Some(timeout_secs), DecisionCode::NeedsApproval, Some(request_id)) =
                (wait, resp.code, resp.request_id.clone())
            {
                let timeout_secs = timeout_secs.clamp(1, MAX_WAIT_SECS);
                if !json_mode {
                    eprintln!(
                        "pending request_id={request_id}; waiting up to {timeout_secs}s for hardware approval"
                    );
                }
                return wait_for_approval(
                    agent_sock,
                    session_id,
                    request_id,
                    timeout_secs,
                    json_mode,
                );
            }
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
        Commands::Logins {
            origin,
            fields,
            refresh,
        } => {
            let resp = match send_agent_request(
                agent_sock,
                session_id,
                AgentRequest::ListOriginLogins {
                    origin,
                    fields,
                    refresh,
                },
            ) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
            } else if let Some(AgentResponsePayload::OriginLogins { origin, items }) = &resp.payload
            {
                if items.is_empty() {
                    println!(
                        "no saved logins for {origin}{}",
                        if refresh {
                            ""
                        } else {
                            " (try --refresh to sync the vault first)"
                        }
                    );
                }
                for item in items {
                    println!("{}", format_origin_login(item));
                }
            }
            decision_to_exit_code(&resp)
        }
        Commands::Wait {
            request_id,
            timeout,
        } => wait_for_approval(agent_sock, session_id, request_id, timeout, json_mode),
        Commands::Items { query, refresh } => {
            let resp = match send_agent_request(
                agent_sock,
                session_id,
                AgentRequest::ListVaultItems { query, refresh },
            ) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
            } else if let Some(AgentResponsePayload::VaultItems { items }) = &resp.payload {
                if items.is_empty() {
                    println!(
                        "no matching vault items{}",
                        if refresh {
                            ""
                        } else {
                            " (try --refresh to sync the vault first)"
                        }
                    );
                }
                for item in items {
                    println!("{}", format_vault_item(item));
                }
            }
            decision_to_exit_code(&resp)
        }
        run @ Commands::Run { .. } => match run_args(run) {
            Ok(args) => run_command(agent_sock, session_id, args, json_mode),
            Err(e) => {
                eprintln!("latch: {e}");
                EXIT_DENIED
            }
        },
        Commands::Inject {
            input,
            output,
            force,
            wait,
            lease,
        } => {
            let args = inject::InjectArgs {
                input,
                output,
                force,
                wait_timeout_secs: wait.map(|s| s.clamp(1, MAX_WAIT_SECS)),
                lease_token: lease,
            };
            match inject::inject(agent_sock, session_id, &ctx.profile_paths.data_dir, args) {
                Ok(inject::InjectOutcome::Written { path, refs }) => {
                    if json_mode {
                        print_json(&serde_json::json!({
                            "ok": true,
                            "output": path.display().to_string(),
                            "refs": refs,
                        }));
                    } else {
                        eprintln!(
                            "latch: rendered {refs} reference(s) into {}",
                            path.display()
                        );
                    }
                    EXIT_OK
                }
                Ok(inject::InjectOutcome::Stdout) => EXIT_OK,
                Ok(inject::InjectOutcome::Refused(resp)) => {
                    report_action_refusal(&resp, json_mode, "rerun `latch inject`")
                }
                Err(e) => {
                    eprintln!("latch: inject failed: {e}");
                    EXIT_ERROR
                }
            }
        }
        Commands::Browser { action } => match action {
            fill @ BrowserCommands::Fill { .. } => browser_fill(
                agent_sock,
                session_id,
                browser_fill_request(fill),
                json_mode,
            ),
        },
        Commands::Approve {
            request_id,
            payload_b64url,
            key_file,
            fido2_device,
            fido2_cred,
            rp_id,
            approver_bin,
        } => {
            let args = approve::ApproveArgs {
                request_id,
                payload_b64url,
                key_file,
                fido2_device,
                fido2_cred,
                rp_id,
                approver_bin,
            };
            let payload_b64url = match &args.payload_b64url {
                Some(arg) => approve::read_payload(arg),
                None => match pending_approval_payload(admin_sock, &args.request_id) {
                    Ok(payload) => Ok(payload),
                    Err(code) => return code,
                },
            };
            let request = match payload_b64url.and_then(|payload| {
                approve::build_delivery(&args, payload, || load_doctor_tiers(None, profile_name))
            }) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("latch: approve: {e}");
                    return EXIT_DENIED;
                }
            };
            let resp = match send_admin_request(admin_sock, request) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
            } else if resp.code == DecisionCode::Ok {
                println!(
                    "approved request_id={} ({})",
                    args.request_id,
                    resp.message.as_deref().unwrap_or("ok")
                );
            }
            admin_decision_exit_code(resp.code, resp.message.as_deref())
        }
        Commands::Alias { action } => match action {
            AliasCommands::Onboard {
                provider,
                user,
                otp_stdin,
                name,
                field,
            } => generate::onboard_alias_provider(
                admin_sock,
                &generate::OnboardArgs {
                    provider: &provider,
                    username: &user,
                    otp_stdin,
                    name: name.as_deref(),
                    field: field.as_deref(),
                },
                json_mode,
            ),
        },
        Commands::Capture { action } => capture_command(agent_sock, session_id, action, json_mode),
        Commands::Generate { command } => {
            generate::generate_command(agent_sock, admin_sock, session_id, &command, json_mode)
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
        Commands::Doctor { config } => {
            let tiers = load_doctor_tiers(config.as_deref(), profile_name);
            let mut resp = match send_admin_request(admin_sock, AdminRequest::Doctor) {
                Ok(r) => r,
                Err(e) => {
                    if !json_mode {
                        println!("{}", format_doctor_tiers(&tiers));
                    }
                    return fail_broker_down(&e.to_string());
                }
            };
            if json_mode {
                resp.details
                    .insert("config".to_owned(), doctor_tiers_json(&tiers));
                print_json(&resp);
            } else {
                println!(
                    "doctor: {} ({})",
                    resp.code,
                    serde_json::to_string(&resp.details).unwrap_or_default()
                );
                println!("{}", format_doctor_tiers(&tiers));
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
                VaultCommands::Delete {
                    item_id,
                    vault,
                    permanent,
                    retire_denied,
                    dry_run,
                    wait,
                    request_id,
                    approval_token,
                } => {
                    let rerun =
                        vault_delete_rerun(&item_id, vault.as_deref(), permanent, retire_denied);
                    let (resolved_token, wait_timeout_secs) = if let Some(rid) = request_id {
                        let timeout_secs = wait.unwrap_or(120).clamp(1, MAX_WAIT_SECS);
                        let wait_resp = match send_admin_request(
                            admin_sock,
                            AdminRequest::WaitAdminApproval {
                                request_id: rid,
                                timeout_secs,
                            },
                        ) {
                            Ok(r) => r,
                            Err(e) => return fail_broker_down(&e.to_string()),
                        };
                        match (wait_resp.code, wait_resp.payload) {
                            (
                                DecisionCode::Ok,
                                Some(AdminResponsePayload::AdminApprovalGranted {
                                    approval_token,
                                    ..
                                }),
                            ) => (Some(approval_token), None),
                            (DecisionCode::Ok, _) => {
                                eprintln!(
                                    "latch: unexpected reply while waiting for admin approval"
                                );
                                return EXIT_ERROR;
                            }
                            (code, _) => {
                                if json_mode {
                                    print_json(&AdminResponse {
                                        v: wait_resp.v,
                                        id: wait_resp.id,
                                        ok: wait_resp.ok,
                                        code: wait_resp.code,
                                        message: wait_resp.message.clone(),
                                        details: wait_resp.details,
                                        payload: None,
                                    });
                                }
                                return admin_decision_exit_code(
                                    code,
                                    wait_resp.message.as_deref().map(terminal_safe).as_deref(),
                                );
                            }
                        }
                    } else {
                        (approval_token, wait.map(|s| s.clamp(1, MAX_WAIT_SECS)))
                    };
                    let req = AdminRequest::VaultDelete {
                        vault_id: vault,
                        item_id,
                        permanent,
                        dry_run,
                        retire_denied,
                        approval_token: resolved_token,
                        wait_timeout_secs,
                    };
                    return match send_admin_request(admin_sock, req) {
                        Ok(resp) => report_vault_delete(&resp, json_mode, &rerun),
                        Err(e) => fail_broker_down(&e.to_string()),
                    };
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
                LeaseCommands::RevokeSession { session_id } => {
                    AdminRequest::SessionRevoke { session_id }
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
        #[cfg(feature = "backup")]
        Commands::Backup { action } => backup_command(action, admin_arg, profile_name, json_mode),
        Commands::Profile { action } => {
            let res = match action {
                ProfileCommands::Create {
                    name,
                    backend,
                    bitwarden_url,
                    bitwarden_email,
                    backup_mode,
                    backup_recipient,
                    ssh_targets,
                    rclone_targets,
                    local_targets,
                    keys_dirs,
                    approver_socket,
                } => profile::profile_create(
                    ProfileCreateArgs {
                        name,
                        backend: backend.to_vault_backend(),
                        bitwarden_url,
                        bitwarden_email,
                        backup_mode: backup_mode.map(BackupModeArg::to_backup_key_mode),
                        backup_recipient,
                        ssh_targets,
                        rclone_targets,
                        local_targets,
                        keys_dirs,
                        approver_socket,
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
            SecretCommands::ImportSops { file, sops_bin } => {
                let mut pairs = match sops::decrypt_and_parse_sops_file(&file, sops_bin.as_deref())
                {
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
        Commands::Fleet { action } => {
            fleet::dispatch_fleet(action, admin_sock, profile_name, json_mode)
        }
    }
}

enum RunSource {
    Grant {
        cap_ids: Vec<CapId>,
        routes: Vec<String>,
        env: Vec<String>,
        env_files: Vec<PathBuf>,
        mode: HttpRunMode,
    },
    Capture {
        capture_id: String,
        env_var: Option<String>,
        keep: bool,
    },
    Item {
        item_id: String,
        vault_id: Option<String>,
        field: Option<String>,
        env_var: Option<String>,
    },
}

struct RunArgs {
    source: RunSource,
    stdin: bool,
    wait: Option<u64>,
    lease: Option<String>,
    cmd: Vec<String>,
}

fn env_bindings(env: &[String], env_files: &[PathBuf]) -> Result<run::EnvBindings, String> {
    let mut pairs = Vec::new();
    for path in env_files {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
        pairs.extend(run::parse_env_file(&text).map_err(|e| format!("`{}` {e}", path.display()))?);
    }
    for binding in env {
        let (name, value) = binding
            .split_once('=')
            .ok_or_else(|| format!("`--env {binding}` needs `NAME=VALUE`"))?;
        pairs.push((name.to_owned(), value.to_owned()));
    }
    run::EnvBindings::from_pairs(pairs)
}

type RunOpenPlan = (AgentRequest, BTreeMap<String, String>, Option<&'static str>);

fn run_open_request(args: &RunArgs) -> Result<RunOpenPlan, String> {
    let mut cap_ids = Vec::new();
    let mut adhoc_routes = Vec::new();
    let mut mode = HttpRunMode::Auto;
    let mut env_refs = Vec::new();
    let mut literals = BTreeMap::new();
    let (mut capture_id, mut item_id, mut vault_id, mut field, mut env_var) =
        (None, None, None, None, None);
    let retry = match &args.source {
        RunSource::Grant {
            cap_ids: caps,
            routes,
            env,
            env_files,
            mode: run_mode,
        } => {
            adhoc_routes = routes
                .iter()
                .map(|r| run::parse_route(r))
                .collect::<Result<Vec<_>, _>>()?;
            let bindings = env_bindings(env, env_files)?;
            env_refs = bindings.refs;
            literals = bindings.literals;
            cap_ids.clone_from(caps);
            mode = *run_mode;
            (!args.stdin).then_some("rerun `latch run`")
        }
        RunSource::Capture {
            capture_id: id,
            env_var: var,
            ..
        } => {
            capture_id = Some(id.clone());
            env_var.clone_from(var);
            Some("rerun `latch run --capture`")
        }
        RunSource::Item {
            item_id: id,
            vault_id: vault,
            field: spec,
            env_var: var,
        } => {
            item_id = Some(id.clone());
            vault_id.clone_from(vault);
            field.clone_from(spec);
            env_var.clone_from(var);
            Some("rerun `latch run --item`")
        }
    };
    let released = args.stdin || capture_id.is_some() || item_id.is_some();
    let request = AgentRequest::RunOpen {
        cap_ids,
        adhoc_routes,
        mode,
        env_refs,
        lease_token: args.lease.clone(),
        wait_timeout_secs: args.wait,
        capture_id,
        item_id,
        field,
        env_var,
        stdin: args.stdin,
        command: if released {
            args.cmd.clone()
        } else {
            Vec::new()
        },
        vault_id,
    };
    Ok((request, literals, retry))
}

fn browser_fill_request(fill: BrowserCommands) -> AgentRequest {
    let BrowserCommands::Fill {
        origin,
        item,
        vault,
        match_query,
        purpose,
        wait,
    } = fill;
    AgentRequest::BrowserFill {
        origin,
        item,
        match_query,
        purpose,
        wait_timeout_secs: wait.map(|s| s.clamp(1, MAX_WAIT_SECS)),
        vault_id: vault,
    }
}

fn run_args(run: Commands) -> Result<RunArgs, String> {
    let Commands::Run {
        caps,
        capture,
        item,
        vault,
        field,
        env,
        env_file,
        stdin,
        proxy,
        broker: _,
        routes,
        keep,
        wait,
        lease,
        cmd,
    } = run
    else {
        return Err("expected the `run` command".to_owned());
    };
    let source = if let Some(capture_id) = capture {
        RunSource::Capture {
            capture_id,
            env_var: env.into_iter().next(),
            keep,
        }
    } else if let Some(item_id) = item {
        RunSource::Item {
            item_id,
            vault_id: vault,
            field,
            env_var: env.into_iter().next(),
        }
    } else {
        let cap_ids = caps
            .into_iter()
            .map(CapId::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid capability id: {e}"))?;
        RunSource::Grant {
            cap_ids,
            routes,
            env,
            env_files: env_file,
            mode: if proxy {
                HttpRunMode::ForwardProxy
            } else {
                HttpRunMode::Auto
            },
        }
    };
    Ok(RunArgs {
        source,
        stdin,
        wait: wait.map(|s| s.clamp(1, MAX_WAIT_SECS)),
        lease,
        cmd,
    })
}

fn run_command(agent_sock: &Path, session_id: &str, args: RunArgs, json_mode: bool) -> u8 {
    let (request, literals, retry) = match run_open_request(&args) {
        Ok(plan) => plan,
        Err(e) => {
            eprintln!("latch: {e}");
            return EXIT_USAGE;
        }
    };
    let mut session = match AgentControlSession::connect(agent_sock, session_id) {
        Ok(s) => s,
        Err(e) => return fail_broker_down(&e.to_string()),
    };
    let resp = match session.request(request) {
        Ok(r) => r,
        Err(e) => return fail_broker_down(&e.to_string()),
    };
    if resp.code != DecisionCode::Ok {
        return match retry {
            Some(retry) => report_action_refusal(&resp, json_mode, retry),
            None => decision_to_exit_code(&resp),
        };
    }
    let Some(AgentResponsePayload::RunOpened(opened)) = resp.payload else {
        eprintln!("latch: unexpected reply payload from daemon");
        return EXIT_ERROR;
    };
    let delivery = match (&args.source, args.stdin) {
        (_, true) => run::Delivery::Stdin,
        (RunSource::Capture { .. } | RunSource::Item { .. }, false) => run::Delivery::Env,
        (RunSource::Grant { .. }, false) => run::Delivery::Brokered,
    };
    let outcome = run::run_opened(&mut session, &opened, &literals, &args.cmd, delivery);
    let exit_code = match outcome.exit {
        Ok(code) => u8::try_from(code).unwrap_or(1),
        Err(run::RunError::Broker(e)) => return fail_broker_down(&e.to_string()),
        Err(run::RunError::Refused(code, msg)) => {
            eprintln!("{}", format_latch_error(code, "", None, Some(&msg)));
            return if code == DecisionCode::BrokerDown {
                EXIT_LOCKED
            } else {
                EXIT_DENIED
            };
        }
        Err(e @ (run::RunError::Setup(_) | run::RunError::Spawn(_))) => {
            eprintln!("latch: {e}");
            return EXIT_ERROR;
        }
    };
    if let RunSource::Capture {
        capture_id,
        keep: false,
        ..
    } = &args.source
        && exit_code == 0
    {
        let warning = match outcome.closed {
            Err(e) => Some(format!("run not closed: {e}")),
            Ok(()) => match session.request(AgentRequest::CaptureDrop {
                capture_id: capture_id.clone(),
            }) {
                Ok(r) if r.code == DecisionCode::Ok => None,
                Ok(r) => Some(r.message.unwrap_or_else(|| r.code.to_string())),
                Err(e) => Some(e.to_string()),
            },
        };
        if let Some(detail) = warning {
            eprintln!(
                "latch: warning: could not drop capture_id={capture_id} ({detail}); run `latch capture drop {capture_id}`"
            );
        }
    }
    exit_code
}

fn browser_fill_exit_code(state: BrowserFillState, reason: Option<&str>) -> u8 {
    match state {
        BrowserFillState::Pending
        | BrowserFillState::Filled
        | BrowserFillState::Submitted
        | BrowserFillState::SignedIn
        | BrowserFillState::Needs2fa
        | BrowserFillState::Captcha => EXIT_OK,
        BrowserFillState::Refused => match reason {
            Some("locked") => EXIT_LOCKED,
            Some("denied") => EXIT_DENIED,
            _ => EXIT_ERROR,
        },
    }
}

fn browser_fill(agent_sock: &Path, session_id: &str, request: AgentRequest, json_mode: bool) -> u8 {
    let resp = match send_agent_request(agent_sock, session_id, request) {
        Ok(r) => r,
        Err(e) => return fail_broker_down(&e.to_string()),
    };
    let Some(AgentResponsePayload::BrowserFillStatus {
        request_id,
        state,
        reason,
    }) = &resp.payload
    else {
        if resp.code == DecisionCode::Ok {
            eprintln!("latch: unexpected reply payload from daemon");
            return EXIT_ERROR;
        }
        return decision_to_exit_code(&resp);
    };
    if json_mode {
        print_json(&serde_json::json!({
            "request_id": request_id,
            "state": state,
            "reason": reason,
        }));
    } else {
        let reason = reason
            .as_deref()
            .map(|r| format!(" reason={}", terminal_safe(r)))
            .unwrap_or_default();
        println!("request_id={request_id} state={state}{reason}");
    }
    browser_fill_exit_code(*state, reason.as_deref())
}

#[cfg(feature = "backup")]
struct CliAdminTransport;

#[cfg(feature = "backup")]
impl latch_backup::AdminTransport for CliAdminTransport {
    fn send(
        &self,
        socket: &Path,
        request: AdminRequest,
    ) -> Result<latch_protocol::AdminResponse, String> {
        send_admin_request(socket, request).map_err(|e| e.to_string())
    }

    fn hardware_approval(
        &self,
        socket: &Path,
        action: latch_protocol::DestructiveAction,
        target: &str,
    ) -> Result<String, String> {
        profile::request_and_consume_hardware_approval(&[socket.to_path_buf()], action, target, 120)
            .map(|(_, key_id)| key_id)
    }
}

#[cfg(feature = "backup")]
fn print_report<R: serde::Serialize + std::fmt::Display>(report: &R, json_mode: bool) {
    if json_mode {
        print_json(report);
    } else {
        println!("{report}");
    }
}

#[cfg(feature = "backup")]
fn backup_command(
    action: BackupCommands,
    admin_arg: &SocketArg,
    profile_name: &str,
    json_mode: bool,
) -> u8 {
    let config = match &action {
        BackupCommands::Run { config, .. }
        | BackupCommands::List { config, .. }
        | BackupCommands::Restore { config, .. }
        | BackupCommands::Prune { config, .. }
        | BackupCommands::Purge { config, .. } => config.clone(),
    };
    let fail = |msg: String| {
        eprintln!("latch: backup error: {msg}");
        EXIT_DENIED
    };
    let config_path = match profile::resolve_config_path(config.as_deref(), profile_name) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let admin_socket_for = |profile: &str| admin_arg.for_profile(profile).map(Path::to_path_buf);
    let ctx = latch_backup::BackupContext {
        config_path: &config_path,
        admin_socket_for: &admin_socket_for,
        transport: &CliAdminTransport,
    };
    let res = match action {
        BackupCommands::Run { target, .. } => latch_backup::backup_run(&ctx, target.as_deref())
            .and_then(|report| {
                print_report(&report, json_mode);
                if report.failures.is_empty() {
                    Ok(())
                } else {
                    Err(report.failures.join("; "))
                }
            }),
        BackupCommands::List { target, .. } => {
            latch_backup::backup_list(&config_path, target.as_deref())
                .map(|report| print_report(&report, json_mode))
        }
        BackupCommands::Restore {
            stamp,
            from,
            identity,
            sealed_key,
            ..
        } => latch_backup::backup_restore(
            &ctx,
            &latch_backup::RestoreRequest {
                stamp: &stamp,
                from_target: &from,
                identity_path: &identity,
                sealed_key_path: sealed_key.as_deref(),
            },
        )
        .map(|report| print_report(&report, json_mode)),
        BackupCommands::Prune {
            keep,
            target,
            dry_run,
            ..
        } => latch_backup::backup_prune(&ctx, keep, target.as_deref(), dry_run)
            .map(|report| print_report(&report, json_mode)),
        BackupCommands::Purge {
            target, dry_run, ..
        } => latch_backup::backup_purge(&ctx, target.as_deref(), dry_run)
            .map(|report| print_report(&report, json_mode)),
    };
    match res {
        Ok(()) => EXIT_OK,
        Err(msg) => fail(msg),
    }
}

fn wait_for_approval(
    agent_sock: &Path,
    session_id: &str,
    request_id: String,
    timeout_secs: u64,
    json_mode: bool,
) -> u8 {
    let resp = match send_agent_request(
        agent_sock,
        session_id,
        AgentRequest::WaitApproval {
            request_id,
            timeout_secs,
        },
    ) {
        Ok(r) => r,
        Err(e) => return fail_broker_down(&e.to_string()),
    };
    if json_mode {
        print_json(&resp);
    } else if let Some(AgentResponsePayload::LeaseGranted { lease, lease_token }) = &resp.payload {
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

fn is_forbidden_meta_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn parse_capture_meta(
    raw: &[String],
    secret_field: &str,
) -> Result<Vec<CaptureMetadataField>, String> {
    let mut parsed = Vec::with_capacity(raw.len());
    let mut seen = HashSet::with_capacity(raw.len());
    let secret_lower = secret_field.trim().to_ascii_lowercase();
    for pair in raw {
        let Some((name, value)) = pair.split_once('=') else {
            return Err("invalid `--meta`: expected `NAME=VALUE`".to_owned());
        };
        if name.chars().any(is_forbidden_meta_char) || value.chars().any(is_forbidden_meta_char) {
            return Err("invalid `--meta`: must not contain control characters".to_owned());
        }
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err("invalid `--meta`: field name must not be empty".to_owned());
        }
        let lower = trimmed_name.to_ascii_lowercase();
        if lower == secret_lower {
            return Err(format!(
                "invalid `--meta`: field `{}` collides with `--field`",
                terminal_safe(trimmed_name)
            ));
        }
        if !seen.insert(lower) {
            return Err(format!(
                "duplicate `--meta` field `{}`",
                terminal_safe(trimmed_name)
            ));
        }
        if value.trim().is_empty() {
            return Err(format!(
                "invalid `--meta`: value for `{}` must not be empty",
                terminal_safe(trimmed_name)
            ));
        }
        parsed.push(CaptureMetadataField {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(parsed)
}

fn capture_saved_meta_names<'a>(item_fields: &'a [String], field_name: &str) -> Vec<&'a str> {
    item_fields
        .iter()
        .map(String::as_str)
        .filter(|name| {
            *name != field_name
                && !name
                    .trim()
                    .get(.."latch.".len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("latch."))
        })
        .collect()
}

fn capture_command(
    agent_sock: &Path,
    session_id: &str,
    action: CaptureCommands,
    json_mode: bool,
) -> u8 {
    let request = match action {
        CaptureCommands::List => AgentRequest::CaptureList,
        CaptureCommands::Drop { capture_id } => AgentRequest::CaptureDrop { capture_id },
        CaptureCommands::Save {
            capture_id,
            name,
            field,
            meta,
            drop,
            lease,
            wait,
        } => {
            let parsed_meta = match parse_capture_meta(&meta, field.as_deref().unwrap_or("value")) {
                Ok(parsed) => parsed,
                Err(msg) => {
                    eprintln!("latch: {msg}");
                    return EXIT_ERROR;
                }
            };
            let wait_timeout_secs = wait.map(|s| s.clamp(1, MAX_WAIT_SECS));
            if parsed_meta.is_empty() {
                AgentRequest::CaptureSave {
                    capture_id,
                    name,
                    field_name: field,
                    drop_after: drop,
                    lease_token: lease,
                    wait_timeout_secs,
                }
            } else {
                AgentRequest::CaptureSaveWithMeta {
                    capture_id,
                    name,
                    field_name: field,
                    meta: parsed_meta,
                    drop_after: drop,
                    lease_token: lease,
                    wait_timeout_secs,
                }
            }
        }
    };
    let is_save = matches!(
        request,
        AgentRequest::CaptureSave { .. } | AgentRequest::CaptureSaveWithMeta { .. }
    );
    let resp = match send_agent_request(agent_sock, session_id, request) {
        Ok(r) => r,
        Err(e) => return fail_broker_down(&e.to_string()),
    };
    if is_save && resp.code != DecisionCode::Ok {
        return report_action_refusal(&resp, json_mode, "rerun `latch capture save`");
    }
    if json_mode {
        print_json(&resp);
    } else {
        match &resp.payload {
            Some(AgentResponsePayload::Captures { captures }) => {
                if captures.is_empty() {
                    println!("no active captures");
                }
                for capture in captures {
                    println!("{}", format_capture_summary(capture));
                }
            }
            Some(AgentResponsePayload::CaptureDropped {
                capture_id,
                dropped,
            }) => {
                let state = if *dropped { "dropped" } else { "not_found" };
                println!("{state} capture_id={capture_id}");
            }
            Some(AgentResponsePayload::CaptureSaved {
                item,
                field_name,
                backend,
                dropped,
            }) => {
                let meta_names = capture_saved_meta_names(&item.field_names, field_name);
                if meta_names.is_empty() {
                    println!(
                        "saved item_id={} name={} field={} backend={backend} dropped={dropped}",
                        item.id,
                        terminal_safe(&item.name),
                        terminal_safe(field_name),
                    );
                } else {
                    let meta_list = meta_names
                        .into_iter()
                        .map(terminal_safe)
                        .collect::<Vec<_>>()
                        .join(",");
                    println!(
                        "saved item_id={} name={} field={} backend={backend} dropped={dropped} meta={meta_list}",
                        item.id,
                        terminal_safe(&item.name),
                        terminal_safe(field_name),
                    );
                }
            }
            _ => {}
        }
    }
    decision_to_exit_code(&resp)
}

fn format_action_refusal_error(resp: &AgentResponse, request_id: &str, retry: &str) -> String {
    let detail = resp
        .message
        .as_deref()
        .map(terminal_safe)
        .unwrap_or_default();
    let next = format!(
        "approve it, then run `latch wait {request_id}` and {retry} with `--lease <lease_token>`; or {retry} with `--wait` to approve inline"
    );
    format_latch_error(
        DecisionCode::NeedsApproval,
        detail.trim(),
        Some(request_id),
        Some(&next),
    )
}

fn report_action_refusal(resp: &AgentResponse, json_mode: bool, retry: &str) -> u8 {
    if json_mode {
        print_json(resp);
    }
    let (DecisionCode::NeedsApproval, Some(request_id)) = (resp.code, resp.request_id.as_deref())
    else {
        return decision_to_exit_code(resp);
    };
    if !json_mode {
        let expires = match &resp.payload {
            Some(AgentResponsePayload::ApprovalPending { expires_at, .. }) => {
                format!(" expires_at={expires_at}")
            }
            _ => String::new(),
        };
        println!("needs_approval request_id={request_id}{expires}");
    }
    eprintln!("{}", format_action_refusal_error(resp, request_id, retry));
    EXIT_DENIED
}

fn vault_delete_rerun(
    item_id: &str,
    vault: Option<&str>,
    permanent: bool,
    retire_denied: bool,
) -> String {
    let mut cmd = format!("latch vault delete {}", terminal_safe(item_id));
    if let Some(vault) = vault {
        cmd.push_str(" --vault ");
        cmd.push_str(&terminal_safe(vault));
    }
    if permanent {
        cmd.push_str(" --permanent");
    }
    if retire_denied {
        cmd.push_str(" --retire-denied");
    }
    cmd
}

fn report_vault_delete(resp: &AdminResponse, json_mode: bool, rerun: &str) -> u8 {
    if json_mode {
        print_json(resp);
    }
    let print = |lines: Vec<String>| {
        if !json_mode {
            for line in lines {
                println!("{line}");
            }
        }
    };
    match (resp.code, &resp.payload) {
        (DecisionCode::Ok, Some(AdminResponsePayload::VaultDeletePlan(plan))) => {
            print(format_vault_delete_plan(plan));
            EXIT_OK
        }
        (DecisionCode::Ok, Some(AdminResponsePayload::VaultDeleted(result))) => {
            print(format_vault_delete_result(result));
            EXIT_OK
        }
        (
            DecisionCode::NeedsApproval,
            Some(AdminResponsePayload::AdminApprovalPending {
                request_id,
                expires_at,
            }),
        ) => {
            let request_id = terminal_safe(request_id);
            print(vec![format!(
                "needs_approval request_id={request_id} expires_at={expires_at}"
            )]);
            eprintln!(
                "{}",
                format_vault_delete_approval(resp.message.as_deref(), &request_id, rerun)
            );
            EXIT_DENIED
        }
        (DecisionCode::Ok, _) => {
            eprintln!("latch: unexpected reply to vault delete (no plan or receipt)");
            EXIT_ERROR
        }
        (code, _) => {
            admin_decision_exit_code(code, resp.message.as_deref().map(terminal_safe).as_deref())
        }
    }
}

fn format_vault_delete_approval(message: Option<&str>, request_id: &str, rerun: &str) -> String {
    let detail = message.map(terminal_safe).unwrap_or_default();
    let next = format!(
        "approve it with `latch approve {request_id}` and finish with \
         `{rerun} --request-id {request_id}`; or run `{rerun} --wait` to approve a fresh request inline"
    );
    format_latch_error(
        DecisionCode::NeedsApproval,
        detail.trim(),
        Some(request_id),
        Some(&next),
    )
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn vault_delete_folder(name: Option<&str>, id: &str) -> String {
    let id = if id.is_empty() { "-" } else { id };
    match name.map(terminal_safe) {
        Some(name) if !name.trim().is_empty() => format!("{} ({})", name.trim(), terminal_safe(id)),
        _ => terminal_safe(id),
    }
}

const fn vault_delete_outcome(outcome: VaultDeleteOutcome) -> &'static str {
    match outcome {
        VaultDeleteOutcome::Trashed => "trashed",
        VaultDeleteOutcome::PermanentlyDeleted => "permanently_deleted",
        VaultDeleteOutcome::AlreadyTrashed => "already_trashed",
        VaultDeleteOutcome::AlreadyDeletedRemotely => "already_deleted_remotely",
        VaultDeleteOutcome::Reconciled => "reconciled",
    }
}

fn push_list(lines: &mut Vec<String>, label: &str, values: &[String]) {
    if !values.is_empty() {
        let values: Vec<String> = values.iter().map(|v| terminal_safe(v)).collect();
        lines.push(format!("{label}: {}", values.join(", ")));
    }
}

fn format_vault_delete_plan(plan: &VaultDeletePlan) -> Vec<String> {
    let mut lines = vec![
        "vault delete plan (dry run; nothing changed)".to_owned(),
        format!(
            "action: {}",
            if plan.permanent {
                "permanent delete"
            } else {
                "trash"
            }
        ),
        format!("name: {}", terminal_safe(&plan.name)),
        format!("item_id: {}", terminal_safe(&plan.item_id)),
        format!("vault: {}", terminal_safe(&plan.vault_id)),
        format!("kind: {}", plan.kind.as_str()),
        format!(
            "folder: {}",
            vault_delete_folder(plan.folder_name.as_deref(), &plan.folder_id)
        ),
        format!("revision_date: {}", terminal_safe(&plan.revision_date)),
        format!("already_trashed: {}", yes_no(plan.already_trashed)),
        format!("attachments: {}", plan.attachment_count),
        format!("oauth_overlay: {}", yes_no(plan.has_oauth_overlay)),
    ];
    push_list(&mut lines, "denied_bindings", &plan.denied_bindings);
    lines.push(format!(
        "projected_items: {} (backup.min_items={})",
        plan.projected_item_count, plan.backup_min_items
    ));
    lines.push(format!(
        "approval_capability: {}",
        terminal_safe(&plan.approval_cap_id)
    ));
    lines.push(format!(
        "approval_target: {}",
        terminal_safe(&plan.approval_target)
    ));
    for warning in &plan.warnings {
        lines.push(format!("warning: {}", terminal_safe(warning)));
    }
    lines
}

fn format_vault_delete_result(result: &VaultDeleteResult) -> Vec<String> {
    let mut lines = vec![
        format!("outcome: {}", vault_delete_outcome(result.outcome)),
        format!("name: {}", terminal_safe(&result.name)),
        format!("item_id: {}", terminal_safe(&result.item_id)),
        format!("vault: {}", terminal_safe(&result.vault_id)),
        format!("kind: {}", result.kind.as_str()),
        format!(
            "folder: {}",
            vault_delete_folder(result.folder_name.as_deref(), &result.folder_id)
        ),
        format!("remote_mutated: {}", yes_no(result.mutated)),
        format!(
            "local_mirror_evicted: {}",
            yes_no(result.local_mirror_evicted)
        ),
        format!(
            "oauth_overlay_evicted: {}",
            yes_no(result.oauth_overlay_evicted)
        ),
    ];
    push_list(&mut lines, "denied_bindings", &result.denied_bindings);
    if let Some(key_id) = &result.approving_key_id {
        lines.push(format!("approving_key_id: {}", terminal_safe(key_id)));
    }
    for warning in &result.warnings {
        lines.push(format!("warning: {}", terminal_safe(warning)));
    }
    lines
}

fn format_capture_summary(capture: &CaptureSummary) -> String {
    let mut line = format!(
        "{}\t{}\tbytes={}\tttl={}s\tuses={}",
        capture.capture_id,
        terminal_safe(&capture.origin),
        capture.byte_len,
        capture.remaining_ttl_secs,
        capture.remaining_uses,
    );
    if let Some(label) = capture.label.as_deref().map(terminal_safe)
        && !label.trim().is_empty()
    {
        line.push_str("\tlabel=");
        line.push_str(label.trim());
    }
    line
}

fn terminal_safe(raw: &str) -> String {
    raw.chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
        })
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn pending_approval_payload(admin_sock: &Path, request_id: &str) -> Result<String, u8> {
    let resp = send_admin_request(
        admin_sock,
        AdminRequest::GetPendingApproval {
            request_id: request_id.to_owned(),
        },
    )
    .map_err(|e| fail_broker_down(&e.to_string()))?;
    match resp.payload {
        Some(AdminResponsePayload::PendingApprovalPayload {
            request_id: pending,
            payload_b64url,
            ..
        }) if resp.code == DecisionCode::Ok && pending == request_id => Ok(payload_b64url),
        _ if resp.code != DecisionCode::Ok => {
            Err(admin_decision_exit_code(resp.code, resp.message.as_deref()))
        }
        _ => {
            eprintln!("latch: approve: unexpected reply payload from daemon");
            Err(EXIT_ERROR)
        }
    }
}

type DoctorTiers = Result<(PathBuf, DaemonConfig), String>;

fn load_doctor_tiers(explicit: Option<&Path>, profile_name: &str) -> DoctorTiers {
    let path = profile::resolve_config_path(explicit, profile_name)?;
    let cfg = DaemonConfig::load_from_path(&path)
        .map_err(|e| format!("cannot load `{}`: {e}", path.display()))?;
    Ok((path, cfg))
}

const fn tier_name(tier: ApprovalTier) -> &'static str {
    match tier {
        ApprovalTier::Auto => "auto",
        ApprovalTier::SignedApproval => "signed_approval",
        ApprovalTier::Deny => "deny",
    }
}

fn format_doctor_tiers(tiers: &DoctorTiers) -> String {
    match tiers {
        Ok((path, cfg)) => format!(
            "config: {} default_browser_fill_tier={} default_vault_exec_tier={} capture_exec_approval_tier={} capture_save_approval_tier={} generate_login_approval_tier={} generate_alias_approval_tier={}",
            path.display(),
            tier_name(cfg.daemon.default_browser_fill_tier),
            tier_name(cfg.daemon.default_vault_exec_tier),
            tier_name(cfg.daemon.capture_exec_approval_tier),
            tier_name(cfg.daemon.capture_save_approval_tier),
            tier_name(cfg.daemon.generate_login_approval_tier),
            tier_name(cfg.daemon.generate_alias_approval_tier),
        ),
        Err(e) => format!("config: unavailable ({e})"),
    }
}

fn doctor_tiers_json(tiers: &DoctorTiers) -> serde_json::Value {
    match tiers {
        Ok((path, cfg)) => serde_json::json!({
            "path": path.display().to_string(),
            "default_browser_fill_tier": tier_name(cfg.daemon.default_browser_fill_tier),
            "default_vault_exec_tier": tier_name(cfg.daemon.default_vault_exec_tier),
            "capture_exec_approval_tier": tier_name(cfg.daemon.capture_exec_approval_tier),
            "capture_save_approval_tier": tier_name(cfg.daemon.capture_save_approval_tier),
            "generate_login_approval_tier": tier_name(cfg.daemon.generate_login_approval_tier),
            "generate_alias_approval_tier": tier_name(cfg.daemon.generate_alias_approval_tier),
        }),
        Err(e) => serde_json::json!({ "error": e }),
    }
}

fn format_origin_login(item: &OriginItemSummary) -> String {
    let mut fields = item.fields.clone();
    if item.has_passkey && !fields.iter().any(|f| f == "passkey") {
        fields.push("passkey".to_owned());
    }
    let fields = if fields.is_empty() {
        "-".to_owned()
    } else {
        fields.join(",")
    };
    let approval = if item.requires_approval {
        "signed_approval"
    } else {
        "auto"
    };
    let mut line = format!(
        "{}\t{}\tfields={fields}\tmatch={}\tsaved_host={}\tsource={}\tapproval={approval}",
        item.item_id,
        item.name.replace(char::is_control, " "),
        item.match_kind.as_deref().unwrap_or("-"),
        item.saved_host.as_deref().unwrap_or("-"),
        item.source.as_deref().unwrap_or("-"),
    );
    if let Some(rev) = &item.revision_date {
        line.push_str("\trevision_date=");
        line.push_str(rev);
    }
    push_vault(&mut line, item.vault_id.as_deref());
    line
}

const DEFAULT_VAULT_ID: &str = "default";

fn push_vault(line: &mut String, vault_id: Option<&str>) {
    if let Some(vault) = vault_id.filter(|v| *v != DEFAULT_VAULT_ID) {
        line.push_str("\tvault=");
        line.push_str(&terminal_safe(vault));
    }
}

fn format_vault_item(item: &VaultItemListEntry) -> String {
    let list = |values: &[String]| {
        if values.is_empty() {
            "-".to_owned()
        } else {
            terminal_safe(&values.join(","))
        }
    };
    let mut line = format!(
        "{}\t{}\tkind={}\tfields={}\thosts={}\tapproval={}",
        terminal_safe(&item.item_id),
        terminal_safe(&item.name),
        item.kind.as_str(),
        list(&item.fields),
        list(&item.hosts),
        tier_name(item.approval_tier),
    );
    if let Some(rev) = &item.revision_date {
        line.push_str("\trevision_date=");
        line.push_str(&terminal_safe(rev));
    }
    push_vault(&mut line, item.vault_id.as_deref());
    line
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
        | DecisionCode::LeaseRevoked
        | DecisionCode::Forbidden
        | DecisionCode::Unknown => {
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
        | DecisionCode::LeaseRevoked
        | DecisionCode::Forbidden
        | DecisionCode::Unknown => {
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
            profile: "acme".to_owned(),
            config_file: PathBuf::from("/cfg/latch.toml"),
            data_dir: PathBuf::from("/data"),
            agent_socket: runtime_dir.join("agent.sock"),
            browser_socket: runtime_dir.join("browser.sock"),
            admin_socket: runtime_dir.join("admin.sock"),
            ssh_agent_socket: runtime_dir.join("ssh-agent.sock"),
            vault_db: PathBuf::from("/data/vault.sqlite"),
            audit_log: PathBuf::from("/data/audit.jsonl"),
            audit_anchor: PathBuf::from("/data/audit.head"),
            sealed_master_key: PathBuf::from("/data/master-key.age"),
            se_identity_file: PathBuf::from("/data/se-identity.txt"),
            pending_keys_dir: PathBuf::from("/data/pending-keys"),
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
browser_socket = "/acme-cfg/browser.sock"
admin_socket = "/acme-cfg/admin.sock"
ssh_agent_socket = "/acme-cfg/ssh.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "/acme-cfg/vault.db"
audit_log_path = "/acme-cfg/audit.jsonl"
audit_head_path = "/acme-cfg/audit.head"
keys_dirs = ["/acme-cfg/keys"]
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
        let from_cfg = select_sockets(
            DEFAULT_PROFILE,
            unset(),
            unset(),
            &paths("/run"),
            Some(&cfg),
        );
        assert_eq!(from_cfg.agent_sock, PathBuf::from("/acme-cfg/agent.sock"));
        assert_eq!(from_cfg.admin_sock, PathBuf::from("/acme-cfg/admin.sock"));
        assert_eq!(from_cfg.explicit_admin_sock, None);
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

    fn parse_request_wait(args: &[&str]) -> Result<Option<u64>, Box<dyn std::error::Error>> {
        let Commands::Request { wait, .. } = Cli::try_parse_from(args)?.command else {
            return Err("expected `request` subcommand".into());
        };
        Ok(wait)
    }

    #[test]
    fn request_wait_flag_defaults_to_max_and_accepts_seconds() -> TestResult {
        let base = ["latch", "request", "demo.cap", "--why", "x"];
        assert_eq!(parse_request_wait(&base)?, None);
        assert_eq!(
            parse_request_wait(&[&base[..], &["--wait"]].concat())?,
            Some(300)
        );
        assert_eq!(
            parse_request_wait(&[&base[..], &["--wait=45"]].concat())?,
            Some(45)
        );
        assert_eq!(
            parse_request_wait(&["latch", "request", "--wait", "demo.cap", "--why", "x"])?,
            Some(300)
        );
        assert_eq!(
            parse_request_wait(&["latch", "request", "--wait=45", "demo.cap", "--why", "x"])?,
            Some(45)
        );
        assert_eq!(
            parse_request_wait(&["latch", "request", "demo.cap", "--wait", "--why", "x"])?,
            Some(300)
        );
        assert!(parse_request_wait(&[&base[..], &["--wait=-5"]].concat()).is_err());
        Ok(())
    }

    #[test]
    fn run_keeps_legacy_capability_form() -> TestResult {
        let cli = Cli::try_parse_from([
            "latch",
            "run",
            "demo.exec",
            "--lease",
            "tok",
            "--",
            "env",
            "-0",
        ])?;
        let Commands::Run {
            caps,
            capture,
            item,
            field,
            env,
            stdin,
            keep,
            wait,
            lease,
            cmd,
            ..
        } = cli.command
        else {
            return Err("expected `run` subcommand".into());
        };
        assert_eq!(caps, ["demo.exec"]);
        assert_eq!(lease.as_deref(), Some("tok"));
        assert_eq!(cmd, ["env", "-0"]);
        assert!(capture.is_none() && item.is_none() && field.is_none());
        assert!(env.is_empty() && !stdin && !keep && wait.is_none());
        Ok(())
    }

    fn parse_run(args: &[&str]) -> Result<Commands, clap::Error> {
        let argv = [&["latch", "run"], args, &["--", "tool", "--flag"]].concat();
        let matches = Cli::command().try_get_matches_from(argv)?;
        Ok(Cli::from_matches_validated(&matches)?.command)
    }

    #[test]
    fn run_static_capabilities_accept_stdin_only_for_one_cap() -> TestResult {
        let Commands::Run {
            caps, stdin, lease, ..
        } = parse_run(&["demo.exec", "--stdin", "--lease", "tok"])?
        else {
            return Err("expected `run` subcommand".into());
        };
        assert_eq!(caps, ["demo.exec"]);
        assert!(stdin);
        assert_eq!(lease.as_deref(), Some("tok"));

        let Commands::Run { caps, stdin, .. } = parse_run(&["a.exec", "b.exec"])? else {
            return Err("expected `run` subcommand".into());
        };
        assert_eq!(caps, ["a.exec", "b.exec"]);
        assert!(!stdin);

        use clap::error::ErrorKind;
        let err = parse_run(&["a.exec", "b.exec", "--stdin"])
            .err()
            .ok_or("--stdin with two capabilities must fail")?;
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        assert_eq!(err.exit_code(), i32::from(EXIT_USAGE));
        assert!(err.to_string().contains("exactly one capability"), "{err}");
        Ok(())
    }

    #[test]
    fn run_item_parses_delivery_field_wait_and_lease() -> TestResult {
        let Commands::Run {
            caps,
            capture,
            item,
            field,
            env,
            stdin,
            keep,
            wait,
            lease,
            cmd,
            ..
        } = parse_run(&[
            "--item",
            "item-1",
            "--env",
            "API_KEY",
            "--field",
            "field:api",
            "--wait=45",
            "--lease",
            "tok",
        ])?
        else {
            return Err("expected `run` subcommand".into());
        };
        assert!(caps.is_empty() && capture.is_none());
        assert_eq!(item.as_deref(), Some("item-1"));
        assert_eq!(field.as_deref(), Some("field:api"));
        assert_eq!(env, ["API_KEY"]);
        assert!(!stdin && !keep);
        assert_eq!(wait, Some(45));
        assert_eq!(lease.as_deref(), Some("tok"));
        assert_eq!(cmd, ["tool", "--flag"]);

        let Commands::Run {
            item,
            field,
            env,
            stdin,
            wait,
            ..
        } = parse_run(&["--item", "item-1", "--stdin", "--wait"])?
        else {
            return Err("expected `run` subcommand".into());
        };
        assert_eq!(item.as_deref(), Some("item-1"));
        assert!(field.is_none() && env.is_empty() && stdin);
        assert_eq!(wait, Some(300));

        use clap::error::ErrorKind;
        let kind = |args: &[&str]| parse_run(args).err().map(|e| e.kind());
        assert_eq!(
            kind(&["--item", "i"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(
            kind(&["--item", "i", "--env", "A", "--stdin"]),
            Some(ErrorKind::ArgumentConflict)
        );
        for flags in [
            &["--item", "i", "--capture", "c", "--stdin"][..],
            &["demo.exec", "--item", "i", "--stdin"],
            &["--item", "i", "--stdin", "--keep"],
        ] {
            assert_eq!(kind(flags), Some(ErrorKind::ArgumentConflict), "{flags:?}");
        }
        for flags in [
            &["demo.exec", "--field", "password"][..],
            &["--capture", "c", "--stdin", "--field", "password"],
        ] {
            assert_eq!(
                kind(flags),
                Some(ErrorKind::MissingRequiredArgument),
                "{flags:?}"
            );
        }
        assert_eq!(
            kind(&["--item", "i", "--stdin", "--wait", "45"]),
            Some(ErrorKind::ArgumentConflict)
        );
        Ok(())
    }

    #[test]
    fn run_capture_and_item_ignore_ambient_lease_token() -> TestResult {
        let lease_for = |args: &[&str]| -> Result<Option<String>, clap::Error> {
            let cmd = Cli::command().mut_subcommand("run", |run| {
                run.mut_arg("lease", |arg| arg.default_value("ambient"))
            });
            let argv = [&["latch", "run"], args, &["--", "tool"]].concat();
            let matches = cmd.try_get_matches_from(argv)?;
            let Commands::Run { lease, .. } = Cli::from_matches_validated(&matches)?.command else {
                return Ok(None);
            };
            Ok(lease)
        };
        assert_eq!(lease_for(&["demo.exec"])?.as_deref(), Some("ambient"));
        assert_eq!(lease_for(&["--item", "i", "--stdin"])?, None);
        assert_eq!(lease_for(&["--capture", "c", "--stdin"])?, None);
        assert_eq!(
            lease_for(&["--item", "i", "--stdin", "--lease", "explicit"])?.as_deref(),
            Some("explicit")
        );
        Ok(())
    }

    #[test]
    fn items_parses_query_and_refresh() -> TestResult {
        let Commands::Items { query, refresh } =
            Cli::try_parse_from(["latch", "items", "github", "--refresh"])?.command
        else {
            return Err("expected `items` subcommand".into());
        };
        assert_eq!(query.as_deref(), Some("github"));
        assert!(refresh);
        assert!(matches!(
            Cli::try_parse_from(["latch", "items"])?.command,
            Commands::Items {
                query: None,
                refresh: false
            }
        ));
        Ok(())
    }

    const DELETE_ITEM: &str = "0b09efa4-14bd-4d73-906c-7b37711e1667";

    fn parse_vault_delete(args: &[&str]) -> Result<VaultCommands, Box<dyn std::error::Error>> {
        let argv = [&["latch", "vault", "delete"], args].concat();
        let Commands::Vault { action } = Cli::try_parse_from(argv)?.command else {
            return Err("expected `vault` subcommand".into());
        };
        Ok(action)
    }

    #[test]
    fn vault_delete_parses_defaults_and_every_flag() -> TestResult {
        let VaultCommands::Delete {
            item_id,
            vault,
            permanent,
            retire_denied,
            dry_run,
            wait,
            request_id,
            approval_token,
        } = parse_vault_delete(&[DELETE_ITEM])?
        else {
            return Err("expected `vault delete`".into());
        };
        assert_eq!(item_id, DELETE_ITEM);
        assert_eq!(
            (vault, request_id, approval_token, wait),
            (None, None, None, None)
        );
        assert!(!permanent && !retire_denied && !dry_run);

        let VaultCommands::Delete {
            item_id,
            vault,
            permanent,
            retire_denied,
            dry_run,
            wait,
            request_id,
            approval_token,
        } = parse_vault_delete(&[
            DELETE_ITEM,
            "--vault",
            "bw",
            "--permanent",
            "--retire-denied",
            "--dry-run",
            "--wait=60",
            "--approval-token",
            "tok",
        ])?
        else {
            return Err("expected `vault delete`".into());
        };
        assert_eq!(item_id, DELETE_ITEM);
        assert_eq!(vault.as_deref(), Some("bw"));
        assert_eq!(request_id, None);
        assert_eq!(approval_token.as_deref(), Some("tok"));
        assert_eq!(wait, Some(60));
        assert!(permanent && retire_denied && dry_run);

        let VaultCommands::Delete {
            request_id,
            wait,
            approval_token,
            ..
        } = parse_vault_delete(&[DELETE_ITEM, "--request-id", "req-1", "--wait=30"])?
        else {
            return Err("expected `vault delete`".into());
        };
        assert_eq!(request_id.as_deref(), Some("req-1"));
        assert_eq!(wait, Some(30));
        assert_eq!(approval_token, None);
        assert!(
            parse_vault_delete(&[DELETE_ITEM, "--request-id", "r1", "--approval-token", "tok"])
                .is_err()
        );
        assert!(parse_vault_delete(&[DELETE_ITEM, "--request-id", "r1", "--dry-run"]).is_err());

        let VaultCommands::Delete { approval_token, .. } =
            parse_vault_delete(&[DELETE_ITEM, "--approval-token", "-b_hyphen_token"])?
        else {
            return Err("expected `vault delete`".into());
        };
        assert_eq!(approval_token.as_deref(), Some("-b_hyphen_token"));

        let VaultCommands::Delete { wait, .. } = parse_vault_delete(&[DELETE_ITEM, "--wait"])?
        else {
            return Err("expected `vault delete`".into());
        };
        assert_eq!(wait, Some(MAX_WAIT_SECS));
        assert!(parse_vault_delete(&["--wait", "60", DELETE_ITEM]).is_err());
        assert!(parse_vault_delete(&[]).is_err(), "ITEM_ID is required");
        assert!(parse_vault_delete(&[DELETE_ITEM, "--yes"]).is_err());
        Ok(())
    }

    #[test]
    fn items_delete_stays_a_search_query() -> TestResult {
        let Commands::Items { query, refresh } =
            Cli::try_parse_from(["latch", "items", "delete"])?.command
        else {
            return Err("expected `items` subcommand".into());
        };
        assert_eq!(query.as_deref(), Some("delete"));
        assert!(!refresh);
        Ok(())
    }

    fn delete_plan() -> VaultDeletePlan {
        VaultDeletePlan {
            item_id: DELETE_ITEM.to_owned(),
            vault_id: "default".to_owned(),
            name: "Prod\nDB\u{202e}".to_owned(),
            kind: VaultItemKind::Login,
            cipher_type: 1,
            folder_id: "folder-1".to_owned(),
            folder_name: Some("Ops\tKeys".to_owned()),
            revision_date: "2026-12-11T09:00:00Z".to_owned(),
            already_trashed: false,
            attachment_count: 2,
            has_oauth_overlay: true,
            permanent: false,
            denied_bindings: vec!["github.token".to_owned()],
            projected_item_count: 3,
            backup_min_items: 4,
            approval_cap_id: "latch.admin.vault_trash".to_owned(),
            approval_target: format!("TRASH {DELETE_ITEM} \"Prod DB\" login"),
            warnings: vec!["below backup.min_items".to_owned()],
        }
    }

    #[test]
    fn vault_delete_plan_and_receipt_lines_are_terminal_safe() {
        let plan = delete_plan();
        let lines = format_vault_delete_plan(&plan);
        for expected in [
            "action: trash",
            "name: Prod DB",
            &format!("item_id: {DELETE_ITEM}"),
            "kind: login",
            "folder: Ops Keys (folder-1)",
            "revision_date: 2026-12-11T09:00:00Z",
            "already_trashed: no",
            "attachments: 2",
            "oauth_overlay: yes",
            "denied_bindings: github.token",
            "projected_items: 3 (backup.min_items=4)",
            "approval_capability: latch.admin.vault_trash",
            "warning: below backup.min_items",
        ] {
            assert!(lines.iter().any(|l| l == expected), "{expected}: {lines:?}");
        }
        let purge = format_vault_delete_plan(&VaultDeletePlan {
            permanent: true,
            folder_name: None,
            ..plan
        });
        assert!(purge.iter().any(|l| l == "action: permanent delete"));
        assert!(purge.iter().any(|l| l == "folder: folder-1"));

        let result = VaultDeleteResult {
            item_id: DELETE_ITEM.to_owned(),
            vault_id: "default".to_owned(),
            name: "Prod\nDB".to_owned(),
            kind: VaultItemKind::SecureNote,
            folder_id: "folder-1".to_owned(),
            folder_name: Some("Ops".to_owned()),
            permanent: false,
            outcome: VaultDeleteOutcome::AlreadyDeletedRemotely,
            mutated: false,
            local_mirror_evicted: true,
            oauth_overlay_evicted: false,
            denied_bindings: Vec::new(),
            approving_key_id: Some("kid-1".to_owned()),
            warnings: Vec::new(),
        };
        let lines = format_vault_delete_result(&result);
        for expected in [
            "outcome: already_deleted_remotely",
            "name: Prod DB",
            "kind: secure_note",
            "folder: Ops (folder-1)",
            "remote_mutated: no",
            "local_mirror_evicted: yes",
            "oauth_overlay_evicted: no",
            "approving_key_id: kid-1",
        ] {
            assert!(lines.iter().any(|l| l == expected), "{expected}: {lines:?}");
        }
        for line in format_vault_delete_plan(&delete_plan())
            .iter()
            .chain(&lines)
        {
            assert!(!line.chars().any(char::is_control), "{line:?}");
            assert!(!line.contains('\u{202e}'), "{line:?}");
        }
    }

    #[test]
    fn vault_delete_approval_guidance_names_both_completions() {
        let rerun = vault_delete_rerun(DELETE_ITEM, Some("bw\n"), true, true);
        assert_eq!(
            rerun,
            format!("latch vault delete {DELETE_ITEM} --vault bw  --permanent --retire-denied")
        );
        let rendered = format_vault_delete_approval(
            Some("hardware approval required for `latch.admin.vault_purge`\n"),
            "r_1",
            &rerun,
        );
        assert!(
            rendered.starts_with("latch: needs_approval ("),
            "{rendered}"
        );
        assert!(rendered.contains("request_id=r_1"), "{rendered}");
        assert!(rendered.contains("latch.admin.vault_purge"), "{rendered}");
        assert!(rendered.contains("`latch approve r_1`"), "{rendered}");
        assert!(
            rendered.contains(&format!("`{rerun} --request-id r_1`")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("`{rerun} --wait`")),
            "{rendered}"
        );
        assert!(!rendered.contains('\n'), "{rendered}");
    }

    #[test]
    fn vault_item_line_is_value_free_and_terminal_safe() {
        let mut item = VaultItemListEntry {
            item_id: "9b2f6c1e-0d4a-4f7e-8a51-3c2d1e0f9a01".to_owned(),
            name: "GitHub\tbot\n\u{202e}".to_owned(),
            kind: VaultItemKind::Login,
            fields: vec!["username".to_owned(), "password".to_owned()],
            hosts: vec!["github.com".to_owned(), "api.github.com".to_owned()],
            approval_tier: ApprovalTier::SignedApproval,
            revision_date: Some("2026-12-12T08:00:00Z".to_owned()),
            vault_id: None,
        };
        assert_eq!(
            format_vault_item(&item),
            "9b2f6c1e-0d4a-4f7e-8a51-3c2d1e0f9a01\tGitHub bot \tkind=login\tfields=username,password\thosts=github.com,api.github.com\tapproval=signed_approval\trevision_date=2026-12-12T08:00:00Z"
        );
        item.kind = VaultItemKind::SecureNote;
        item.fields = vec!["field:api".to_owned()];
        item.hosts.clear();
        item.approval_tier = ApprovalTier::Auto;
        item.revision_date = None;
        assert_eq!(
            format_vault_item(&item),
            "9b2f6c1e-0d4a-4f7e-8a51-3c2d1e0f9a01\tGitHub bot \tkind=secure_note\tfields=field:api\thosts=-\tapproval=auto"
        );
        item.vault_id = Some(DEFAULT_VAULT_ID.to_owned());
        assert!(!format_vault_item(&item).contains("vault="));
        item.vault_id = Some("work\t\u{202e}".to_owned());
        assert_eq!(
            format_vault_item(&item),
            "9b2f6c1e-0d4a-4f7e-8a51-3c2d1e0f9a01\tGitHub bot \tkind=secure_note\tfields=field:api\thosts=-\tapproval=auto\tvault=work "
        );
    }

    #[test]
    fn run_capture_parses_delivery_keep_and_wait() -> TestResult {
        let parse = parse_run;
        let Commands::Run {
            caps,
            capture,
            env,
            stdin,
            keep,
            wait,
            cmd,
            ..
        } = parse(&[
            "--capture",
            "cap_1",
            "--env",
            "MY_TOKEN",
            "--keep",
            "--wait",
        ])?
        else {
            return Err("expected `run` subcommand".into());
        };
        assert!(caps.is_empty());
        assert_eq!(capture.as_deref(), Some("cap_1"));
        assert_eq!(env, ["MY_TOKEN"]);
        assert!(!stdin && keep);
        assert_eq!(wait, Some(300));
        assert_eq!(cmd, ["tool", "--flag"]);

        let Commands::Run {
            env,
            stdin,
            keep,
            wait,
            ..
        } = parse(&["--capture", "cap_1", "--stdin", "--wait=45"])?
        else {
            return Err("expected `run` subcommand".into());
        };
        assert!(env.is_empty() && stdin && !keep);
        assert_eq!(wait, Some(45));

        use clap::error::ErrorKind;
        let kind = |args: &[&str]| parse(args).err().map(|e| e.kind());
        assert_eq!(
            kind(&["--capture", "cap_1"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(
            kind(&["--capture", "cap_1", "--env", "A", "--stdin"]),
            Some(ErrorKind::ArgumentConflict)
        );
        assert_eq!(
            kind(&["demo.exec", "--capture", "cap_1", "--stdin"]),
            Some(ErrorKind::ArgumentConflict)
        );
        assert_eq!(kind(&[]), Some(ErrorKind::MissingRequiredArgument));
        assert_eq!(
            kind(&["demo.exec", "--keep"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(
            kind(&["demo.exec", "--env", "A"]),
            Some(ErrorKind::ValueValidation)
        );
        assert_eq!(
            kind(&["--capture", "cap_1", "--env", "A=latch://x/y"]),
            Some(ErrorKind::ValueValidation)
        );
        assert_eq!(kind(&["demo.exec", "--wait"]), None);
        let usage = parse(&["--capture", "cap_1"]).err().map(|e| e.exit_code());
        assert_eq!(usage, Some(i32::from(EXIT_USAGE)));
        Ok(())
    }

    #[test]
    fn run_grant_sources_parse_routes_env_refs_and_proxy() -> TestResult {
        let Commands::Run {
            caps,
            env,
            env_file,
            proxy,
            broker,
            routes,
            wait,
            ..
        } = parse_run(&[
            "--proxy",
            "anthropic.api",
            "--broker",
            "--route",
            "openai=https://api.openai.com/v1,bearer=latch://personal/OpenAI/key,env=OPENAI_API_KEY",
            "--env",
            "DB_PASSWORD=deadbolt://db/password",
            "--env",
            "MODE=literal value",
            "--env-file",
            ".env.tpl",
            "--wait=30",
        ])?
        else {
            return Err("expected `run` subcommand".into());
        };
        assert_eq!(caps, ["anthropic.api"]);
        assert!(proxy && broker);
        assert_eq!(routes.len(), 1);
        assert_eq!(
            env,
            ["DB_PASSWORD=deadbolt://db/password", "MODE=literal value"]
        );
        assert_eq!(env_file, [PathBuf::from(".env.tpl")]);
        assert_eq!(wait, Some(30));

        use clap::error::ErrorKind;
        let kind = |args: &[&str]| parse_run(args).err().map(|e| e.kind());
        assert_eq!(
            kind(&["--route", "a=https://x.example"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(
            kind(&["--broker"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(kind(&["--env", "TOKEN=latch://a/password"]), None);
        assert_eq!(kind(&["--env-file", "x.env"]), None);
        assert_eq!(
            kind(&["--proxy", "--env", "A=b"]),
            Some(ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(
            kind(&["--stdin", "--env", "A=b", "demo.exec"]),
            Some(ErrorKind::ArgumentConflict)
        );
        assert_eq!(
            kind(&["demo.exec", "--stdin", "--wait"]),
            Some(ErrorKind::ArgumentConflict)
        );
        Ok(())
    }

    #[test]
    fn env_file_then_env_bindings_split_refs_from_literals() -> TestResult {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join(".env.tpl");
        std::fs::write(
            &file,
            "# comment\nexport API_KEY=latch://personal/api/password\nMODE='$HOME and $(id)'\nOVERRIDE=from-file\n",
        )?;
        let bindings = env_bindings(
            &[
                "OVERRIDE=from-flag".to_owned(),
                "DB=deadbolt://db/field:pw".to_owned(),
            ],
            std::slice::from_ref(&file),
        )?;
        assert_eq!(
            bindings.refs,
            [
                latch_protocol::EnvRefSpec {
                    env_var: "API_KEY".into(),
                    secret_ref: "latch://personal/api/password".into(),
                },
                latch_protocol::EnvRefSpec {
                    env_var: "DB".into(),
                    secret_ref: "deadbolt://db/field:pw".into(),
                },
            ]
        );
        assert_eq!(
            bindings.literals,
            BTreeMap::from([
                ("MODE".to_owned(), "$HOME and $(id)".to_owned()),
                ("OVERRIDE".to_owned(), "from-flag".to_owned()),
            ])
        );
        assert!(env_bindings(&["1BAD=x".to_owned()], &[]).is_err());
        Ok(())
    }

    #[test]
    fn session_id_prefers_flag_then_listed_env_vars_then_parent_pid() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert_eq!(
            resolve_session_id(Some(" explicit ".into()), env(&[("SESSION_ID", "s")]), 7),
            "explicit"
        );
        assert_eq!(
            resolve_session_id(None, env(&[("SESSION_ID", " sess-1 ")]), 7),
            "sess-1"
        );
        assert_eq!(
            resolve_session_id(
                None,
                env(&[("UNLISTED_THREAD_ID", "ignored"), ("SESSION_ID", "s")]),
                7
            ),
            "s"
        );
        assert_eq!(
            resolve_session_id(
                None,
                env(&[
                    ("LATCH_SESSION_ENV_VARS", " AGENT_RUN , SESSION_ID"),
                    ("AGENT_RUN", " run-9 "),
                    ("SESSION_ID", "fallback"),
                ]),
                7
            ),
            "run-9"
        );
        assert_eq!(resolve_session_id(Some(" ".into()), env(&[]), 42), "cli-42");
    }

    #[test]
    fn browser_fill_exit_codes_follow_state_and_reason() {
        use BrowserFillState as S;
        for state in [
            S::Pending,
            S::Filled,
            S::Submitted,
            S::SignedIn,
            S::Needs2fa,
            S::Captcha,
        ] {
            assert_eq!(browser_fill_exit_code(state, None), EXIT_OK, "{state}");
        }
        assert_eq!(
            browser_fill_exit_code(S::Refused, Some("locked")),
            EXIT_LOCKED
        );
        assert_eq!(
            browser_fill_exit_code(S::Refused, Some("denied")),
            EXIT_DENIED
        );
        for reason in [Some("no_tab"), Some("expired"), None] {
            assert_eq!(browser_fill_exit_code(S::Refused, reason), EXIT_ERROR);
        }
    }

    #[test]
    fn lease_revoke_session_parses_and_rejects_retired_revoke_thread() -> TestResult {
        let cli = Cli::try_parse_from(["latch", "lease", "revoke-session", "sess-1"])?;
        let Commands::Lease {
            action: LeaseCommands::RevokeSession { session_id },
        } = cli.command
        else {
            return Err("expected `lease revoke-session`".into());
        };
        assert_eq!(session_id, "sess-1");
        assert!(
            Cli::try_parse_from(["latch", "lease", "revoke-thread", "sess-1"]).is_err(),
            "retired `revoke-thread` alias must be rejected"
        );
        assert!(
            Cli::try_parse_from([
                "latch",
                "profile",
                "create",
                "demo",
                "--approver-socket",
                "/tmp/e.sock"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "latch",
                "profile",
                "create",
                "demo",
                "--t3-elevation-socket",
                "/tmp/e.sock"
            ])
            .is_err(),
            "retired `--t3-elevation-socket` alias must be rejected"
        );
        Ok(())
    }

    #[test]
    fn capture_subcommands_parse_save_wait_and_flags() -> TestResult {
        let parse_save = |extra: &[&str]| -> Result<CaptureCommands, Box<dyn std::error::Error>> {
            let argv = [
                &["latch", "capture", "save", "cap_1", "--name", "GitHub PAT"],
                extra,
            ]
            .concat();
            let Commands::Capture { action } = Cli::try_parse_from(argv)?.command else {
                return Err("expected `capture` subcommand".into());
            };
            Ok(action)
        };
        let CaptureCommands::Save {
            capture_id,
            name,
            field,
            meta,
            drop,
            lease,
            wait,
        } = parse_save(&[])?
        else {
            return Err("expected `capture save`".into());
        };
        assert_eq!(
            (capture_id.as_str(), name.as_str()),
            ("cap_1", "GitHub PAT")
        );
        assert!(field.is_none() && meta.is_empty() && !drop && lease.is_none() && wait.is_none());

        let CaptureCommands::Save {
            field,
            meta,
            drop,
            lease,
            wait,
            ..
        } = parse_save(&[
            "--field",
            "client_secret",
            "--meta",
            "client_id=k12345CNTRL",
            "--meta",
            "env=prod",
            "--drop",
            "--lease",
            "tok",
            "--wait",
        ])?
        else {
            return Err("expected `capture save`".into());
        };
        assert_eq!(field.as_deref(), Some("client_secret"));
        assert_eq!(meta, ["client_id=k12345CNTRL", "env=prod"]);
        assert!(drop);
        assert_eq!(lease.as_deref(), Some("tok"));
        assert_eq!(wait, Some(300));
        let parsed_meta = parse_capture_meta(&meta, "client_secret")?;
        assert_eq!(parsed_meta.len(), 2);
        assert_eq!(parsed_meta[0].name, "client_id");
        assert_eq!(parsed_meta[0].value, "k12345CNTRL");
        assert_eq!(parsed_meta[1].name, "env");
        assert_eq!(parsed_meta[1].value, "prod");
        for bad in [
            vec!["no_equals".to_owned()],
            vec!["=value".to_owned()],
            vec!["client_id=".to_owned()],
            vec!["client_id=  ".to_owned()],
            vec!["client_id=a\nb".to_owned()],
            vec!["client_id=a\u{202e}b".to_owned()],
            vec!["client_id=k1".to_owned(), "client_id=k2".to_owned()],
            vec!["client_id=k1".to_owned(), " CLIENT_ID =k2".to_owned()],
            vec!["client_secret=k1".to_owned()],
            vec!["CLIENT_SECRET=k1".to_owned()],
        ] {
            let err = parse_capture_meta(&bad, "client_secret")
                .err()
                .ok_or("expected parse_capture_meta error")?;
            assert!(!err.contains("a\nb") && !err.contains("a\u{202e}b"));
        }
        assert!(parse_capture_meta(&["value=1".to_owned()], "value").is_err());
        let CaptureCommands::Save { wait, .. } = parse_save(&["--wait=12"])? else {
            return Err("expected `capture save`".into());
        };
        assert_eq!(wait, Some(12));
        assert!(parse_save(&["--wait=-1"]).is_err());
        assert!(Cli::try_parse_from(["latch", "capture", "save", "cap_1"]).is_err());

        assert!(matches!(
            Cli::try_parse_from(["latch", "capture", "list"])?.command,
            Commands::Capture {
                action: CaptureCommands::List
            }
        ));
        let Commands::Capture {
            action: CaptureCommands::Drop { capture_id },
        } = Cli::try_parse_from(["latch", "capture", "drop", "cap_9"])?.command
        else {
            return Err("expected `capture drop`".into());
        };
        assert_eq!(capture_id, "cap_9");
        Ok(())
    }

    #[test]
    fn capture_summary_line_is_value_free_and_terminal_safe() {
        let mut capture = CaptureSummary {
            capture_id: "cap_0123456789abcdef0123456789abcd".to_owned(),
            origin: "https://capture.example.com".to_owned(),
            label: Some("API\ttoken\n\u{202e}field".to_owned()),
            byte_len: 28,
            expires_at: 1_800_000_000,
            remaining_ttl_secs: 597,
            remaining_uses: 5,
        };
        assert_eq!(
            format_capture_summary(&capture),
            "cap_0123456789abcdef0123456789abcd\thttps://capture.example.com\tbytes=28\tttl=597s\tuses=5\tlabel=API token field"
        );
        capture.label = Some("\n\u{2066}".to_owned());
        assert_eq!(
            format_capture_summary(&capture),
            "cap_0123456789abcdef0123456789abcd\thttps://capture.example.com\tbytes=28\tttl=597s\tuses=5"
        );
        capture.label = None;
        assert!(!format_capture_summary(&capture).contains("label="));
    }

    #[test]
    fn doctor_shows_effective_tiers_or_load_error() -> TestResult {
        let cli = Cli::try_parse_from(["latch", "doctor", "--config", "/etc/latch.toml"])?;
        let Commands::Doctor { config } = cli.command else {
            return Err("expected `doctor` subcommand".into());
        };
        assert_eq!(config, Some(PathBuf::from("/etc/latch.toml")));
        assert!(matches!(
            Cli::try_parse_from(["latch", "doctor"])?.command,
            Commands::Doctor { config: None }
        ));

        let path = PathBuf::from("/acme-cfg/latch.toml");
        let defaults: DoctorTiers = Ok((path.clone(), acme_config()?));
        assert_eq!(
            format_doctor_tiers(&defaults),
            "config: /acme-cfg/latch.toml default_browser_fill_tier=signed_approval default_vault_exec_tier=signed_approval capture_exec_approval_tier=auto capture_save_approval_tier=auto generate_login_approval_tier=auto generate_alias_approval_tier=auto"
        );
        let mut cfg = acme_config()?;
        cfg.daemon.default_browser_fill_tier = ApprovalTier::Auto;
        cfg.daemon.default_vault_exec_tier = ApprovalTier::Deny;
        cfg.daemon.capture_exec_approval_tier = ApprovalTier::SignedApproval;
        cfg.daemon.capture_save_approval_tier = ApprovalTier::Deny;
        cfg.daemon.generate_login_approval_tier = ApprovalTier::SignedApproval;
        cfg.daemon.generate_alias_approval_tier = ApprovalTier::Deny;
        let custom: DoctorTiers = Ok((path, cfg));
        assert_eq!(
            format_doctor_tiers(&custom),
            "config: /acme-cfg/latch.toml default_browser_fill_tier=auto default_vault_exec_tier=deny capture_exec_approval_tier=signed_approval capture_save_approval_tier=deny generate_login_approval_tier=signed_approval generate_alias_approval_tier=deny"
        );
        assert_eq!(
            doctor_tiers_json(&custom),
            serde_json::json!({
                "path": "/acme-cfg/latch.toml",
                "default_browser_fill_tier": "auto",
                "default_vault_exec_tier": "deny",
                "capture_exec_approval_tier": "signed_approval",
                "capture_save_approval_tier": "deny",
                "generate_login_approval_tier": "signed_approval",
                "generate_alias_approval_tier": "deny",
            })
        );

        let dir = tempfile::tempdir()?;
        let bad = dir.path().join("latch.toml");
        std::fs::write(&bad, "[daemon]\ncapture_exec_approval_tier = \"signd\"\n")?;
        let err = load_doctor_tiers(Some(&bad), DEFAULT_PROFILE);
        let line = format_doctor_tiers(&err);
        assert!(
            line.starts_with("config: unavailable (cannot load `"),
            "{line}"
        );
        assert!(doctor_tiers_json(&err)["error"].is_string());
        Ok(())
    }

    #[test]
    fn logins_parses_repeated_fields_and_refresh() -> TestResult {
        let cli = Cli::try_parse_from([
            "latch",
            "logins",
            "https://dash.cloudflare.com",
            "--field",
            "password",
            "--field",
            "totp",
            "--refresh",
        ])?;
        let Commands::Logins {
            origin,
            fields,
            refresh,
        } = cli.command
        else {
            return Err("expected `logins` subcommand".into());
        };
        assert_eq!(origin, "https://dash.cloudflare.com");
        assert_eq!(fields, ["password", "totp"]);
        assert!(refresh);
        Ok(())
    }

    #[test]
    fn origin_login_line_is_value_free_and_marks_passkeys() {
        let mut item = OriginItemSummary {
            item_id: "9b2f6c1e-0d4a-4f7e-8a51-3c2d1e0f9a01".to_owned(),
            name: "Cloudflare\nops".to_owned(),
            origin: "https://dash.cloudflare.com".to_owned(),
            fields: vec!["username".to_owned(), "totp".to_owned()],
            has_passkey: true,
            requires_approval: false,
            match_kind: Some("parent".to_owned()),
            saved_host: Some("cloudflare.com".to_owned()),
            source: Some("static".to_owned()),
            revision_date: None,
            passkey_credential_ids: Vec::new(),
            vault_id: None,
            passkeys: Vec::new(),
        };
        assert_eq!(
            format_origin_login(&item),
            "9b2f6c1e-0d4a-4f7e-8a51-3c2d1e0f9a01\tCloudflare ops\tfields=username,totp,passkey\tmatch=parent\tsaved_host=cloudflare.com\tsource=static\tapproval=auto"
        );

        item.fields.clear();
        item.has_passkey = false;
        item.requires_approval = true;
        item.match_kind = None;
        item.saved_host = None;
        item.source = None;
        item.revision_date = Some("2026-12-12T08:00:00Z".to_owned());
        assert_eq!(
            format_origin_login(&item),
            "9b2f6c1e-0d4a-4f7e-8a51-3c2d1e0f9a01\tCloudflare ops\tfields=-\tmatch=-\tsaved_host=-\tsource=-\tapproval=signed_approval\trevision_date=2026-12-12T08:00:00Z"
        );

        item.vault_id = Some(DEFAULT_VAULT_ID.to_owned());
        assert!(!format_origin_login(&item).contains("vault="));
        item.vault_id = Some("work\n".to_owned());
        assert_eq!(
            format_origin_login(&item),
            "9b2f6c1e-0d4a-4f7e-8a51-3c2d1e0f9a01\tCloudflare ops\tfields=-\tmatch=-\tsaved_host=-\tsource=-\tapproval=signed_approval\trevision_date=2026-12-12T08:00:00Z\tvault=work "
        );
    }

    #[test]
    fn action_refusal_surfaces_sanitized_daemon_guidance() {
        let resp = AgentResponse {
            v: 1,
            id: "req-1".to_owned(),
            code: DecisionCode::NeedsApproval,
            request_id: Some("appr-1".to_owned()),
            message: Some("FIDO2 token requires PIN\nrun `latch approve appr-1`".to_owned()),
            payload: None,
        };
        let rendered = format_action_refusal_error(&resp, "appr-1", "rerun `latch run`");
        assert!(rendered.contains("latch: needs_approval"), "{rendered}");
        assert!(rendered.contains("FIDO2 token requires PIN"), "{rendered}");
        assert!(rendered.contains("latch approve appr-1"), "{rendered}");
        assert!(!rendered.contains('\n'), "{rendered}");
        assert!(rendered.contains("latch wait appr-1"), "{rendered}");
    }

    #[test]
    fn run_item_vault_rides_run_open() -> TestResult {
        let args = run_args(parse_run(&[
            "--vault", "work", "--item", "id-1", "--env", "TOKEN",
        ])?)?;
        let (request, _, _) = run_open_request(&args)?;
        let AgentRequest::RunOpen {
            item_id,
            vault_id,
            env_var,
            command,
            ..
        } = request
        else {
            return Err("expected a `run_open` request".into());
        };
        assert_eq!(item_id.as_deref(), Some("id-1"));
        assert_eq!(vault_id.as_deref(), Some("work"));
        assert_eq!(env_var.as_deref(), Some("TOKEN"));
        assert_eq!(command, ["tool", "--flag"]);

        let args = run_args(parse_run(&["--item", "id-1", "--stdin"])?)?;
        let (request, _, _) = run_open_request(&args)?;
        let AgentRequest::RunOpen { vault_id, .. } = request else {
            return Err("expected a `run_open` request".into());
        };
        assert!(vault_id.is_none());

        use clap::error::ErrorKind;
        let err = parse_run(&["demo.exec", "--vault", "work"])
            .err()
            .ok_or("--vault without --item must fail")?;
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
        Ok(())
    }

    #[test]
    fn browser_fill_vault_rides_browser_fill() -> TestResult {
        let base = [
            "latch",
            "browser",
            "fill",
            "--origin",
            "https://example.com",
            "--purpose",
            "sign in",
        ];
        let parse_fill = |extra: &[&str]| -> Result<AgentRequest, Box<dyn std::error::Error>> {
            let Commands::Browser { action } =
                Cli::try_parse_from([&base[..], extra].concat())?.command
            else {
                return Err("expected `browser` subcommand".into());
            };
            Ok(browser_fill_request(action))
        };
        assert_eq!(
            parse_fill(&["--vault", "work", "--item", "id-1", "--wait=900"])?,
            AgentRequest::BrowserFill {
                origin: "https://example.com".to_owned(),
                item: Some("id-1".to_owned()),
                match_query: None,
                purpose: "sign in".to_owned(),
                wait_timeout_secs: Some(MAX_WAIT_SECS),
                vault_id: Some("work".to_owned()),
            }
        );
        let AgentRequest::BrowserFill { vault_id, .. } = parse_fill(&["--item", "id-1"])? else {
            return Err("expected a `browser_fill` request".into());
        };
        assert!(vault_id.is_none());
        assert!(parse_fill(&["--vault", "work"]).is_err());
        Ok(())
    }

    fn parse_generate(args: &[&str]) -> Result<generate::GenerateCommand, clap::Error> {
        let argv = [&["latch", "generate"][..], args].concat();
        let Commands::Generate { command } = Cli::try_parse_from(argv)?.command else {
            return Err(Cli::command().error(
                clap::error::ErrorKind::InvalidSubcommand,
                "expected `generate`",
            ));
        };
        Ok(command)
    }

    fn generate_request(args: &[&str]) -> Result<AgentRequest, Box<dyn std::error::Error>> {
        Ok(match parse_generate(args)? {
            generate::GenerateCommand::Login(a) => a.request(),
            generate::GenerateCommand::Secret(a) => a.request(),
            generate::GenerateCommand::Alias(a) => a.request(),
            generate::GenerateCommand::Providers => AgentRequest::ListGenerateProviders,
            generate::GenerateCommand::OnboardDdg { .. } => {
                return Err("expected agent request".into());
            }
        })
    }

    #[test]
    fn cli_parses_without_clap_debug_asserts() {
        Cli::command().debug_assert();
    }

    #[test]
    fn onboard_ddg_accepts_only_stdin_for_otp() -> TestResult {
        let base = ["onboard-ddg", "--user", "test_user@duck.com"];
        assert!(matches!(
            parse_generate(&base)?,
            generate::GenerateCommand::OnboardDdg {
                otp_stdin: false,
                name: None,
                field: None,
                ..
            }
        ));
        let command = parse_generate(
            &[
                &base[..],
                &["--otp-stdin", "--name", "DDG", "--field", "api_key"],
            ]
            .concat(),
        )?;
        assert!(matches!(command, generate::GenerateCommand::OnboardDdg {
            user, otp_stdin: true, name: Some(name), field: Some(field)
        } if user == "test_user@duck.com" && name == "DDG" && field == "api_key"));
        assert!(parse_generate(&["onboard-ddg"]).is_err());
        assert!(parse_generate(&[&base[..], &["--otp", "synthetic"]].concat()).is_err());
        assert!(parse_generate(&[&base[..], &["--otp=synthetic"]].concat()).is_err());
        Ok(())
    }

    #[test]
    fn generate_login_wait_never_swallows_origin() -> TestResult {
        for (argv, wait) in [
            (
                &["login", "--wait", "https://new.example", "--name", "N"][..],
                Some(300),
            ),
            (
                &["login", "--wait=12", "https://new.example", "--name", "N"][..],
                Some(12),
            ),
            (
                &["login", "--wait=9999", "https://new.example", "--name", "N"][..],
                Some(300),
            ),
            (
                &["login", "https://new.example", "--name", "N", "--wait"][..],
                Some(300),
            ),
            (&["login", "https://new.example", "--name", "N"][..], None),
        ] {
            let AgentRequest::GenerateLogin {
                origin,
                wait_timeout_secs,
                lease_token,
                ..
            } = generate_request(argv)?
            else {
                return Err("expected generate_login".into());
            };
            assert_eq!(origin, "https://new.example", "{argv:?}");
            assert_eq!(wait_timeout_secs, wait, "{argv:?}");
            assert_eq!(lease_token, None);
        }
        assert!(
            parse_generate(&[
                "login",
                "--wait",
                "30",
                "https://new.example",
                "--name",
                "N"
            ])
            .is_err()
        );
        let AgentRequest::GenerateAlias {
            wait_timeout_secs,
            lease_token,
            ..
        } = generate_request(&["alias", "--wait", "--lease", "tok"])?
        else {
            return Err("expected generate_alias".into());
        };
        assert_eq!(
            (wait_timeout_secs, lease_token.as_deref()),
            (Some(300), Some("tok"))
        );
        Ok(())
    }

    #[test]
    fn generate_login_maps_identity_and_password_flags() -> TestResult {
        let req = generate_request(&[
            "login",
            "https://new.example",
            "--name",
            "NewSite",
            "--username-words",
            "--username-words-count",
            "3",
            "--username-digits",
            "2",
            "--username-separator",
            "_",
            "--username-max-len",
            "24",
            "--email-provider",
            "local-catchall",
            "--login-with",
            "email",
            "--passphrase",
            "--words",
            "9",
            "--separator",
            ".",
            "--capitalize",
            "random",
            "--include-number",
            "--capture",
            "--resume",
            "gen_1",
            "--lease",
            "tok",
        ])?;
        assert_eq!(
            req,
            AgentRequest::GenerateLogin {
                origin: "https://new.example".to_owned(),
                name: "NewSite".to_owned(),
                username: Some(latch_protocol::UsernameSpec::Words {
                    words: Some(3),
                    digits: Some(2),
                    separator: Some("_".to_owned()),
                    max_len: Some(24),
                }),
                email: Some(latch_protocol::EmailSpec::Provider {
                    provider: Some("local-catchall".to_owned()),
                }),
                login_with: latch_protocol::LoginIdentifierSlot::Email,
                password: Some(latch_protocol::PasswordSpec::Passphrase(
                    latch_protocol::PassphraseSpec {
                        words: Some(9),
                        separator: Some(".".to_owned()),
                        capitalize: Some(latch_protocol::PassphraseCapitalize::Random),
                        include_number: Some(true),
                    }
                )),
                capture: true,
                resume: Some("gen_1".to_owned()),
                wait_timeout_secs: None,
                lease_token: Some("tok".to_owned()),
            }
        );
        let AgentRequest::GenerateLogin {
            username,
            email,
            login_with,
            password,
            capture,
            ..
        } = generate_request(&["login", "https://a.example", "--name", "A"])?
        else {
            return Err("expected generate_login".into());
        };
        assert_eq!(
            (username, email, password, capture),
            (None, None, None, false)
        );
        assert_eq!(login_with, latch_protocol::LoginIdentifierSlot::Username);
        let AgentRequest::GenerateLogin {
            username,
            email,
            password,
            ..
        } = generate_request(&[
            "login",
            "https://a.example",
            "--name",
            "A",
            "--username-handle",
            "--handle-length",
            "10",
            "--email-alias",
            "--length",
            "32",
            "--no-symbols",
            "--avoid-ambiguous",
            "--exclude",
            "xyz",
            "--min-digits",
            "3",
        ])?
        else {
            return Err("expected generate_login".into());
        };
        assert_eq!(
            username,
            Some(latch_protocol::UsernameSpec::Handle { length: Some(10) })
        );
        assert_eq!(
            email,
            Some(latch_protocol::EmailSpec::Provider { provider: None })
        );
        assert_eq!(
            password,
            Some(latch_protocol::PasswordSpec::Random(
                latch_protocol::RandomPasswordSpec {
                    length: Some(32),
                    symbols: Some(false),
                    avoid_ambiguous: Some(true),
                    exclude: Some("xyz".to_owned()),
                    min_digits: Some(3),
                    ..Default::default()
                }
            ))
        );
        let AgentRequest::GenerateLogin {
            username, password, ..
        } = generate_request(&[
            "login",
            "https://a.example",
            "--name",
            "A",
            "--username",
            "me",
            "--preset",
            "legacy16",
        ])?
        else {
            return Err("expected generate_login".into());
        };
        assert_eq!(
            username,
            Some(latch_protocol::UsernameSpec::Literal {
                value: "me".to_owned()
            })
        );
        assert_eq!(
            password,
            Some(latch_protocol::PasswordSpec::Preset {
                preset: latch_protocol::PasswordPreset::Legacy16
            })
        );
        Ok(())
    }

    #[test]
    fn generate_secret_maps_modes_and_defaults() -> TestResult {
        let spec = |args: &[&str]| -> Result<Option<latch_protocol::SecretSpec>, Box<dyn std::error::Error>> {
            let AgentRequest::GenerateSecret {
                spec,
                wait_timeout_secs: None,
                lease_token: None,
                ..
            } = generate_request(&[&["secret"][..], args].concat())?
            else {
                return Err("expected generate_secret without wait or lease".into());
            };
            Ok(spec)
        };
        assert_eq!(spec(&[])?, None);
        assert_eq!(
            spec(&["--bytes", "32"])?,
            Some(latch_protocol::SecretSpec::Bytes {
                bytes: Some(32),
                encoding: latch_protocol::ByteEncoding::Base64url
            })
        );
        assert_eq!(
            spec(&["--encoding", "hex"])?,
            Some(latch_protocol::SecretSpec::Bytes {
                bytes: None,
                encoding: latch_protocol::ByteEncoding::Hex
            })
        );
        assert_eq!(
            spec(&["--preset", "token"])?,
            Some(latch_protocol::SecretSpec::Preset {
                preset: latch_protocol::SecretPreset::Token
            })
        );
        assert_eq!(
            spec(&["--length", "40", "--symbols", "!-"])?,
            Some(latch_protocol::SecretSpec::Random(
                latch_protocol::RandomPasswordSpec {
                    length: Some(40),
                    symbols: Some(true),
                    symbol_set: Some("!-".to_owned()),
                    ..Default::default()
                }
            ))
        );
        assert_eq!(
            spec(&["--passphrase"])?,
            Some(latch_protocol::SecretSpec::Passphrase(Default::default()))
        );
        let AgentRequest::GenerateSecret { label, origin, .. } =
            generate_request(&["secret", "--label", "api", "--origin", "https://a.example"])?
        else {
            return Err("expected generate_secret".into());
        };
        assert_eq!(label.as_deref(), Some("api"));
        assert_eq!(origin.as_deref(), Some("https://a.example"));
        Ok(())
    }

    #[test]
    fn generate_rejects_conflicting_or_orphaned_flags() {
        let login = |extra: &[&str]| {
            parse_generate(&[&["login", "https://a.example", "--name", "A"][..], extra].concat())
        };
        for extra in [
            &["--passphrase", "--length", "20"][..],
            &["--preset", "strong", "--length", "20"],
            &["--preset", "strong", "--passphrase"],
            &["--preset", "token"],
            &["--words", "8"],
            &["--include-number"],
            &["--no-symbols", "--symbols", "!"],
            &["--username", "me", "--username-words"],
            &["--username-handle", "--username-words"],
            &["--username-digits", "3"],
            &["--handle-length", "8"],
            &["--email", "a@b.example", "--email-alias"],
            &["--email-provider", "duck", "--email-alias"],
            &["--login-with", "phone"],
            &["--bytes", "32"],
        ] {
            assert!(login(extra).is_err(), "login accepted {extra:?}");
        }
        let err = login(&["--passphrase", "--length", "20"]).err();
        assert_eq!(
            err.map(|e| e.kind()),
            Some(clap::error::ErrorKind::ArgumentConflict)
        );
        for argv in [
            &["secret", "--bytes", "32", "--length", "20"][..],
            &["secret", "--encoding", "hex", "--passphrase"],
            &["secret", "--preset", "token", "--bytes", "32"],
            &["secret", "--preset", "alnum", "--no-digits"],
            &["secret", "--passphrase", "--min-digits", "2"],
            &["secret", "--wait"],
            &["secret", "--lease", "tok"],
            &["secret", "--encoding", "base32"],
            &["login", "--name", "A"],
            &["login", "https://a.example"],
            &["providers", "--wait"],
        ] {
            assert!(parse_generate(argv).is_err(), "accepted {argv:?}");
        }
    }

    #[test]
    fn fleet_cli_subcommands_parse_and_accept_hyphen_approval_token()
    -> Result<(), Box<dyn std::error::Error>> {
        let parse = |args: &[&str]| -> Result<fleet::FleetCommands, clap::Error> {
            let matches = Cli::command().try_get_matches_from(args)?;
            let cli = Cli::from_matches_validated(&matches)?;
            let Commands::Fleet { action } = cli.command else {
                return Err(
                    Cli::command().error(clap::error::ErrorKind::InvalidSubcommand, "fleet")
                );
            };
            Ok(action)
        };

        assert!(matches!(
            parse(&["latch", "fleet", "target-spec"])?,
            fleet::FleetCommands::TargetSpec
        ));
        assert!(matches!(
            parse(&["latch", "fleet", "prepare-receive", "--ttl-secs", "90"])?,
            fleet::FleetCommands::PrepareReceive { ttl_secs: Some(90) }
        ));
        assert!(matches!(
            parse(&["latch", "fleet", "receive", "--receive-id", "rcv_default"])?,
            fleet::FleetCommands::Receive {
                receive_id,
                prune: false,
                no_prune: false,
            } if receive_id == "rcv_default"
        ));
        assert!(matches!(
            parse(&[
                "latch",
                "fleet",
                "receive",
                "--receive-id",
                "rcv_prune",
                "--prune"
            ])?,
            fleet::FleetCommands::Receive {
                receive_id,
                prune: true,
                no_prune: false,
            } if receive_id == "rcv_prune"
        ));
        assert!(matches!(
            parse(&[
                "latch",
                "fleet",
                "receive",
                "--receive-id",
                "rcv_abc",
                "--no-prune"
            ])?,
            fleet::FleetCommands::Receive {
                receive_id,
                prune: false,
                no_prune: true,
            } if receive_id == "rcv_abc"
        ));
        assert!(
            parse(&[
                "latch",
                "fleet",
                "receive",
                "--receive-id",
                "rcv_bad",
                "--prune",
                "--no-prune"
            ])
            .is_err()
        );

        let prop = parse(&[
            "latch",
            "fleet",
            "propagate",
            "worker-01",
            "--ssh-host",
            "ops@worker-01.lan",
            "--cap",
            "github.read",
            "--cap",
            "stripe.read",
            "--remote-profile",
            "worker",
            "--remote-admin-socket",
            "/run/latch/admin.sock",
            "--remote-latch-bin",
            "/usr/local/bin/latch",
            "--no-prune",
            "--allow-shared-items",
            "--dry-run",
            "--wait",
            "60",
            "--request-id",
            "r_123",
            "--approval-token",
            "-hyphen-leading-b64url-token",
        ])?;
        let fleet::FleetCommands::Propagate {
            target,
            ssh_host,
            caps,
            remote_profile,
            remote_admin_socket,
            remote_latch_bin,
            no_prune,
            allow_shared_items,
            dry_run,
            wait,
            request_id,
            approval_token,
            ..
        } = prop
        else {
            return Err("expected fleet propagate".into());
        };
        assert_eq!(target, "worker-01");
        assert_eq!(ssh_host.as_deref(), Some("ops@worker-01.lan"));
        assert_eq!(caps, vec!["github.read", "stripe.read"]);
        assert_eq!(remote_profile.as_deref(), Some("worker"));
        assert_eq!(
            remote_admin_socket.as_deref(),
            Some("/run/latch/admin.sock")
        );
        assert_eq!(remote_latch_bin.as_deref(), Some("/usr/local/bin/latch"));
        assert!(no_prune);
        assert!(allow_shared_items);
        assert!(dry_run);
        assert_eq!(wait, Some(60));
        assert_eq!(request_id.as_deref(), Some("r_123"));
        assert_eq!(
            approval_token.as_deref(),
            Some("-hyphen-leading-b64url-token")
        );
        Ok(())
    }
}
