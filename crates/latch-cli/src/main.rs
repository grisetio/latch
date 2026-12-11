//! `latch` CLI — synchronous agent and admin interface to `latchd`.

mod client;
mod mcp;
mod run;

use clap::{Parser, Subcommand};
use client::{default_runtime_dir, send_admin_request, send_agent_request};
use latch_policy::AuditLedger;
use latch_protocol::{
    AdminRequest, AgentRequest, AgentResponse, AgentResponsePayload, BackupMaterial,
    BitwardenSyncCredentials, CapId, CapVerb, DecisionCode, UnlockMaterial, format_latch_error,
};
use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const EXIT_OK: u8 = 0;
const EXIT_ERROR: u8 = 1;
const EXIT_LOCKED: u8 = 3;
const EXIT_DENIED: u8 = 4;

#[derive(Parser, Debug)]
#[command(name = "latch", version, about = "Agentic secret broker CLI")]
struct Cli {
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
}

#[derive(Subcommand, Debug)]
enum LeaseCommands {
    List,
    Revoke { lease_id: String },
    RevokeThread { thread_id: String },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let rt_dir = default_runtime_dir();
    let agent_sock = cli
        .agent_socket
        .unwrap_or_else(|| rt_dir.join("agent.sock"));
    let admin_sock = cli
        .admin_socket
        .unwrap_or_else(|| rt_dir.join("admin.sock"));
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

    let code = dispatch(cli.command, &agent_sock, &admin_sock, &session_id, cli.json);
    ExitCode::from(code)
}

fn dispatch(
    cmd: Commands,
    agent_sock: &Path,
    admin_sock: &Path,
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
                } => {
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
                            match latch_platform::read_secret_line("Bitwarden master password: ") {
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
                            match latch_platform::read_secret_line("Bitwarden API client secret: ")
                            {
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
                    AdminRequest::Sync { credentials }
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
            };
            let resp = match send_admin_request(admin_sock, req) {
                Ok(r) => r,
                Err(e) => return fail_broker_down(&e.to_string()),
            };
            if json_mode {
                print_json(&resp);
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
