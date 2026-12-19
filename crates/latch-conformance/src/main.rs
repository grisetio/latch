#![forbid(unsafe_code)]

use clap::{ArgGroup, Parser, ValueEnum};
use latch_conformance::{
    Result, schema_gen,
    targets::{self, Helper},
    vectors,
};
use latch_protocol::CapId;
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Parser)]
#[command(
    version, about,
    group(ArgGroup::new("mode").required(true).args([
        "vectors", "generate_schemas", "target_agent", "target_browser",
        "target_approver", "target_vault_exec",
    ])),
    group(ArgGroup::new("exec").args(["target_approver", "target_vault_exec"])),
    group(ArgGroup::new("offline").arg("vectors")),
    group(ArgGroup::new("generate").arg("generate_schemas")),
    group(ArgGroup::new("agent").arg("target_agent")),
    group(ArgGroup::new("approver").arg("target_approver")),
    group(ArgGroup::new("vault").arg("target_vault_exec")),
)]
struct Cli {
    #[arg(long, help = "Check the offline test vectors and schemas")]
    vectors: bool,
    #[arg(
        long,
        requires = "offline",
        default_value = "spec/v1/vectors",
        help = "Test vector directory for `--vectors`"
    )]
    vectors_dir: PathBuf,
    #[arg(
        long,
        requires = "offline",
        default_value = "schemas/v1",
        help = "JSON Schema directory for `--vectors`"
    )]
    schemas_dir: PathBuf,
    #[arg(
        long,
        requires = "out",
        help = "Write the v1 wire JSON Schemas into `--out`"
    )]
    generate_schemas: bool,
    #[arg(
        long,
        requires = "generate",
        value_name = "DIR",
        help = "Output directory for `--generate-schemas`"
    )]
    out: Option<PathBuf>,
    #[arg(long, value_name = "SOCK", help = "Check a broker's `agent-v1` socket")]
    target_agent: Option<PathBuf>,
    #[arg(
        long,
        requires = "agent",
        default_value = "conformance",
        help = "Session ID for `--target-agent` requests"
    )]
    session_id: String,
    #[arg(
        long,
        requires = "agent",
        value_parser = parse_cap,
        help = "Require this capability in the catalog without requesting a lease",
    )]
    test_cap: Option<CapId>,
    #[arg(
        long,
        value_name = "SOCK",
        help = "Check a browser adapter `browser-v1` socket"
    )]
    target_browser: Option<PathBuf>,
    #[arg(
        long,
        requires = "keys_dir",
        value_name = "CMD",
        help = "Check an `approval-v1` hardware approver command"
    )]
    target_approver: Option<PathBuf>,
    #[arg(
        long,
        requires = "approver",
        value_name = "DIR",
        help = "Enrolled approval key directory for `--target-approver`"
    )]
    keys_dir: Option<PathBuf>,
    #[arg(
        long,
        requires = "approver",
        value_parser = clap::value_parser!(i64).range(0..),
        help = "Unix time for `--target-approver` payloads (default: the current time)",
    )]
    now: Option<i64>,
    #[arg(
        long,
        value_name = "CMD",
        help = "Check a `vault-exec-v1` provider command"
    )]
    target_vault_exec: Option<PathBuf>,
    #[arg(
        long,
        requires = "vault",
        help = "Resolve only this explicitly selected test item"
    )]
    item: Option<String>,
    #[arg(
        long,
        requires = "vault",
        default_value = "password",
        help = "Field to resolve for `--item`"
    )]
    field: String,
    #[arg(
        long,
        requires = "vault",
        help = "Item ID that must resolve as `not_found`"
    )]
    missing_item: Option<String>,
    #[arg(
        long,
        requires = "exec",
        allow_hyphen_values = true,
        help = "Argument for the `--target-approver` or `--target-vault-exec` command; repeatable"
    )]
    arg: Vec<String>,
    #[arg(long, value_enum, default_value_t = Format::Text, help = "Report format")]
    format: Format,
    #[arg(
        long,
        default_value_t = 10,
        value_parser = clap::value_parser!(u64).range(1..),
        help = "Deadline in seconds for the whole selected probe",
    )]
    timeout_secs: u64,
}

fn parse_cap(s: &str) -> std::result::Result<CapId, String> {
    CapId::new(s).map_err(|e| e.to_string())
}

impl Cli {
    async fn run(&self) -> Result<&'static str> {
        if self.vectors {
            vectors::run(&self.vectors_dir, &self.schemas_dir)?;
            return Ok("vectors");
        }
        if let Some(dir) = &self.out {
            schema_gen::generate(dir)?;
            return Ok("schemas");
        }
        let args = &self.arg;
        let probe = async {
            if let Some(sock) = &self.target_agent {
                targets::agent::probe(sock, &self.session_id, self.test_cap.as_ref()).await?;
                Ok("agent")
            } else if let Some(sock) = &self.target_browser {
                targets::browser::probe(sock).await?;
                Ok("browser")
            } else if let (Some(program), Some(keys)) = (&self.target_approver, &self.keys_dir) {
                targets::approver::probe(Helper { program, args }, keys, self.now).await?;
                Ok("approver")
            } else if let Some(program) = &self.target_vault_exec {
                targets::vault_exec::probe(
                    Helper { program, args },
                    self.item.as_deref(),
                    &self.field,
                    self.missing_item.as_deref(),
                )
                .await?;
                Ok("vault-exec")
            } else {
                Err("missing target".into())
            }
        };
        tokio::time::timeout(Duration::from_secs(self.timeout_secs), probe)
            .await
            .map_err(|_| "probe timed out")?
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = Cli::parse();
    let result = args.run().await;
    match (&result, args.format) {
        (Ok(target), Format::Text) => println!("PASS {target}"),
        (Err(error), Format::Text) => eprintln!("FAIL {error}"),
        (Ok(target), Format::Json) => println!("{}", json!({"ok":true,"target":target})),
        (Err(error), Format::Json) => println!("{}", json!({"ok":false,"error":error.to_string()})),
    }
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
