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
    // Require groups because clap waives a direct requirement if the
    // requested flag conflicts with an already-selected mode.
    group(ArgGroup::new("offline").arg("vectors")),
    group(ArgGroup::new("generate").arg("generate_schemas")),
    group(ArgGroup::new("agent").arg("target_agent")),
    group(ArgGroup::new("approver").arg("target_approver")),
    group(ArgGroup::new("vault").arg("target_vault_exec")),
)]
struct Cli {
    #[arg(long)]
    vectors: bool,
    #[arg(long, requires = "offline", default_value = "spec/v1/vectors")]
    vectors_dir: PathBuf,
    #[arg(long, requires = "offline", default_value = "schemas/v1")]
    schemas_dir: PathBuf,
    #[arg(long, requires = "out")]
    generate_schemas: bool,
    #[arg(long, requires = "generate", value_name = "DIR")]
    out: Option<PathBuf>,
    #[arg(long, value_name = "SOCK")]
    target_agent: Option<PathBuf>,
    #[arg(long, requires = "agent", default_value = "conformance")]
    session_id: String,
    /// Require this capability in the catalog without requesting a lease.
    #[arg(long, requires = "agent", value_parser = parse_cap)]
    test_cap: Option<CapId>,
    #[arg(long, value_name = "SOCK")]
    target_browser: Option<PathBuf>,
    #[arg(long, requires = "keys_dir", value_name = "CMD")]
    target_approver: Option<PathBuf>,
    #[arg(long, requires = "approver", value_name = "DIR")]
    keys_dir: Option<PathBuf>,
    #[arg(long, requires = "approver", value_parser = clap::value_parser!(i64).range(0..))]
    now: Option<i64>,
    #[arg(long, value_name = "CMD")]
    target_vault_exec: Option<PathBuf>,
    /// Resolve only this explicitly selected test item.
    #[arg(long, requires = "vault")]
    item: Option<String>,
    #[arg(long, requires = "vault", default_value = "password")]
    field: String,
    #[arg(long, requires = "vault")]
    missing_item: Option<String>,
    #[arg(long, requires = "exec", allow_hyphen_values = true)]
    arg: Vec<String>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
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
