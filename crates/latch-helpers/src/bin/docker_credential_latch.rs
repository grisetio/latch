//! `docker-credential-latch` — standard Docker/OCI credential helper speaking `agent.sock`.

use std::process::ExitCode;

fn main() -> ExitCode {
    latch_helpers::docker::run_cli_main()
}
