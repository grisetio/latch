//! `git-credential-latch` — standard Git credential helper speaking `agent.sock`.

use std::process::ExitCode;

fn main() -> ExitCode {
    latch_helpers::git::run_cli_main()
}
