#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    latch_helpers::git::run_cli_main()
}
