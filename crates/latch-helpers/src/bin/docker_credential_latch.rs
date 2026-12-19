#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    latch_helpers::docker::run_cli_main()
}
