#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    latch_helpers::browser_host::run_cli_main()
}
