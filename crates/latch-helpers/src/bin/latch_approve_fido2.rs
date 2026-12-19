#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    latch_helpers::fido2::run_cli_main()
}
