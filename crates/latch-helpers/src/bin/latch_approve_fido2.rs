//! `latch-approve-fido2` — standalone FIDO2/CTAP2 local hardware approver speaking
//! Latch's `latch-approval-v1` NDJSON stdio protocol.

use std::process::ExitCode;

fn main() -> ExitCode {
    latch_helpers::fido2::run_cli_main()
}
