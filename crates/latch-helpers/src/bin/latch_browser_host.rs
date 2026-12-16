//! `latch-browser-host` — Native Messaging host bridging Chromium/Firefox extensions onto
//! `latchd`'s full-duplex `browser.sock`.

use std::process::ExitCode;

fn main() -> ExitCode {
    latch_helpers::browser_host::run_cli_main()
}
