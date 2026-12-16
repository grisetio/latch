//! `latchd` binary entrypoint.

use clap::Parser;
use latch_daemon::{DaemonConfig, LatchDaemon};
use latch_platform::{AgeSeUnsealer, HardeningOptions, KeyUnsealer, harden_process};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(name = "latchd", version, about = "latch agentic secret broker daemon")]
struct Args {
    /// Path to declarative `latch.toml` configuration file.
    #[arg(short, long, env = "LATCH_CONFIG")]
    config: PathBuf,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let cfg = match DaemonConfig::load_from_path(&args.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("latchd: configuration error: {e}");
            return ExitCode::from(2);
        }
    };

    // Harden process BEFORE initializing the multi-threaded Tokio runtime.
    if let Err(e) = harden_process(&HardeningOptions {
        allow_debugger_attach: cfg.daemon.allow_debugger_attach,
        skip_env_scrub: false,
        extra_env_vars_to_scrub: Vec::new(),
    }) {
        eprintln!("latchd: process hardening failed: {e}");
        return ExitCode::from(1);
    }

    let unsealer: Option<Arc<dyn KeyUnsealer>> = match (
        &cfg.daemon.age_se_identity_path,
        &cfg.daemon.sealed_master_key_path,
    ) {
        (Some(id_path), Some(sealed_path)) => {
            let mut u = AgeSeUnsealer::new(id_path, sealed_path);
            if let Some(age_bin) = &cfg.daemon.age_bin {
                u.age_bin = age_bin.clone();
            }
            Some(Arc::new(u))
        }
        _ => None,
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("latchd: failed to build tokio runtime: {e}");
            return ExitCode::from(1);
        }
    };

    rt.block_on(async move {
        #[cfg(unix)]
        let terminate = {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = match signal(SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(e) => {
                    eprintln!("latchd: cannot listen for SIGTERM: {e}");
                    return ExitCode::FAILURE;
                }
            };
            async move { sigterm.recv().await }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        let handle = match LatchDaemon::start(cfg, Some(args.config), unsealer, Vec::new()).await {
            Ok(h) => h,
            Err(e) => {
                eprintln!("latchd: startup failed: {e}");
                return ExitCode::from(1);
            }
        };

        eprintln!(
            "latchd: listening (reverse={:?}, forward={:?}, agent={})",
            handle.reverse_proxy_addr(),
            handle.forward_proxy_addr(),
            handle.agent_socket_path().display()
        );

        let shutdown_notify = Arc::clone(&handle.state().shutdown_notify);
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate => {}
            _ = shutdown_notify.notified() => {}
        }
        handle.shutdown().await;
        ExitCode::SUCCESS
    })
}
