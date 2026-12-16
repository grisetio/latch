//! `LatchDaemon` lifecycle manager coordinating all three Unix sockets, reverse HTTP proxy,
//! forward HTTPS MITM proxy, and SSH agent socket.

use crate::DaemonError;
use crate::config::DaemonConfig;
use crate::sockets::{RunningSocket, SocketKind, start_socket};
use crate::state::DaemonState;
use latch_platform::{KeyUnsealer, resolve_group_gid};
use latch_proxy::{
    ForwardProxyServer, ProxySharedState, ReverseProxyServer, SsrfPolicy, build_upstream_tls_config,
};
use latch_ssh::{RunningSshAgent, SshAgentServer};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

pub struct DaemonHandle {
    state: Arc<DaemonState>,
    agent_sock: RunningSocket,
    browser_sock: Option<RunningSocket>,
    admin_sock: RunningSocket,
    ssh_agent: Option<RunningSshAgent>,
    reverse_proxy: Option<latch_proxy::server::RunningProxy>,
    forward_proxy: Option<latch_proxy::server::RunningProxy>,
    expiry: tokio::task::JoinHandle<()>,
    auto_sync_shutdown: Option<oneshot::Sender<()>>,
    auto_sync_task: Option<tokio::task::JoinHandle<()>>,
}

impl DaemonHandle {
    pub fn state(&self) -> &Arc<DaemonState> {
        &self.state
    }

    pub fn agent_socket_path(&self) -> &PathBuf {
        &self.agent_sock.path
    }

    pub fn browser_socket_path(&self) -> Option<&PathBuf> {
        self.browser_sock.as_ref().map(|s| &s.path)
    }

    pub fn admin_socket_path(&self) -> &PathBuf {
        &self.admin_sock.path
    }

    pub fn ssh_agent_socket_path(&self) -> Option<&PathBuf> {
        self.ssh_agent.as_ref().map(|s| &s.socket_path)
    }

    pub fn reverse_proxy_addr(&self) -> Option<SocketAddr> {
        self.reverse_proxy.as_ref().map(|p| p.local_addr)
    }

    pub fn forward_proxy_addr(&self) -> Option<SocketAddr> {
        self.forward_proxy.as_ref().map(|p| p.local_addr)
    }

    pub fn ca_cert_pem(&self) -> &str {
        self.state.session_ca.ca_cert_pem()
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.auto_sync_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.auto_sync_task.take() {
            let _ = join.await;
        }
        self.expiry.abort();
        let _ = self.expiry.await;
        self.agent_sock.shutdown().await;
        if let Some(listener) = self.browser_sock {
            listener.shutdown().await;
        }
        self.admin_sock.shutdown().await;
        self.state.cancel_pending(|_| true);
        if let Some(listener) = self.ssh_agent {
            listener.shutdown().await;
        }
        if let Some(listener) = self.reverse_proxy {
            listener.shutdown().await;
        }
        if let Some(listener) = self.forward_proxy {
            listener.shutdown().await;
        }
    }
}

pub struct LatchDaemon;

impl LatchDaemon {
    pub async fn start(
        config: DaemonConfig,
        config_path: Option<PathBuf>,
        unsealer: Option<Arc<dyn KeyUnsealer>>,
        extra_upstream_roots_pem: Vec<Vec<u8>>,
    ) -> Result<DaemonHandle, DaemonError> {
        let agent_path = config.daemon.agent_socket.clone();
        let browser_path = config.daemon.browser_socket.clone();
        let admin_path = config.daemon.admin_socket.clone();
        let ssh_path = config.daemon.ssh_agent_socket.clone();
        let reverse_addr = config.daemon.reverse_proxy_addr;
        let forward_addr = config.daemon.forward_proxy_addr;
        let allow_loopback = config.daemon.allow_loopback_proxy_targets;
        let socket_group_gid = match &config.daemon.agent_socket_group {
            Some(group) => Some(resolve_group_gid(group)?),
            None => None,
        };
        let default_shared_mode = if socket_group_gid.is_some() {
            0o660
        } else {
            0o600
        };
        let agent_mode = config
            .daemon
            .agent_socket_mode
            .unwrap_or(default_shared_mode);
        let ssh_mode = config.daemon.ssh_socket_mode.unwrap_or(default_shared_mode);

        let auto_sync_interval = config.daemon.auto_sync_interval_secs;
        let state = DaemonState::new(config, config_path, unsealer, extra_upstream_roots_pem)?;
        let upstream_tls = build_upstream_tls_config(&state.extra_upstream_roots_pem)?;

        let state_for_oauth = Arc::clone(&state);
        let oauth_capture_cb = Arc::new(
            move |cap_id: &latch_protocol::CapId, captured: &latch_proxy::CapturedOAuthTokens| {
                state_for_oauth.on_oauth_tokens_captured(cap_id, captured);
            },
        );

        let proxy_state = Arc::new(ProxySharedState {
            run_registry: Arc::clone(&state.run_registry),
            routing: Arc::clone(&state.proxy_routing),
            secret_registry: Arc::clone(&state.secret_registry),
            oauth_tokens: Arc::clone(&state.oauth_tokens),
            ssrf_policy: SsrfPolicy {
                allow_loopback,
                allow_private_ips: false,
                allowed_ips: Vec::new(),
            },
            upstream_tls,
            session_ca: Arc::clone(&state.session_ca),
            authorizer: Arc::clone(&state) as Arc<dyn latch_proxy::ProxyAuthorizer>,
            oauth_capture_cb: Some(oauth_capture_cb),
        });

        let reverse_proxy = if let Some(addr) = reverse_addr {
            let proxy = ReverseProxyServer::bind(addr, Arc::clone(&proxy_state)).await?;
            if let Ok(mut g) = state.bound_reverse_addr.write() {
                *g = Some(proxy.local_addr);
            }
            Some(proxy)
        } else {
            None
        };
        let forward_proxy = if let Some(addr) = forward_addr {
            let proxy = ForwardProxyServer::bind(addr, proxy_state).await?;
            if let Ok(mut g) = state.bound_forward_addr.write() {
                *g = Some(proxy.local_addr);
            }
            Some(proxy)
        } else {
            None
        };
        let ssh_agent = if let Some(path) = ssh_path {
            Some(
                SshAgentServer::bind(
                    path,
                    ssh_mode,
                    socket_group_gid,
                    Arc::clone(&state) as Arc<dyn latch_ssh::SshAgentBackend>,
                )
                .await?,
            )
        } else {
            None
        };

        let agent_sock = start_socket(
            SocketKind::Agent,
            agent_path,
            agent_mode,
            socket_group_gid,
            Arc::clone(&state),
        )
        .await?;
        let browser_sock = if let Some(path) = browser_path {
            Some(start_socket(SocketKind::Browser, path, 0o600, None, Arc::clone(&state)).await?)
        } else {
            None
        };
        let admin_sock = start_socket(
            SocketKind::Admin,
            admin_path,
            0o600,
            None,
            Arc::clone(&state),
        )
        .await?;

        let (auto_sync_shutdown, auto_sync_task) = if let Some(interval_secs) = auto_sync_interval {
            let (tx, mut rx) = oneshot::channel::<()>();
            let st = Arc::clone(&state);
            let join = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
                // Skip the immediate tick so startup stays fast and non-blocking.
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        _ = ticker.tick() => {
                            let min_interval = Duration::from_secs(interval_secs.saturating_sub(1).max(1));
                            if let Err(e) = st.try_auto_sync_if_configured(min_interval).await {
                                tracing::warn!("background bitwarden auto-sync failed: {e}");
                            }
                        }
                    }
                }
            });
            (Some(tx), Some(join))
        } else {
            (None, None)
        };

        let st = Arc::clone(&state);
        let expiry = tokio::spawn(async move { st.expire_captures().await });
        Ok(DaemonHandle {
            expiry,
            state,
            agent_sock,
            browser_sock,
            admin_sock,
            ssh_agent,
            reverse_proxy,
            forward_proxy,
            auto_sync_shutdown,
            auto_sync_task,
        })
    }
}
