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

pub struct DaemonHandle {
    state: Arc<DaemonState>,
    agent_sock: RunningSocket,
    betake_sock: RunningSocket,
    admin_sock: RunningSocket,
    ssh_agent: RunningSshAgent,
    reverse_proxy: latch_proxy::server::RunningProxy,
    forward_proxy: latch_proxy::server::RunningProxy,
}

impl DaemonHandle {
    pub fn state(&self) -> &Arc<DaemonState> {
        &self.state
    }

    pub fn agent_socket_path(&self) -> &PathBuf {
        &self.agent_sock.path
    }

    pub fn betake_socket_path(&self) -> &PathBuf {
        &self.betake_sock.path
    }

    pub fn admin_socket_path(&self) -> &PathBuf {
        &self.admin_sock.path
    }

    pub fn ssh_agent_socket_path(&self) -> &PathBuf {
        &self.ssh_agent.socket_path
    }

    pub fn reverse_proxy_addr(&self) -> SocketAddr {
        self.reverse_proxy.local_addr
    }

    pub fn forward_proxy_addr(&self) -> SocketAddr {
        self.forward_proxy.local_addr
    }

    pub fn ca_cert_pem(&self) -> &str {
        self.state.session_ca.ca_cert_pem()
    }

    pub async fn shutdown(self) {
        self.agent_sock.shutdown().await;
        self.betake_sock.shutdown().await;
        self.admin_sock.shutdown().await;
        self.ssh_agent.shutdown().await;
        self.reverse_proxy.shutdown().await;
        self.forward_proxy.shutdown().await;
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
        let betake_path = config.daemon.betake_socket.clone();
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

        let state = DaemonState::new(config, config_path, unsealer, extra_upstream_roots_pem)?;
        let upstream_tls = build_upstream_tls_config(&state.extra_upstream_roots_pem)?;

        let state_for_oauth = Arc::clone(&state);
        let oauth_capture_cb = Arc::new(
            move |cap_id: &latch_protocol::CapId, captured: &latch_proxy::CapturedOAuthTokens| {
                state_for_oauth.on_oauth_tokens_captured(cap_id, captured);
            },
        );

        let proxy_state = Arc::new(ProxySharedState {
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

        let reverse_proxy =
            ReverseProxyServer::bind(reverse_addr, Arc::clone(&proxy_state)).await?;
        let forward_proxy = ForwardProxyServer::bind(forward_addr, proxy_state).await?;

        if let Ok(mut g) = state.bound_reverse_addr.write() {
            *g = Some(reverse_proxy.local_addr);
        }
        if let Ok(mut g) = state.bound_forward_addr.write() {
            *g = Some(forward_proxy.local_addr);
        }

        let ssh_agent = SshAgentServer::bind(
            ssh_path,
            ssh_mode,
            socket_group_gid,
            Arc::clone(&state) as Arc<dyn latch_ssh::SshAgentBackend>,
        )
        .await?;

        let agent_sock = start_socket(
            SocketKind::Agent,
            agent_path,
            agent_mode,
            socket_group_gid,
            Arc::clone(&state),
        )
        .await?;
        let betake_sock = start_socket(
            SocketKind::Betake,
            betake_path,
            0o600,
            None,
            Arc::clone(&state),
        )
        .await?;
        let admin_sock = start_socket(
            SocketKind::Admin,
            admin_path,
            0o600,
            None,
            Arc::clone(&state),
        )
        .await?;

        Ok(DaemonHandle {
            state,
            agent_sock,
            betake_sock,
            admin_sock,
            ssh_agent,
            reverse_proxy,
            forward_proxy,
        })
    }
}
