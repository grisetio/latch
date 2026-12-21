use crate::DaemonError;
use crate::config::DaemonConfig;
use crate::config::ScopedListenerConfig;
use crate::scope::{ListenerScope, ScopedSshBackend};
use crate::sockets::{
    RunningSocket, SocketKind, start_forward_proxy_socket, start_reverse_proxy_socket, start_socket,
};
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

struct ScopedListenerHandle {
    name: String,
    scope: Arc<ListenerScope>,
    connection_drain: tokio::sync::mpsc::Receiver<()>,
    agent_sock: RunningSocket,
    reverse_tcp: Option<latch_proxy::server::RunningProxy>,
    reverse_unix: Option<RunningSocket>,
    forward_tcp: Option<latch_proxy::server::RunningProxy>,
    forward_unix: Option<RunningSocket>,
    ssh_agent: Option<RunningSshAgent>,
}

impl ScopedListenerHandle {
    async fn shutdown(mut self) {
        self.scope.notify_revocation();
        self.agent_sock.shutdown().await;
        if let Some(listener) = self.reverse_tcp {
            listener.shutdown().await;
        }
        if let Some(listener) = self.reverse_unix {
            listener.shutdown().await;
        }
        if let Some(listener) = self.forward_tcp {
            listener.shutdown().await;
        }
        if let Some(listener) = self.forward_unix {
            listener.shutdown().await;
        }
        if let Some(listener) = self.ssh_agent {
            listener.shutdown().await;
        }
        self.scope.notify_revocation();
        let _ = self.connection_drain.recv().await;
    }
}

pub struct DaemonHandle {
    state: Arc<DaemonState>,
    scoped: Vec<ScopedListenerHandle>,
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

    fn scoped(&self, name: &str) -> Option<&ScopedListenerHandle> {
        self.scoped.iter().find(|s| s.name == name)
    }

    pub fn scoped_agent_socket_path(&self, name: &str) -> Option<&PathBuf> {
        self.scoped(name).map(|s| &s.agent_sock.path)
    }

    pub fn scoped_reverse_proxy_addr(&self, name: &str) -> Option<SocketAddr> {
        self.scoped(name)?
            .reverse_tcp
            .as_ref()
            .map(|p| p.local_addr)
    }

    pub fn scoped_reverse_proxy_socket_path(&self, name: &str) -> Option<&PathBuf> {
        self.scoped(name)?.reverse_unix.as_ref().map(|s| &s.path)
    }

    pub fn scoped_forward_proxy_addr(&self, name: &str) -> Option<SocketAddr> {
        self.scoped(name)?
            .forward_tcp
            .as_ref()
            .map(|p| p.local_addr)
    }

    pub fn scoped_forward_proxy_socket_path(&self, name: &str) -> Option<&PathBuf> {
        self.scoped(name)?.forward_unix.as_ref().map(|s| &s.path)
    }

    pub fn scoped_ssh_agent_socket_path(&self, name: &str) -> Option<&PathBuf> {
        self.scoped(name)?
            .ssh_agent
            .as_ref()
            .map(|s| &s.socket_path)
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
        for scoped in self.scoped {
            scoped.shutdown().await;
        }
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
        let scoped_configs = config.scoped_listeners.clone();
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
            listener_scope: None,
            allowed_caps: None,
            scope_revocation: None,
            connection_drain: None,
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
            let proxy = ForwardProxyServer::bind(addr, Arc::clone(&proxy_state)).await?;
            if let Ok(mut g) = state.bound_forward_addr.write() {
                *g = Some(proxy.local_addr);
            }
            Some(proxy)
        } else {
            None
        };
        let mut scoped = Vec::with_capacity(scoped_configs.len());
        for scoped_cfg in &scoped_configs {
            match start_scoped_listener(scoped_cfg, &state, &proxy_state).await {
                Ok(handle) => scoped.push(handle),
                Err(e) => {
                    for handle in scoped {
                        handle.shutdown().await;
                    }
                    return Err(e);
                }
            }
        }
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
            scoped,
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

async fn start_scoped_listener(
    cfg: &ScopedListenerConfig,
    state: &Arc<DaemonState>,
    primary: &ProxySharedState,
) -> Result<ScopedListenerHandle, DaemonError> {
    let scope = state
        .listener_scope(&cfg.name)
        .cloned()
        .ok_or_else(|| DaemonError::Config(format!("unknown scoped listener `{}`", cfg.name)))?;
    let group_gid = match &cfg.agent_socket_group {
        Some(group) => Some(resolve_group_gid(group)?),
        None => None,
    };
    let mode = cfg
        .agent_socket_mode
        .unwrap_or(if group_gid.is_some() { 0o660 } else { 0o600 });
    let (drain_tx, connection_drain) = tokio::sync::mpsc::channel(1);
    let proxy_state = Arc::new(ProxySharedState {
        run_registry: Arc::clone(&primary.run_registry),
        routing: Arc::clone(&primary.routing),
        secret_registry: Arc::clone(&primary.secret_registry),
        oauth_tokens: Arc::clone(&primary.oauth_tokens),
        ssrf_policy: primary.ssrf_policy.clone(),
        upstream_tls: Arc::clone(&primary.upstream_tls),
        session_ca: Arc::clone(&primary.session_ca),
        authorizer: Arc::clone(&primary.authorizer),
        oauth_capture_cb: primary.oauth_capture_cb.clone(),
        listener_scope: Some(scope.name.clone()),
        allowed_caps: Some(Arc::clone(&scope.allowed_caps)),
        scope_revocation: Some(Arc::clone(&scope.revocation)),
        connection_drain: Some(drain_tx),
    });
    let mut handle = ScopedListenerHandle {
        name: cfg.name.clone(),
        scope: Arc::clone(&scope),
        connection_drain,
        agent_sock: start_socket(
            SocketKind::Scoped(Arc::clone(&scope)),
            cfg.agent_socket.clone(),
            mode,
            group_gid,
            Arc::clone(state),
        )
        .await?,
        reverse_tcp: None,
        reverse_unix: None,
        forward_tcp: None,
        forward_unix: None,
        ssh_agent: None,
    };
    let rest = async {
        if let Some(addr) = cfg.reverse_proxy_addr {
            let proxy = ReverseProxyServer::bind(addr, Arc::clone(&proxy_state)).await?;
            scope.advertise_reverse_addr(proxy.local_addr);
            handle.reverse_tcp = Some(proxy);
        }
        if let Some(path) = &cfg.reverse_proxy_socket {
            handle.reverse_unix = Some(
                start_reverse_proxy_socket(
                    path.clone(),
                    mode,
                    group_gid,
                    Arc::clone(&scope),
                    Arc::clone(state),
                    Arc::clone(&proxy_state),
                )
                .await?,
            );
        }
        if let Some(addr) = cfg.forward_proxy_addr {
            let proxy = ForwardProxyServer::bind(addr, Arc::clone(&proxy_state)).await?;
            scope.advertise_forward_addr(proxy.local_addr);
            handle.forward_tcp = Some(proxy);
        }
        if let Some(path) = &cfg.forward_proxy_socket {
            handle.forward_unix = Some(
                start_forward_proxy_socket(
                    path.clone(),
                    mode,
                    group_gid,
                    Arc::clone(&scope),
                    Arc::clone(state),
                    proxy_state,
                )
                .await?,
            );
        }
        if let Some(path) = &cfg.ssh_agent_socket {
            handle.ssh_agent = Some(
                SshAgentServer::bind(
                    path.clone(),
                    mode,
                    group_gid,
                    Arc::new(ScopedSshBackend {
                        state: Arc::clone(state),
                        scope: Arc::clone(&scope),
                    }) as Arc<dyn latch_ssh::SshAgentBackend>,
                )
                .await?,
            );
        }
        Ok::<(), DaemonError>(())
    }
    .await;
    match rest {
        Ok(()) => Ok(handle),
        Err(e) => {
            handle.shutdown().await;
            Err(e)
        }
    }
}
