//! Per-profile `latchd` service lifecycle (`latch profile start|stop`), shared with
//! `latch profile destroy`: launchd LaunchAgents on macOS, systemd user units elsewhere,
//! plus first-start Secure Enclave sealing of the profile vault master key on macOS.

use crate::client::{send_admin_request, send_agent_request};
use crate::plist::xml_escape;
use crate::profile::{
    DEFAULT_PROFILE, create_dir_0700, home_dir, resolve_profile_paths, write_file_0600_new,
};
use latch_daemon::{DaemonConfig, validate_pq_age_recipient, validate_profile_name};
use latch_protocol::{AdminRequest, AgentRequest, AgentResponsePayload, DecisionCode};
use serde::Serialize;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use zeroize::{Zeroize as _, Zeroizing};

const LAUNCHD_LABEL_PREFIX: &str = "io.griset.latchd.";
const SOCKET_WAIT: Duration = Duration::from_secs(5);
const SE_RETRY_HINT: &str = "unlock the Mac screen once and retry, or pass --no-se";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceManager {
    Launchd,
    Systemd,
}

impl ServiceManager {
    pub fn native() -> Self {
        if cfg!(target_os = "macos") {
            Self::Launchd
        } else {
            Self::Systemd
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Launchd => "launchd",
            Self::Systemd => "systemd",
        }
    }
}

/// Where a named profile's service definition lives; the single source of truth for the
/// launchd label, plist path, systemd unit name, and log path used by start, stop, and destroy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileService {
    pub manager: ServiceManager,
    pub label: String,
    pub definition_path: PathBuf,
    pub log_path: Option<PathBuf>,
}

pub fn is_profile_launchd_plist_name(file_name: &str) -> bool {
    file_name
        .strip_prefix(LAUNCHD_LABEL_PREFIX)
        .and_then(|rest| rest.strip_suffix(".plist"))
        .is_some_and(|name| !name.is_empty())
}

pub fn profile_service(name: &str, manager: ServiceManager) -> ProfileService {
    match manager {
        ServiceManager::Launchd => {
            let label = format!("{LAUNCHD_LABEL_PREFIX}{name}");
            ProfileService {
                manager,
                definition_path: home_dir()
                    .join("Library/LaunchAgents")
                    .join(format!("{label}.plist")),
                log_path: Some(home_dir().join(format!("Library/Logs/latchd-{name}.log"))),
                label,
            }
        }
        ServiceManager::Systemd => {
            let label = format!("latchd-{name}.service");
            ProfileService {
                manager,
                definition_path: systemd_user_dir().join(&label),
                log_path: None,
                label,
            }
        }
    }
}

fn systemd_user_dir() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"))
        .join("systemd/user")
}

fn launchd_domain() -> String {
    format!("gui/{}", latch_platform::current_uid())
}

/// Everything a service definition needs to launch `latchd` for one profile.
#[derive(Clone, Debug)]
pub struct LaunchSpec {
    pub label: String,
    pub latchd: PathBuf,
    pub config_path: PathBuf,
    pub home: PathBuf,
    pub path_env: String,
    pub keep_alive_path: Option<PathBuf>,
    pub log_path: Option<PathBuf>,
}

pub fn render_launchd_plist(spec: &LaunchSpec) -> String {
    let s = |v: &str| format!("<string>{}</string>", xml_escape(v));
    let p = |v: &Path| s(&v.display().to_string());
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    out.push_str("<plist version=\"1.0\">\n<dict>\n");
    out.push_str("\t<key>EnvironmentVariables</key>\n\t<dict>\n");
    out.push_str(&format!("\t\t<key>HOME</key>\n\t\t{}\n", p(&spec.home)));
    out.push_str(&format!("\t\t<key>PATH</key>\n\t\t{}\n", s(&spec.path_env)));
    out.push_str("\t</dict>\n");
    match &spec.keep_alive_path {
        Some(path) => {
            out.push_str(
                "\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>PathState</key>\n\t\t<dict>\n",
            );
            out.push_str(&format!(
                "\t\t\t<key>{}</key>\n\t\t\t<true/>\n",
                xml_escape(&path.display().to_string())
            ));
            out.push_str("\t\t</dict>\n\t</dict>\n");
        }
        None => out.push_str("\t<key>KeepAlive</key>\n\t<true/>\n"),
    }
    out.push_str(&format!("\t<key>Label</key>\n\t{}\n", s(&spec.label)));
    out.push_str("\t<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>\n");
    out.push_str("\t<key>ProcessType</key>\n\t<string>Interactive</string>\n");
    out.push_str("\t<key>ProgramArguments</key>\n\t<array>\n");
    out.push_str(&format!("\t\t{}\n", p(&spec.latchd)));
    out.push_str(&format!("\t\t{}\n", s("--config")));
    out.push_str(&format!("\t\t{}\n", p(&spec.config_path)));
    out.push_str("\t</array>\n");
    out.push_str("\t<key>RunAtLoad</key>\n\t<true/>\n");
    if let Some(log) = &spec.log_path {
        out.push_str(&format!("\t<key>StandardErrorPath</key>\n\t{}\n", p(log)));
        out.push_str(&format!("\t<key>StandardOutPath</key>\n\t{}\n", p(log)));
    }
    out.push_str("\t<key>ThrottleInterval</key>\n\t<integer>30</integer>\n");
    out.push_str("\t<key>Umask</key>\n\t<integer>63</integer>\n");
    out.push_str("</dict>\n</plist>\n");
    out
}

fn systemd_exec_arg(arg: &str) -> String {
    let escaped = arg.replace('%', "%%").replace('$', "$$");
    let plain = !escaped.is_empty()
        && escaped
            .chars()
            .all(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '\\' | ';'));
    if plain {
        escaped
    } else {
        format!("\"{}\"", escaped.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn systemd_assignment(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('%', "%%")
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    )
}

pub fn render_systemd_unit(spec: &LaunchSpec, profile: &str) -> String {
    let exec = [
        spec.latchd.display().to_string(),
        "--config".to_owned(),
        spec.config_path.display().to_string(),
    ]
    .iter()
    .map(|a| systemd_exec_arg(a))
    .collect::<Vec<_>>()
    .join(" ");
    format!(
        "[Unit]\nDescription=latch secret broker (profile {profile})\n\n[Service]\nType=simple\nExecStart={exec}\nEnvironment={}\nUMask=0077\nRestart=on-failure\nRestartSec=30\n\n[Install]\nWantedBy=default.target\n",
        systemd_assignment(&format!("PATH={}", spec.path_env))
    )
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

pub fn find_in_path(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(program))
        .find(|candidate| is_executable_file(candidate))
}

fn resolve_latchd_binary() -> Result<PathBuf, String> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("latchd");
        if is_executable_file(&sibling) {
            return Ok(sibling);
        }
    }
    find_in_path("latchd")
        .ok_or_else(|| "cannot find `latchd` next to the `latch` executable or in PATH".to_owned())
}

fn service_path_env(tools: &[Option<PathBuf>]) -> String {
    let mut dirs: Vec<String> = Vec::new();
    for dir in tools.iter().flatten().filter_map(|t| t.parent()) {
        let d = dir.display().to_string();
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    for d in ["/usr/bin", "/bin"] {
        if !dirs.iter().any(|x| x == d) {
            dirs.push(d.to_owned());
        }
    }
    dirs.join(":")
}

fn run_tool(program: &str, args: &[&str]) -> Result<Output, String> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed spawning `{program}`: {e}"))
}

fn tool_failure(program: &str, args: &[&str], out: &Output) -> String {
    format!(
        "`{program} {}` failed ({}): {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    )
}

fn socket_accepts(path: &Path) -> bool {
    UnixStream::connect(path).is_ok()
}

fn wait_until(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    loop {
        if done() {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let suffix = latch_crypto::random_bytes::<8>()
        .map(hex::encode)
        .map_err(|e| format!("failed generating temp suffix: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid path `{}`", path.display()))?;
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{suffix}"));
    write_file_0600_new(&tmp, bytes)?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed replacing `{}`: {e}", path.display())
    })
}

/// Loads the profile config (explicit or default), requiring it to belong to `name`.
fn load_named_profile_config(
    name: &str,
    explicit_config: Option<&Path>,
) -> Result<(PathBuf, DaemonConfig), String> {
    let paths = resolve_profile_paths(name)?;
    let raw_path = explicit_config
        .map(Path::to_path_buf)
        .unwrap_or(paths.config_path);
    let cfg_path = std::fs::canonicalize(&raw_path).map_err(|e| {
        format!(
            "profile `{name}` config not found at `{}`: {e}",
            raw_path.display()
        )
    })?;
    let cfg = DaemonConfig::load_from_path(&cfg_path).map_err(|e| e.to_string())?;
    if cfg.effective_profile() != name {
        return Err(format!(
            "config `{}` belongs to profile `{}`, not `{name}`",
            cfg_path.display(),
            cfg.effective_profile()
        ));
    }
    Ok((cfg_path, cfg))
}

fn refuse_personal(name: &str, verb: &str) -> Result<(), String> {
    validate_profile_name(name).map_err(|e| e.to_string())?;
    if name == DEFAULT_PROFILE {
        return Err(format!(
            "refusing to {verb} reserved `personal` profile; its latchd service is managed by Home Manager / NixOS"
        ));
    }
    Ok(())
}

/// Removes files it tracks on drop unless disarmed, so a failed provisioning step leaves no
/// partial Secure Enclave identity or sealed key behind.
struct PartialFiles(Vec<PathBuf>);

impl PartialFiles {
    fn disarm(&mut self) {
        self.0.clear();
    }
}

impl Drop for PartialFiles {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn recipient_from_lines(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let trimmed = line.trim().trim_start_matches('#').trim();
        let lower = trimmed.to_ascii_lowercase();
        ["public key (post-quantum):", "public key:", "recipient:"]
            .iter()
            .find_map(|prefix| {
                if lower.starts_with(prefix) {
                    trimmed
                        .get(prefix.len()..)
                        .map(|r| r.trim().to_owned())
                        .filter(|r| !r.is_empty() && validate_pq_age_recipient(r).is_ok())
                } else {
                    None
                }
            })
    })
}

/// Generates a Secure Enclave age identity and a fresh vault master key sealed to its
/// post-quantum recipient, then records both paths in the profile's `latch.toml`.
fn provision_secure_enclave(
    cfg_path: &Path,
    cfg: &mut DaemonConfig,
    data_dir: &Path,
    se_plugin: &Path,
    age: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    let identity_path = data_dir.join("se-identity.txt");
    let sealed_path = data_dir.join("master-key.age");
    for existing in [&identity_path, &sealed_path] {
        if existing.exists() {
            return Err(format!(
                "`{}` already exists but `{}` does not reference it; move it aside or set `age_se_identity_path` and `sealed_master_key_path` (or pass --no-se)",
                existing.display(),
                cfg_path.display()
            ));
        }
    }
    create_dir_0700(data_dir)?;
    let mut partial = PartialFiles(Vec::new());

    let se_str = se_plugin.display().to_string();
    let keygen_args = ["keygen", "--pq", "--access-control", "none"];
    let keygen = run_tool(&se_str, &keygen_args).map_err(|e| format!("{e}; {SE_RETRY_HINT}"))?;
    if !keygen.status.success() {
        return Err(format!(
            "{}; {SE_RETRY_HINT}",
            tool_failure("age-plugin-se", &keygen_args, &keygen)
        ));
    }
    let mut identity = keygen.stdout;
    if identity.is_empty() {
        return Err(format!(
            "`age-plugin-se keygen` produced no identity; {SE_RETRY_HINT}"
        ));
    }
    let written = write_file_0600_new(&identity_path, &identity);
    let listed = recipient_from_lines(&String::from_utf8_lossy(&identity))
        .or_else(|| recipient_from_lines(&String::from_utf8_lossy(&keygen.stderr)));
    identity.zeroize();
    written?;
    partial.0.push(identity_path.clone());

    let recipient = match listed.filter(|r| validate_pq_age_recipient(r).is_ok()) {
        Some(r) => r,
        None => {
            let id_str = identity_path.display().to_string();
            let args = ["recipients", "--pq", "-i", id_str.as_str()];
            let out = run_tool(&se_str, &args)?;
            if !out.status.success() {
                return Err(format!(
                    "{}; {SE_RETRY_HINT}",
                    tool_failure("age-plugin-se", &args, &out)
                ));
            }
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .find(|l| validate_pq_age_recipient(l).is_ok())
                .map(str::to_owned)
                .ok_or_else(|| {
                    "`age-plugin-se recipients --pq` returned no post-quantum recipient".to_owned()
                })?
        }
    };

    let mut key = latch_crypto::random_bytes::<32>()
        .map_err(|e| format!("failed generating vault master key: {e}"))?;
    let key_hex = Zeroizing::new(hex::encode(key));
    key.zeroize();
    let mut child = Command::new(age)
        .args(["-e", "-r", recipient.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning `{}`: {e}", age.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(key_hex.as_bytes())
            .map_err(|e| format!("failed writing master key to `age`: {e}"))?;
    }
    drop(key_hex);
    let sealed = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for `age`: {e}"))?;
    if !sealed.status.success() || sealed.stdout.is_empty() {
        return Err(format!(
            "`age -e -r {recipient}` failed ({}): {}",
            sealed.status,
            String::from_utf8_lossy(&sealed.stderr).trim()
        ));
    }
    write_file_0600_new(&sealed_path, &sealed.stdout)?;
    partial.0.push(sealed_path.clone());

    cfg.daemon.age_se_identity_path = Some(identity_path.clone());
    cfg.daemon.sealed_master_key_path = Some(sealed_path.clone());
    cfg.validate().map_err(|e| e.to_string())?;
    let toml_text =
        toml::to_string_pretty(&*cfg).map_err(|e| format!("failed serializing latch.toml: {e}"))?;
    atomic_write_0600(cfg_path, toml_text.as_bytes())?;
    partial.disarm();
    Ok((identity_path, sealed_path))
}

#[derive(Serialize)]
struct StopOutcome {
    shutdown_sent: bool,
    service_unloaded: bool,
    agent_socket_closed: bool,
}

fn stop_profile_daemon(
    service: &ProfileService,
    cfg: Option<&DaemonConfig>,
    name: &str,
) -> StopOutcome {
    let fallback = resolve_profile_paths(name).ok();
    let admin_sock = cfg
        .map(|c| c.daemon.admin_socket.clone())
        .or_else(|| fallback.as_ref().map(|p| p.admin_socket.clone()));
    let agent_sock = cfg
        .map(|c| c.daemon.agent_socket.clone())
        .or_else(|| fallback.as_ref().map(|p| p.agent_socket.clone()));

    let shutdown_sent = admin_sock
        .as_deref()
        .filter(|s| s.exists())
        .and_then(|s| send_admin_request(s, AdminRequest::Shutdown).ok())
        .is_some_and(|resp| resp.code == DecisionCode::Ok);

    let service_unloaded = if service.definition_path.exists() {
        match service.manager {
            ServiceManager::Launchd => {
                let plist = service.definition_path.display().to_string();
                run_tool("launchctl", &["bootout", &launchd_domain(), &plist])
                    .is_ok_and(|o| o.status.success())
            }
            ServiceManager::Systemd => run_tool("systemctl", &["--user", "stop", &service.label])
                .is_ok_and(|o| o.status.success()),
        }
    } else {
        false
    };

    let agent_socket_closed = agent_sock
        .as_deref()
        .is_none_or(|s| wait_until(SOCKET_WAIT, || !socket_accepts(s)));
    StopOutcome {
        shutdown_sent,
        service_unloaded,
        agent_socket_closed,
    }
}

/// Stops and removes a profile's service definition (used by `profile destroy`).
pub fn uninstall_profile_service(name: &str) {
    let service = profile_service(name, ServiceManager::native());
    if !service.definition_path.exists() {
        return;
    }
    match service.manager {
        ServiceManager::Launchd => {
            let plist = service.definition_path.display().to_string();
            let _ = run_tool("launchctl", &["bootout", &launchd_domain(), &plist]);
            let _ = std::fs::remove_file(&service.definition_path);
        }
        ServiceManager::Systemd => {
            let _ = run_tool("systemctl", &["--user", "disable", "--now", &service.label]);
            let _ = std::fs::remove_file(&service.definition_path);
            let _ = run_tool("systemctl", &["--user", "daemon-reload"]);
        }
    }
}

fn launchd_bootstrap(plist: &Path) -> Result<(), String> {
    let plist_str = plist.display().to_string();
    let domain = launchd_domain();
    let args = ["bootstrap", domain.as_str(), plist_str.as_str()];
    let mut last_err = String::new();
    for _ in 0..10 {
        let out = run_tool("launchctl", &args)?;
        if out.status.success() {
            return Ok(());
        }
        last_err = tool_failure("launchctl", &args, &out);
        std::thread::sleep(Duration::from_millis(300));
    }
    Err(last_err)
}

fn systemd_enable(unit: &str) -> Result<(), String> {
    for args in [
        vec!["--user", "daemon-reload"],
        vec!["--user", "enable", "--now", unit],
    ] {
        let out = run_tool("systemctl", &args)?;
        if !out.status.success() {
            return Err(tool_failure("systemctl", &args, &out));
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct ProfileStartSummary {
    profile: String,
    running: bool,
    locked: Option<bool>,
    config_path: String,
    service_manager: &'static str,
    service_label: String,
    service_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_path: Option<String>,
    agent_socket: String,
    admin_socket: String,
    betake_socket: String,
    ssh_agent_socket: String,
    reverse_proxy_addr: String,
    forward_proxy_addr: String,
    secure_enclave: bool,
    secure_enclave_provisioned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

pub fn profile_start(
    name: &str,
    explicit_config: Option<&Path>,
    no_se: bool,
    json_mode: bool,
) -> Result<(), String> {
    refuse_personal(name, "start")?;
    let (cfg_path, mut cfg) = load_named_profile_config(name, explicit_config)?;
    let manager = ServiceManager::native();
    let service = profile_service(name, manager);
    let latchd = resolve_latchd_binary()?;
    let age = cfg
        .daemon
        .age_bin
        .clone()
        .filter(|p| is_executable_file(p))
        .or_else(|| find_in_path("age"));
    let se_plugin = find_in_path("age-plugin-se");

    let mut note = None;
    let mut provisioned = false;
    let se_unconfigured =
        cfg.daemon.sealed_master_key_path.is_none() && cfg.daemon.age_se_identity_path.is_none();
    if manager == ServiceManager::Launchd && se_unconfigured && !no_se {
        match (&se_plugin, &age) {
            (Some(se), Some(age_bin)) => {
                if cfg.daemon.vault_db_path.exists() {
                    note = Some(format!(
                        "vault `{}` already exists without Secure Enclave sealing; unlock it with `latch --profile {name} vault unlock`",
                        cfg.daemon.vault_db_path.display()
                    ));
                } else {
                    let data_dir = cfg
                        .daemon
                        .vault_db_path
                        .parent()
                        .map(Path::to_path_buf)
                        .ok_or_else(|| "vault_db_path has no parent directory".to_owned())?;
                    let _ = provision_secure_enclave(&cfg_path, &mut cfg, &data_dir, se, age_bin)?;
                    provisioned = true;
                }
            }
            _ => {
                note = Some(
                    "`age` and `age-plugin-se` not both in PATH; vault starts locked without Secure Enclave sealing".to_owned(),
                );
            }
        }
    }

    let _ = stop_profile_daemon(&service, Some(&cfg), name);

    let spec = LaunchSpec {
        label: service.label.clone(),
        latchd,
        config_path: cfg_path.clone(),
        home: home_dir(),
        path_env: service_path_env(&[age.clone(), se_plugin.clone()]),
        keep_alive_path: cfg.daemon.sealed_master_key_path.clone(),
        log_path: service.log_path.clone(),
    };
    if let Some(dir) = service.definition_path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating `{}`: {e}", dir.display()))?;
    }
    if let Some(dir) = service.log_path.as_deref().and_then(Path::parent) {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating `{}`: {e}", dir.display()))?;
    }
    match manager {
        ServiceManager::Launchd => {
            atomic_write_0600(
                &service.definition_path,
                render_launchd_plist(&spec).as_bytes(),
            )?;
            launchd_bootstrap(&service.definition_path)?;
        }
        ServiceManager::Systemd => {
            atomic_write_0600(
                &service.definition_path,
                render_systemd_unit(&spec, name).as_bytes(),
            )?;
            systemd_enable(&service.label)?;
        }
    }

    let agent_sock = cfg.daemon.agent_socket.clone();
    if !wait_until(SOCKET_WAIT, || socket_accepts(&agent_sock)) {
        let hint = match &service.log_path {
            Some(log) => format!("see `{}`", log.display()),
            None => format!("see `journalctl --user -u {}`", service.label),
        };
        return Err(format!(
            "latchd for profile `{name}` did not open `{}` within {}s; {hint}",
            agent_sock.display(),
            SOCKET_WAIT.as_secs()
        ));
    }

    let (locked, live_rev, live_fwd) =
        match send_agent_request(&agent_sock, "cli-profile-start", AgentRequest::Status)
            .ok()
            .and_then(|r| r.payload)
        {
            Some(AgentResponsePayload::Status {
                locked,
                reverse_proxy_addr,
                forward_proxy_addr,
                ..
            }) => (Some(locked), reverse_proxy_addr, forward_proxy_addr),
            _ => (None, None, None),
        };

    let summary = ProfileStartSummary {
        profile: name.to_owned(),
        running: true,
        locked,
        config_path: cfg_path.display().to_string(),
        service_manager: manager.as_str(),
        service_label: service.label.clone(),
        service_path: service.definition_path.display().to_string(),
        log_path: service.log_path.as_ref().map(|p| p.display().to_string()),
        agent_socket: cfg.daemon.agent_socket.display().to_string(),
        admin_socket: cfg.daemon.admin_socket.display().to_string(),
        betake_socket: cfg.daemon.betake_socket.display().to_string(),
        ssh_agent_socket: cfg.daemon.ssh_agent_socket.display().to_string(),
        reverse_proxy_addr: live_rev.unwrap_or_else(|| cfg.daemon.reverse_proxy_addr.to_string()),
        forward_proxy_addr: live_fwd.unwrap_or_else(|| cfg.daemon.forward_proxy_addr.to_string()),
        secure_enclave: cfg.daemon.age_se_identity_path.is_some()
            && cfg.daemon.sealed_master_key_path.is_some(),
        secure_enclave_provisioned: provisioned,
        note,
    };

    if json_mode {
        if let Ok(s) = serde_json::to_string_pretty(&summary) {
            println!("{s}");
        }
    } else {
        let lock_state = match summary.locked {
            Some(true) => "locked",
            Some(false) => "unlocked",
            None => "status unknown",
        };
        println!(
            "started profile `{}` ({} {}, {lock_state})",
            summary.profile, summary.service_manager, summary.service_label
        );
        println!("  config: {}", summary.config_path);
        println!("  agent socket: {}", summary.agent_socket);
        println!("  admin socket: {}", summary.admin_socket);
        println!("  betake socket: {}", summary.betake_socket);
        println!("  ssh-agent socket: {}", summary.ssh_agent_socket);
        println!("  reverse proxy: {}", summary.reverse_proxy_addr);
        println!("  forward proxy: {}", summary.forward_proxy_addr);
        if let Some(log) = &summary.log_path {
            println!("  log: {log}");
        }
        if provisioned {
            println!(
                "  secure enclave: sealed a new vault master key (no Touch ID prompt on restart)"
            );
        }
        if let Some(n) = &summary.note {
            println!("  note: {n}");
        }
    }
    Ok(())
}

pub fn profile_stop(
    name: &str,
    explicit_config: Option<&Path>,
    json_mode: bool,
) -> Result<(), String> {
    refuse_personal(name, "stop")?;
    let cfg = match explicit_config {
        Some(_) => Some(load_named_profile_config(name, explicit_config)?.1),
        None => load_named_profile_config(name, None).ok().map(|(_, c)| c),
    };
    let service = profile_service(name, ServiceManager::native());
    let outcome = stop_profile_daemon(&service, cfg.as_ref(), name);
    if !outcome.agent_socket_closed {
        return Err(format!(
            "latchd for profile `{name}` is still accepting connections after stop"
        ));
    }
    if json_mode {
        let out = serde_json::json!({
            "profile": name,
            "stopped": true,
            "shutdown_sent": outcome.shutdown_sent,
            "service_unloaded": outcome.service_unloaded,
            "service_manager": service.manager.as_str(),
            "service_label": service.label,
        });
        if let Ok(s) = serde_json::to_string_pretty(&out) {
            println!("{s}");
        }
    } else if outcome.shutdown_sent || outcome.service_unloaded {
        println!(
            "stopped profile `{name}` ({} {})",
            service.manager.as_str(),
            service.label
        );
    } else {
        println!("profile `{name}` was not running");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::{extract_config_from_plist, program_arguments};

    fn spec(keep_alive: Option<&str>) -> LaunchSpec {
        LaunchSpec {
            label: "io.griset.latchd.acme".to_owned(),
            latchd: PathBuf::from("/opt/latch dir/bin/latchd"),
            config_path: PathBuf::from("/Users/a/.config/latch/profiles/acme/latch & co.toml"),
            home: PathBuf::from("/Users/a"),
            path_env: "/nix/store/x-age/bin:/usr/bin:/bin".to_owned(),
            keep_alive_path: keep_alive.map(PathBuf::from),
            log_path: Some(PathBuf::from("/Users/a/Library/Logs/latchd-acme.log")),
        }
    }

    #[test]
    fn launchd_plist_round_trips_program_arguments_and_keys() {
        let xml = render_launchd_plist(&spec(Some("/Users/a/data/master-key.age")));
        assert_eq!(
            program_arguments(&xml),
            Some(vec![
                "/opt/latch dir/bin/latchd".to_owned(),
                "--config".to_owned(),
                "/Users/a/.config/latch/profiles/acme/latch & co.toml".to_owned(),
            ])
        );
        assert_eq!(
            extract_config_from_plist(&xml),
            Some(PathBuf::from(
                "/Users/a/.config/latch/profiles/acme/latch & co.toml"
            ))
        );
        for needle in [
            "<key>Label</key>\n\t<string>io.griset.latchd.acme</string>",
            "<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>",
            "<key>ProcessType</key>\n\t<string>Interactive</string>",
            "<key>RunAtLoad</key>\n\t<true/>",
            "<key>ThrottleInterval</key>\n\t<integer>30</integer>",
            "<key>Umask</key>\n\t<integer>63</integer>",
            "<key>PathState</key>",
            "<key>/Users/a/data/master-key.age</key>",
            "<key>PATH</key>\n\t\t<string>/nix/store/x-age/bin:/usr/bin:/bin</string>",
            "<key>StandardOutPath</key>\n\t<string>/Users/a/Library/Logs/latchd-acme.log</string>",
            "<key>StandardErrorPath</key>\n\t<string>/Users/a/Library/Logs/latchd-acme.log</string>",
        ] {
            assert!(xml.contains(needle), "missing `{needle}` in:\n{xml}");
        }
        let plain = render_launchd_plist(&spec(None));
        assert!(plain.contains("<key>KeepAlive</key>\n\t<true/>"));
        assert!(!plain.contains("PathState"));

        let plutil = Path::new("/usr/bin/plutil");
        if plutil.exists() {
            let dir = tempfile::tempdir().ok();
            if let Some(dir) = dir {
                let path = dir.path().join("t.plist");
                assert!(std::fs::write(&path, &xml).is_ok());
                let lint = Command::new(plutil).arg("-lint").arg(&path).output();
                assert!(lint.is_ok_and(|o| o.status.success()));
            }
        }
    }

    #[test]
    fn systemd_unit_quotes_exec_arguments() {
        let unit = render_systemd_unit(&spec(None), "acme");
        assert!(unit.contains(
            "ExecStart=\"/opt/latch dir/bin/latchd\" --config \"/Users/a/.config/latch/profiles/acme/latch & co.toml\"\n"
        ));
        assert!(unit.contains("Environment=\"PATH=/nix/store/x-age/bin:/usr/bin:/bin\"\n"));
        assert!(unit.contains("WantedBy=default.target"));
        assert_eq!(systemd_exec_arg("/a/100%$x"), "/a/100%%$$x");
        assert_eq!(systemd_exec_arg("a\"b"), "\"a\\\"b\"");
    }

    #[test]
    fn start_stop_destroy_share_one_service_identity() {
        let launchd = profile_service("acme", ServiceManager::Launchd);
        assert_eq!(launchd.label, "io.griset.latchd.acme");
        assert!(
            launchd
                .definition_path
                .ends_with("Library/LaunchAgents/io.griset.latchd.acme.plist")
        );
        assert!(is_profile_launchd_plist_name("io.griset.latchd.acme.plist"));
        assert!(!is_profile_launchd_plist_name(
            "org.nix-community.home.latchd.plist"
        ));
        assert!(
            launchd
                .log_path
                .as_ref()
                .is_some_and(|p| p.ends_with("Library/Logs/latchd-acme.log"))
        );
        let systemd = profile_service("acme", ServiceManager::Systemd);
        assert_eq!(systemd.label, "latchd-acme.service");
        assert!(
            systemd
                .definition_path
                .ends_with("systemd/user/latchd-acme.service")
        );
        assert_eq!(
            profile_service("acme", ServiceManager::native()),
            profile_service("acme", ServiceManager::native())
        );
    }

    #[test]
    fn recipient_is_read_from_identity_comments() {
        let text = concat!(
            "# created: 2026-12-11T10:59:44Z\n",
            "# access control: none\n",
            "# public key: age1se1qt47vgsxn53m74zf6uqlkv2wy875g4e7e80a9rypep53c75lm0e4kfd7z2f\n",
            "# public key (post-quantum): age1tagpq1abcdefghijklmnopqrstuvwxyz\n",
            "AGE-PLUGIN-SE-1XYZ\n"
        );
        assert_eq!(
            recipient_from_lines(text).as_deref(),
            Some("age1tagpq1abcdefghijklmnopqrstuvwxyz")
        );
        let classical_only =
            "# public key: age1se1qt47vgsxn53m74zf6uqlkv2wy875g4e7e80a9rypep53c75lm0e4kfd7z2f\n";
        assert_eq!(recipient_from_lines(classical_only), None);
        assert_eq!(recipient_from_lines("AGE-PLUGIN-SE-1XYZ\n"), None);
    }

    #[test]
    fn profile_launchd_plist_name_requires_non_empty_profile_segment() {
        assert!(is_profile_launchd_plist_name("io.griset.latchd.acme.plist"));
        assert!(!is_profile_launchd_plist_name("io.griset.latchd.plist"));
        assert!(!is_profile_launchd_plist_name(
            "org.nix-community.home.latchd.plist"
        ));
    }

    #[test]
    fn service_path_keeps_tool_dirs_then_system_dirs() {
        let path = service_path_env(&[
            Some(PathBuf::from("/nix/a/bin/age")),
            Some(PathBuf::from("/nix/a/bin/age-plugin-se")),
            None,
            Some(PathBuf::from("/usr/bin/age")),
        ]);
        assert_eq!(path, "/nix/a/bin:/usr/bin:/bin");
    }
}
