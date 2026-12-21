use latch_daemon::{DaemonConfig, LatchDaemon};
use latch_platform::{AgeSeUnsealer, KeyUnsealer};
use latch_protocol::{
    CapabilityApprovalPayload, KeyFile, LATCH_CAPABILITY_CONTEXT, b64, decode_ndjson_line,
    encode_ndjson_line, key_id, signed_message,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use rand::rngs::OsRng;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{Mutex, oneshot};
#[cfg(feature = "backup")]
use {
    latch_crypto::store::VaultMasterKey,
    latch_daemon::{ApproverConfig, DaemonSection, VaultBackend, VaultConfig},
    latch_platform::MemoryUnsealer,
    latch_protocol::ApprovalTier,
    std::io::Write as _,
    std::process::Stdio,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_executable(path: &Path, content: &str) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::write(path, content)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn install_test_shims(bin_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(bin_dir)?;

    write_executable(
        &bin_dir.join("age-keygen"),
        r#"#!/bin/sh
if [ "$1" = "-pq" ]; then
  printf '# created: 2026-12-11T00:00:00Z\n'
  printf '# public key: age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n'
  printf 'AGE-SECRET-KEY-PQ-1TESTSECRETKEY0000000000000000000000000000000000000\n'
  exit 0
fi
exit 1
"#,
    )?;

    write_executable(
        &bin_dir.join("age"),
        r#"#!/bin/sh
if [ "$1" = "-e" ] && [ "$2" = "-r" ]; then
  recipient="$3"
  out=""
  if [ "$4" = "-o" ] && [ -n "$5" ]; then
    out="$5"
  fi
  emit() {
    printf 'age-encryption.org/v1\n'
    if [ "$FAKE_AGE_EMIT_CLASSICAL" = "1" ]; then
      printf -- '-> X25519 fakeclassicalstanza\n'
    else
      case "$recipient" in
        age1pq1*|age1tagpq1*)
          printf -- '-> mlkem768x25519 fakepqstanza\n'
          ;;
        *)
          printf -- '-> X25519 fakeclassicalstanza\n'
          ;;
      esac
    fi
    printf 'AAAA\n'
    printf -- '--- FAKEMACVALUE\n'
    cat
  }
  if [ -n "$out" ]; then
    emit > "$out"
  else
    emit
  fi
  exit 0
fi
if [ "$1" = "-d" ] && [ "$2" = "-i" ]; then
  idfile="$3"
  infile="$4"
  if [ ! -f "$idfile" ] || [ ! -f "$infile" ]; then
    echo "missing identity or input file" >&2
    exit 1
  fi
  awk 'found { print } /^--- / { found = 1 }' "$infile"
  exit 0
fi
echo "unexpected age args: $*" >&2
exit 1
"#,
    )?;

    write_executable(
        &bin_dir.join("ssh"),
        r#"#!/bin/sh
if [ "$1" = "--" ]; then
  shift
fi
host="$1"
shift
cmd="$1"
exec /bin/sh -c "$cmd"
"#,
    )?;

    write_executable(
        &bin_dir.join("rclone"),
        r#"#!/bin/sh
sub="$1"
shift
root="$FAKE_RCLONE_ROOT"
map_remote() {
  # Strip leading `remote:` prefix
  rel="${1#*:}"
  printf '%s/%s' "$root" "$rel"
}
case "$sub" in
  copyto)
    src="$1"
    dst="$2"
    case "$src" in
      *:*) src="$(map_remote "$src")" ;;
    esac
    case "$dst" in
      *:*) dst="$(map_remote "$dst")" ;;
    esac
    mkdir -p "$(dirname "$dst")"
    cp "$src" "$dst"
    ;;
  hashsum)
    alg="$1"
    target="$(map_remote "$2")"
    if [ "$alg" = "sha256" ] && [ "$FAKE_RCLONE_MD5_ONLY" = "1" ]; then
      echo "sha256 not supported on this remote" >&2
      exit 1
    fi
    if [ "$alg" = "sha256" ]; then
      if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$target"
      else
        shasum -a 256 "$target"
      fi
    elif [ "$alg" = "md5" ]; then
      if command -v md5sum >/dev/null 2>&1; then
        md5sum "$target"
      else
        printf '%s  %s\n' "$(md5 -q "$target")" "$target"
      fi
    else
      exit 1
    fi
    ;;
  lsf)
    dir="$(map_remote "$1")"
    if [ -d "$dir" ]; then
      ls -1 "$dir"
    fi
    ;;
  deletefile)
    target="$(map_remote "$1")"
    rm -f "$target"
    ;;
  *)
    echo "unsupported fake rclone subcommand: $sub" >&2
    exit 1
    ;;
esac
"#,
    )?;

    write_executable(
        &bin_dir.join("fake-sops"),
        r#"#!/bin/sh
if [ "$1" = "-d" ] && [ "$2" = "--output-type" ] && [ "$3" = "json" ] && [ -f "$4" ]; then
  printf '{"stripe_sops_key":"sk_live_sops_secret_123","db_sops_pass":"db_sops_password_456"}\n'
  exit 0
fi
echo "unexpected fake-sops args: $*" >&2
exit 1
"#,
    )?;

    Ok(())
}

fn setup_enrolled_key(keys_dir: &Path) -> Result<(SigningKey, String), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(keys_dir)?;
    std::fs::set_permissions(keys_dir, std::fs::Permissions::from_mode(0o755))?;
    let sk = SigningKey::random(&mut OsRng);
    let spki = sk.verifying_key().to_public_key_der()?;
    let kid = key_id(spki.as_bytes());
    let key_file = KeyFile {
        version: 1,
        key_id: kid.clone(),
        alg: "es256".to_owned(),
        public_key: b64::encode(spki.as_bytes()),
        label: "CLI E2E Hardware Key".to_owned(),
        security_level: "strongbox".to_owned(),
        enrolled_at: "2026-12-11T00:00:00Z".to_owned(),
        attestation_summary: None,
        webauthn: None,
        synced: false,
        aaguid: None,
    };
    std::fs::write(
        keys_dir.join(format!("{kid}.json")),
        serde_json::to_vec(&key_file)?,
    )?;
    Ok((sk, kid))
}

async fn spawn_toggleable_relay(
    sock_path: &Path,
    signing_key: SigningKey,
    approver_key_id: String,
    approve_flag: Arc<AtomicBool>,
    observed: Arc<Mutex<Vec<CapabilityApprovalPayload>>>,
) -> Result<oneshot::Sender<()>, Box<dyn std::error::Error>> {
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(sock_path)?;
    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let sk = signing_key.clone();
                    let kid = approver_key_id.clone();
                    let flag = Arc::clone(&approve_flag);
                    let obs = Arc::clone(&observed);
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let Ok(req) = decode_ndjson_line::<latch_daemon::ElevationSocketRequest>(&line) else {
                            return;
                        };
                        let Some(payload_bytes) = b64::decode(&req.payload) else {
                            return;
                        };
                        let Ok(parsed) = CapabilityApprovalPayload::from_canonical_bytes(&payload_bytes) else {
                            return;
                        };
                        obs.lock().await.push(parsed);

                        let resp_json = if flag.load(Ordering::SeqCst) {
                            let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &payload_bytes));
                            serde_json::json!({
                                "type": "response",
                                "decision": "approve",
                                "keyId": kid,
                                "alg": "es256-der",
                                "signature": b64::encode(sig.as_bytes()),
                            })
                        } else {
                            serde_json::json!({
                                "type": "response",
                                "decision": "deny",
                            })
                        };
                        if let Ok(resp_line) = encode_ndjson_line(&resp_json) {
                            let _ = w.write_all(resp_line.as_bytes()).await;
                            let _ = w.flush().await;
                        }
                        let mut res_line = String::new();
                        let _ = reader.read_line(&mut res_line).await;
                    });
                }
            }
        }
    });
    Ok(tx)
}

#[cfg(feature = "backup")]
async fn stop_daemon(daemon: latch_daemon::DaemonHandle) {
    let state = Arc::clone(daemon.state());
    daemon.shutdown().await;
    for _ in 0..200 {
        if Arc::strong_count(&state) == 1 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

#[cfg(feature = "backup")]
async fn start_acme_daemon(
    cfg_path: &Path,
    shim_bin: &Path,
    master_key: &VaultMasterKey,
) -> Result<latch_daemon::DaemonHandle, Box<dyn std::error::Error>> {
    let mut cfg = DaemonConfig::load_from_path(cfg_path)?;
    cfg.daemon.allow_non_root_keys_dir = true;
    cfg.daemon.age_bin = Some(shim_bin.join("age"));
    cfg.daemon.reverse_proxy_addr = Some("127.0.0.1:0".parse()?);
    cfg.daemon.forward_proxy_addr = Some("127.0.0.1:0".parse()?);
    Ok(LatchDaemon::start(
        cfg,
        Some(cfg_path.to_path_buf()),
        Some(Arc::new(MemoryUnsealer::new(master_key.clone()))),
        Vec::new(),
    )
    .await?)
}

fn latch_cmd(
    bin: &str,
    home: &Path,
    xdg_runtime: &Path,
    shim_bin: &Path,
    rclone_root: &Path,
) -> Command {
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{orig_path}", shim_bin.display());
    let mut cmd = Command::new(bin);
    cmd.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_RUNTIME_DIR", xdg_runtime)
        .env("PATH", new_path)
        .env("FAKE_RCLONE_ROOT", rclone_root)
        .env_remove("LATCH_CONFIG")
        .env_remove("LATCH_PROFILE")
        .env_remove("LATCH_AGENT_SOCKET")
        .env_remove("LATCH_ADMIN_SOCKET");
    cmd
}

#[cfg(feature = "backup")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_target_backup_profile_lifecycle_sops_and_hardware_gated_destruction() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_runtime = tmp.path().join("run");
    let shim_bin = tmp.path().join("shims");
    let rclone_root = tmp.path().join("rclone-root");
    let local1 = tmp.path().join("backup-local-1");
    let local2 = tmp.path().join("backup-local-2");
    let ssh_dir = tmp.path().join("backup-ssh-nas");
    let keys_dir = tmp.path().join("keys");
    let relay_sock = tmp.path().join("relay-elevation.sock");

    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&xdg_runtime)?;
    std::fs::create_dir_all(&rclone_root)?;

    install_test_shims(&shim_bin)?;
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let approve_flag = Arc::new(AtomicBool::new(true));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay_tx = spawn_toggleable_relay(
        &relay_sock,
        sk,
        kid,
        Arc::clone(&approve_flag),
        Arc::clone(&observed),
    )
    .await?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");

    let create_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "profile",
            "create",
            "acme",
            "--backend",
            "local",
            "--backup-mode",
            "crypto-shred",
            "--local-target",
            &format!("disk1={}", local1.display()),
            "--local-target",
            &format!("disk2={}", local2.display()),
            "--ssh-target",
            &format!("nas=backup@nas.test:{}", ssh_dir.display()),
            "--rclone-target",
            "gdrive=mockremote:acme-backups",
            "--keys-dir",
            &keys_dir.display().to_string(),
            "--approver-socket",
            &relay_sock.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        create_out.status.success(),
        "profile create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let create_json: serde_json::Value = serde_json::from_slice(&create_out.stdout)?;
    assert_eq!(create_json["profile"], "acme");
    assert_eq!(create_json["backend"], "local");
    let cfg_path = PathBuf::from(
        create_json["config_path"]
            .as_str()
            .ok_or("no config_path")?,
    );
    let k_profile_path = PathBuf::from(
        create_json["local_key_path"]
            .as_str()
            .ok_or("no local_key_path")?,
    );
    assert_eq!(
        std::fs::metadata(&cfg_path)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&k_profile_path)?.permissions().mode() & 0o777,
        0o600
    );

    let dup_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["profile", "create", "acme", "--backend", "local"])
        .output()?;
    assert!(!dup_out.status.success());

    let master_key = VaultMasterKey::generate()?;
    let mut daemon = start_acme_daemon(&cfg_path, &shim_bin, &master_key).await?;

    let mut set_child = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "--profile",
            "acme",
            "secret",
            "set",
            "prod-api",
            "--value-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = set_child.stdin.take() {
        writeln!(stdin, "SUPER_SECRET_PROD_API_KEY_999")?;
    }
    assert!(set_child.wait_with_output()?.status.success());

    let sops_file = tmp.path().join("secrets.yaml");
    std::fs::write(&sops_file, b"encrypted-sops-stub")?;
    let bogus_sops = shim_bin.join("missing-sops");
    let sops_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .env("SOPS_BIN", &bogus_sops)
        .args([
            "--profile",
            "acme",
            "secret",
            "import-sops",
            &sops_file.display().to_string(),
            "--sops-bin",
            &shim_bin.join("fake-sops").display().to_string(),
        ])
        .output()?;
    assert!(
        sops_out.status.success(),
        "import-sops failed: {}",
        String::from_utf8_lossy(&sops_out.stderr)
    );
    let sops_stdout = String::from_utf8(sops_out.stdout)?;
    assert!(sops_stdout.contains("stripe_sops_key"));
    assert!(!sops_stdout.contains("sk_live_sops_secret_123"));
    let import_with_env = |sops_bin: &Path| {
        latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
            .env("SOPS_BIN", sops_bin)
            .args([
                "--profile",
                "acme",
                "secret",
                "import-sops",
                &sops_file.display().to_string(),
            ])
            .output()
    };
    let env_out = import_with_env(&shim_bin.join("fake-sops"))?;
    assert!(env_out.status.success(), "{env_out:?}");
    let missing_out = import_with_env(&bogus_sops)?;
    assert!(!missing_out.status.success());
    assert!(String::from_utf8(missing_out.stderr)?.contains("missing-sops"));

    let list_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "secret", "list"])
        .output()?;
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8(list_out.stdout)?;
    assert!(list_stdout.contains("prod-api"));
    assert!(list_stdout.contains("stripe_sops_key"));
    assert!(list_stdout.contains("db_sops_pass"));
    assert!(!list_stdout.contains("SUPER_SECRET_PROD_API_KEY_999"));
    assert!(!list_stdout.contains("sk_live_sops_secret_123"));

    let plist_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["profile", "list", "--json"])
        .output()?;
    assert!(plist_out.status.success());
    let plist_json: serde_json::Value = serde_json::from_slice(&plist_out.stdout)?;
    let acme_entry = plist_json
        .as_array()
        .and_then(|arr| arr.iter().find(|e| e["profile"] == "acme"))
        .ok_or("acme missing from profile list")?;
    assert_eq!(acme_entry["running"], true);
    assert_eq!(acme_entry["locked"], false);

    let bad_hdr = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .env("FAKE_AGE_EMIT_CLASSICAL", "1")
        .args(["--profile", "acme", "backup", "run"])
        .output()?;
    assert!(!bad_hdr.status.success());
    assert!(
        String::from_utf8_lossy(&bad_hdr.stderr).contains("non-post-quantum"),
        "expected PQ-only rejection, got: {}",
        String::from_utf8_lossy(&bad_hdr.stderr)
    );

    let bkup_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .env("FAKE_RCLONE_MD5_ONLY", "1")
        .args(["--profile", "acme", "backup", "run", "--json"])
        .output()?;
    assert!(
        bkup_out.status.success(),
        "backup run failed: {}",
        String::from_utf8_lossy(&bkup_out.stderr)
    );
    let bkup_json: serde_json::Value = serde_json::from_slice(&bkup_out.stdout)?;
    assert_eq!(bkup_json["items_restored_verified"], 3);
    assert_eq!(bkup_json["uploads"].as_array().map(Vec::len), Some(4));

    let blist_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "list", "--json"])
        .output()?;
    assert!(blist_out.status.success());
    let blist_json: serde_json::Value = serde_json::from_slice(&blist_out.stdout)?;
    assert_eq!(blist_json.as_array().map(Vec::len), Some(4));
    for target_inv in blist_json.as_array().ok_or("expected array")? {
        assert_eq!(target_inv["stamps"].as_array().map(Vec::len), Some(1));
    }

    for name in ["prod-api", "stripe_sops_key", "db_sops_pass"] {
        assert!(
            latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
                .args(["--profile", "acme", "secret", "delete", name])
                .output()?
                .status
                .success()
        );
    }
    let restore_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "--profile",
            "acme",
            "backup",
            "restore",
            "latest",
            "--from",
            "nas",
            "--identity",
            &k_profile_path.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        restore_out.status.success(),
        "backup restore failed: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    let restore_json: serde_json::Value = serde_json::from_slice(&restore_out.stdout)?;
    assert_eq!(restore_json["items_imported"], 3);

    let purge_dry = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "purge", "--dry-run"])
        .output()?;
    assert!(purge_dry.status.success());

    approve_flag.store(false, Ordering::SeqCst);
    let purge_denied = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "purge"])
        .output()?;
    assert!(!purge_denied.status.success());
    assert_eq!(std::fs::read_dir(&local1)?.count(), 2);

    approve_flag.store(true, Ordering::SeqCst);
    let prompts_before = observed.lock().await.len();
    let purge_cooldown = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "purge"])
        .output()?;
    assert!(!purge_cooldown.status.success());
    assert!(String::from_utf8(purge_cooldown.stderr)?.contains("admin approval cooldown"));
    assert_eq!(observed.lock().await.len(), prompts_before);
    assert_eq!(std::fs::read_dir(&local1)?.count(), 2);

    stop_daemon(daemon).await;
    daemon = start_acme_daemon(&cfg_path, &shim_bin, &master_key)
        .await
        .map_err(|e| format!("restart after purge cooldown: {e}"))?;
    let purge_ok = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "purge", "--json"])
        .output()?;
    assert!(
        purge_ok.status.success(),
        "approved backup purge failed: {}",
        String::from_utf8_lossy(&purge_ok.stderr)
    );
    assert_eq!(std::fs::read_dir(&local1)?.count(), 0);
    assert_eq!(std::fs::read_dir(&local2)?.count(), 0);
    assert_eq!(std::fs::read_dir(&ssh_dir)?.count(), 0);
    assert_eq!(
        std::fs::read_dir(rclone_root.join("acme-backups"))?.count(),
        0
    );

    assert!(
        latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
            .args(["--profile", "acme", "backup", "run"])
            .output()?
            .status
            .success()
    );
    let handover_bundle = tmp.path().join("acme-handover.age");
    let handover_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "profile",
            "handover",
            "acme",
            "--export-to",
            "age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            &handover_bundle.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        handover_out.status.success(),
        "profile handover failed: {}",
        String::from_utf8_lossy(&handover_out.stderr)
    );
    let handover_text = String::from_utf8(handover_out.stdout)?;
    assert!(!handover_text.contains("SUPER_SECRET_PROD_API_KEY_999"));
    assert!(handover_bundle.exists());
    assert_eq!(
        std::fs::metadata(&handover_bundle)?.permissions().mode() & 0o777,
        0o600
    );

    assert!(
        latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
            .args(["profile", "destroy", "acme", "--dry-run"])
            .output()?
            .status
            .success()
    );
    assert!(cfg_path.exists());

    approve_flag.store(false, Ordering::SeqCst);
    let destroy_denied = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["profile", "destroy", "acme"])
        .output()?;
    assert!(!destroy_denied.status.success());
    assert!(cfg_path.exists());
    assert!(k_profile_path.exists());

    stop_daemon(daemon).await;
    daemon = start_acme_daemon(&cfg_path, &shim_bin, &master_key)
        .await
        .map_err(|e| format!("restart before destroy: {e}"))?;
    approve_flag.store(true, Ordering::SeqCst);
    let destroy_ok = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["profile", "destroy", "acme", "--json"])
        .output()?;
    assert!(
        destroy_ok.status.success(),
        "approved profile destroy failed: {}",
        String::from_utf8_lossy(&destroy_ok.stderr)
    );
    assert!(!cfg_path.exists());
    assert!(!k_profile_path.exists());
    assert_eq!(std::fs::read_dir(&local1)?.count(), 0);
    assert_eq!(std::fs::read_dir(&local2)?.count(), 0);
    assert_eq!(std::fs::read_dir(&ssh_dir)?.count(), 0);
    assert_eq!(
        std::fs::read_dir(rclone_root.join("acme-backups"))?.count(),
        0
    );

    {
        let obs = observed.lock().await;
        assert!(obs.iter().any(|p| p.host.name.ends_with(" [acme]")));
        let destroy_payload = obs
            .iter()
            .find(|p| p.capability.id.as_str() == "latch.admin.destroy_profile")
            .ok_or("missing destroy_profile approval payload")?;
        assert!(destroy_payload.capability.target.contains("profile:acme"));
        assert!(
            destroy_payload
                .capability
                .target
                .contains(&local1.display().to_string())
        );
        assert!(
            destroy_payload
                .capability
                .target
                .contains(&k_profile_path.display().to_string())
        );
        assert!(
            obs.iter()
                .any(|p| p.capability.id.as_str() == "latch.admin.purge_backups")
        );
        assert!(
            obs.iter()
                .any(|p| p.capability.id.as_str() == "latch.admin.handover_export")
        );
    }

    daemon.shutdown().await;

    assert!(
        latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
            .args([
                "profile",
                "create",
                "beta",
                "--backend",
                "local",
                "--keys-dir",
                &keys_dir.display().to_string(),
                "--approver-socket",
                &relay_sock.display().to_string(),
            ])
            .output()?
            .status
            .success()
    );
    let beta_cfg = home.join(".config/latch/profiles/beta/latch.toml");
    assert!(beta_cfg.exists());

    let no_daemon_destroy = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["profile", "destroy", "beta"])
        .output()?;
    assert!(!no_daemon_destroy.status.success());
    assert!(beta_cfg.exists());

    let personal_rt = xdg_runtime.join("latch");
    std::fs::create_dir_all(&personal_rt)?;
    let personal_cfg = DaemonConfig {
        config_version: 2,
        approvers: vec![ApproverConfig::RelaySocket {
            name: "relay".to_owned(),
            socket: relay_sock.clone(),
        }],
        vaults: Vec::new(),
        daemon: DaemonSection {
            agent_socket: personal_rt.join("agent.sock"),
            browser_socket: Some(personal_rt.join("browser.sock")),
            admin_socket: personal_rt.join("admin.sock"),
            ssh_agent_socket: Some(personal_rt.join("ssh-agent.sock")),
            reverse_proxy_addr: Some("127.0.0.1:0".parse()?),
            forward_proxy_addr: Some("127.0.0.1:0".parse()?),
            vault_db_path: tmp.path().join("personal-vault.sqlite"),
            audit_log_path: tmp.path().join("personal-audit.jsonl"),
            audit_head_path: tmp.path().join("personal-audit.head"),
            keys_dirs: vec![keys_dir.clone()],
            backup_dir: None,
            user: "alice".to_owned(),
            hostname: "macbook-pro".to_owned(),
            machine_id: b64::encode(&[0x77u8; 32]),
            browser_cookie_socket: None,
            allow_synced_passkeys: false,
            allow_loopback_http: false,
            blocked_env_prefixes: latch_daemon::config::default_blocked_env_prefixes(),
            default_adhoc_route_tier: ApprovalTier::SignedApproval,
            default_inject_file_tier: ApprovalTier::SignedApproval,
            default_credential_helper_tier: ApprovalTier::SignedApproval,
            allow_non_root_keys_dir: true,
            allow_debugger_attach: true,
            allow_loopback_proxy_targets: true,
            strict_forward_proxy: true,
            global_oauth_capture_guard: false,
            allowlisted_tunnel_hosts: Vec::new(),
            agent_allowed_uids: Vec::new(),
            ssh_allowed_uids: Vec::new(),
            browser_allowed_uids: Vec::new(),
            admin_allowed_uids: Vec::new(),
            agent_socket_group: None,
            agent_socket_mode: Some(0o600),
            ssh_socket_mode: Some(0o600),
            unseal_mode: None,
            age_se_identity_path: None,
            sealed_master_key_path: None,
            age_bin: Some(shim_bin.join("age")),
            profile: None,
            allow_vault_browser_fill: false,
            default_browser_fill_tier: ApprovalTier::SignedApproval,
            default_vault_exec_tier: ApprovalTier::SignedApproval,
            capture_exec_approval_tier: ApprovalTier::Auto,
            capture_save_approval_tier: ApprovalTier::Auto,
            generate_login_approval_tier: ApprovalTier::Auto,
            generate_alias_approval_tier: ApprovalTier::Auto,
            auto_sync_interval_secs: None,
        },
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: Vec::new(),
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let personal_daemon = LatchDaemon::start(
        personal_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;

    let fallback_destroy = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["profile", "destroy", "beta"])
        .output()?;
    assert!(
        fallback_destroy.status.success(),
        "fallback personal-daemon destroy failed: {}",
        String::from_utf8_lossy(&fallback_destroy.stderr)
    );
    assert!(!beta_cfg.exists());

    personal_daemon.shutdown().await;
    let _ = relay_tx.send(());
    Ok(())
}

#[cfg(feature = "backup")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s1_s10_s11_s14_s15_s16_cli_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_runtime = tmp.path().join("run");
    let shim_bin = tmp.path().join("shims");
    let rclone_root = tmp.path().join("rclone-root");
    let shared_backup_dir = tmp.path().join("shared-backups");
    let keys_dir = tmp.path().join("keys");
    let relay_sock = tmp.path().join("relay-elevation.sock");

    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&xdg_runtime)?;
    std::fs::create_dir_all(&rclone_root)?;
    std::fs::create_dir_all(&shared_backup_dir)?;

    install_test_shims(&shim_bin)?;
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let approve_flag = Arc::new(AtomicBool::new(true));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay_tx = spawn_toggleable_relay(
        &relay_sock,
        sk,
        kid,
        Arc::clone(&approve_flag),
        Arc::clone(&observed),
    )
    .await?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");

    let create_acme = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .env("USER", "")
        .env("LOGNAME", "alice-ci")
        .args([
            "profile",
            "create",
            "acme",
            "--backend",
            "local",
            "--backup-mode",
            "crypto-shred",
            "--local-target",
            &format!("disk={}", shared_backup_dir.display()),
            "--keys-dir",
            &keys_dir.display().to_string(),
            "--approver-socket",
            &relay_sock.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        create_acme.status.success(),
        "create acme failed: {}",
        String::from_utf8_lossy(&create_acme.stderr)
    );
    let acme_json: serde_json::Value = serde_json::from_slice(&create_acme.stdout)?;
    let acme_cfg_path = PathBuf::from(acme_json["config_path"].as_str().ok_or("no cfg")?);
    let acme_key_path = PathBuf::from(acme_json["local_key_path"].as_str().ok_or("no key")?);
    let mut acme_cfg = DaemonConfig::load_from_path(&acme_cfg_path)?;
    assert_eq!(acme_cfg.daemon.user, "alice-ci");

    let create_prod = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .env("USER", "bob-ci")
        .args([
            "profile",
            "create",
            "acme-prod",
            "--backend",
            "local",
            "--backup-mode",
            "crypto-shred",
            "--local-target",
            &format!("disk={}", shared_backup_dir.display()),
            "--keys-dir",
            &keys_dir.display().to_string(),
            "--approver-socket",
            &relay_sock.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(create_prod.status.success());
    let prod_json: serde_json::Value = serde_json::from_slice(&create_prod.stdout)?;
    let prod_cfg_path = PathBuf::from(prod_json["config_path"].as_str().ok_or("no prod cfg")?);

    let mismatch_destroy = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "profile",
            "destroy",
            "acme",
            "--config",
            &prod_cfg_path.display().to_string(),
        ])
        .output()?;
    assert!(!mismatch_destroy.status.success());
    assert!(
        String::from_utf8_lossy(&mismatch_destroy.stderr).contains("belongs to profile"),
        "expected profile mismatch error, got: {}",
        String::from_utf8_lossy(&mismatch_destroy.stderr)
    );
    assert!(acme_cfg_path.exists());
    assert!(prod_cfg_path.exists());

    acme_cfg.daemon.allow_non_root_keys_dir = true;
    acme_cfg.daemon.age_bin = Some(shim_bin.join("age"));
    acme_cfg.daemon.reverse_proxy_addr = Some("127.0.0.1:0".parse()?);
    acme_cfg.daemon.forward_proxy_addr = Some("127.0.0.1:0".parse()?);
    let daemon = LatchDaemon::start(
        acme_cfg,
        Some(acme_cfg_path.clone()),
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;

    let mut set1 = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "--profile",
            "acme",
            "secret",
            "set",
            "svc-cred",
            "--username",
            "svc-user",
            "--password-stdin",
            "--field-stdin",
            "api_token",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = set1.stdin.take() {
        writeln!(stdin, "pw-initial")?;
        writeln!(stdin, "tok-from-stdin")?;
    }
    assert!(set1.wait_with_output()?.status.success());

    let mut set2 = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "--profile",
            "acme",
            "secret",
            "set",
            "svc-cred",
            "--field-stdin",
            "webhook_secret",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = set2.stdin.take() {
        writeln!(stdin, "whsec-stdin")?;
    }
    assert!(set2.wait_with_output()?.status.success());

    let list_sec = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "secret", "list"])
        .output()?;
    let list_sec_text = String::from_utf8(list_sec.stdout)?;
    assert!(list_sec_text.contains("api_token"));
    assert!(list_sec_text.contains("webhook_secret"));
    assert!(!list_sec_text.contains("tok-from-stdin"));
    assert!(!list_sec_text.contains("whsec-stdin"));

    let classical_key = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    let handover_classical_out = tmp.path().join("handover-classical.age");
    let rejected_handover = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "profile",
            "handover",
            "acme",
            "--export-to",
            classical_key,
            &handover_classical_out.display().to_string(),
        ])
        .output()?;
    assert!(!rejected_handover.status.success());
    assert!(!handover_classical_out.exists());

    let allowed_handover = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "profile",
            "handover",
            "acme",
            "--export-to",
            classical_key,
            &handover_classical_out.display().to_string(),
            "--allow-classical-recipient",
        ])
        .output()?;
    assert!(
        allowed_handover.status.success(),
        "classical opt-in handover failed: {}",
        String::from_utf8_lossy(&allowed_handover.stderr)
    );
    assert!(handover_classical_out.exists());

    let run_bk = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "run"])
        .output()?;
    assert!(run_bk.status.success());

    let prod_b = shared_backup_dir.join("latch-vault-acme-prod-20261211T160000Z.backup");
    let prod_k = shared_backup_dir.join("latch-vault-acme-prod-20261211T160000Z.key.age");
    std::fs::write(&prod_b, b"acme-prod-backup-bytes")?;
    std::fs::write(&prod_k, b"acme-prod-key-bytes")?;

    let older_acme_b = shared_backup_dir.join("latch-vault-acme-20200101T000000Z.backup");
    let older_acme_k = shared_backup_dir.join("latch-vault-acme-20200101T000000Z.key.age");
    std::fs::write(&older_acme_b, b"old-acme-backup")?;
    std::fs::write(&older_acme_k, b"old-acme-key")?;

    let incomplete_new_acme_b = shared_backup_dir.join("latch-vault-acme-20991231T235959Z.backup");
    std::fs::write(&incomplete_new_acme_b, b"partial-failed-upload")?;

    let acme_list = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "list", "--json"])
        .output()?;
    assert!(acme_list.status.success());
    let acme_list_text = String::from_utf8(acme_list.stdout)?;
    assert!(!acme_list_text.contains("acme-prod"));
    assert!(!acme_list_text.contains("20261211T160000Z"));

    let bad_restore = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "--profile",
            "acme",
            "backup",
            "restore",
            "../escape",
            "--from",
            "disk",
            "--identity",
            &acme_key_path.display().to_string(),
        ])
        .output()?;
    assert!(!bad_restore.status.success());
    assert!(
        String::from_utf8_lossy(&bad_restore.stderr).contains("invalid backup stamp"),
        "expected invalid stamp error, got: {}",
        String::from_utf8_lossy(&bad_restore.stderr)
    );

    let prune_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "prune", "--keep", "1"])
        .output()?;
    assert!(
        prune_out.status.success(),
        "prune failed: {}",
        String::from_utf8_lossy(&prune_out.stderr)
    );
    assert!(!older_acme_b.exists());
    assert!(!older_acme_k.exists());
    assert!(prod_b.exists());
    assert!(prod_k.exists());

    let restore_ok = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "--profile",
            "acme",
            "backup",
            "restore",
            "latest",
            "--from",
            "disk",
            "--identity",
            &acme_key_path.display().to_string(),
        ])
        .output()?;
    assert!(
        restore_ok.status.success(),
        "restore latest failed after prune: {}",
        String::from_utf8_lossy(&restore_ok.stderr)
    );
    assert!(prod_b.exists());
    assert!(prod_k.exists());

    let purge_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "purge"])
        .output()?;
    assert!(purge_out.status.success());
    assert!(prod_b.exists());
    assert!(prod_k.exists());

    let destroy_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["profile", "destroy", "acme"])
        .output()?;
    assert!(destroy_out.status.success());
    assert!(prod_b.exists());
    assert!(prod_k.exists());

    daemon.shutdown().await;
    let _ = relay_tx.send(());
    Ok(())
}

fn install_service_shims(bin_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(bin_dir)?;
    write_executable(
        &bin_dir.join("launchctl"),
        r#"#!/bin/sh
dir="$FAKE_SERVICE_DIR"
printf '%s\n' "$*" >> "$dir/launchctl.log"
case "$1" in
  bootout)
    if [ "$FAKE_SERVICE_UNINSTALL_FAIL" = "1" ]; then
      echo "Boot-out failed: 1: Operation not permitted" >&2
      exit 1
    fi
    if [ -f "$dir/pid" ]; then
      kill "$(cat "$dir/pid")" 2>/dev/null
      rm -f "$dir/pid"
      exit 0
    fi
    echo "Boot-out failed: 3: No such process" >&2
    exit 3
    ;;
  bootstrap)
    plist="$3"
    [ -f "$plist" ] || exit 5
    args=$(awk '/<key>ProgramArguments<\/key>/ { f = 1; next } f && /<\/array>/ { exit } f && /<string>/ { sub(/.*<string>/, ""); sub(/<\/string>.*/, ""); print }' "$plist")
    set -f
    old_ifs=$IFS
    IFS='
'
    set -- $args
    IFS=$old_ifs
    "$@" >>"$dir/latchd.log" 2>&1 </dev/null &
    echo $! > "$dir/pid"
    exit 0
    ;;
esac
exit 1
"#,
    )?;
    write_executable(
        &bin_dir.join("systemctl"),
        r#"#!/bin/sh
dir="$FAKE_SERVICE_DIR"
printf '%s\n' "$*" >> "$dir/systemctl.log"
[ "$1" = "--user" ] || exit 1
shift
cmd="$1"
shift
now=""
if [ "$1" = "--now" ]; then
  now=1
  shift
fi
unit_file="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/$1"
stop_it() {
  if [ -f "$dir/pid" ]; then
    kill "$(cat "$dir/pid")" 2>/dev/null
    rm -f "$dir/pid"
    return 0
  fi
  return 5
}
case "$cmd" in
  daemon-reload) exit 0 ;;
  enable)
    [ -f "$unit_file" ] || exit 1
    if [ -n "$now" ]; then
      set -f
      set -- $(sed -n 's/^ExecStart=//p' "$unit_file")
      "$@" >>"$dir/latchd.log" 2>&1 </dev/null &
      echo $! > "$dir/pid"
    fi
    exit 0
    ;;
  stop) stop_it; exit $? ;;
  disable)
    if [ "$FAKE_SERVICE_UNINSTALL_FAIL" = "1" ]; then
      echo "Failed to disable unit: permission denied" >&2
      exit 1
    fi
    [ -n "$now" ] && stop_it
    exit 0
    ;;
esac
exit 1
"#,
    )?;
    write_executable(
        &bin_dir.join("age-plugin-se"),
        r#"#!/bin/sh
if [ "$FAKE_SE_FAIL" = "1" ]; then
  echo "age-plugin-se: error: The operation couldn't be completed. (OSStatus error -25308.)" >&2
  exit 1
fi
if [ "$1" = "keygen" ] && [ "$2" = "--pq" ]; then
  printf '# created: 2026-12-11T00:00:00Z\n'
  printf '# access control: none\n'
  printf '# public key: age1se1qt47vgsxn53m74zf6uqlkv2wy875g4e7e80a9rypep53c75lm0e4kfd7z2f\n'
  printf '# public key (post-quantum): age1tagpq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n'
  printf 'AGE-PLUGIN-SE-1FAKESECUREENCLAVEIDENTITY\n'
  exit 0
fi
echo "unexpected age-plugin-se args: $*" >&2
exit 1
"#,
    )?;
    Ok(())
}

struct ServicePidGuard(PathBuf);

impl Drop for ServicePidGuard {
    fn drop(&mut self) {
        if let Ok(pid) = std::fs::read_to_string(&self.0) {
            let _ = Command::new("kill").arg(pid.trim()).status();
        }
    }
}

fn wait_for(timeout: std::time::Duration, mut done: impl FnMut() -> bool) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if done() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    done()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "invoked by standalone latchd test shim"]
async fn latchd_test_helper() -> TestResult {
    let Ok(cfg_raw) = std::env::var("LATCH_TEST_LATCHD_CONFIG") else {
        return Ok(());
    };
    let cfg_path = PathBuf::from(cfg_raw);
    let cfg = DaemonConfig::load_from_path(&cfg_path)?;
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
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let handle = LatchDaemon::start(cfg, Some(cfg_path), unsealer, Vec::new()).await?;
    let shutdown_notify = Arc::clone(&handle.state().shutdown_notify);
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = shutdown_notify.notified() => {}
    }
    handle.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_start_stop_destroy_drive_one_service_definition() -> TestResult {
    let macos = cfg!(target_os = "macos");
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_runtime = tmp.path().join("run");
    let shim_bin = tmp.path().join("shims");
    let rclone_root = tmp.path().join("rclone-root");
    let svc_dir = tmp.path().join("svc");
    let keys_dir = tmp.path().join("keys");
    let relay_sock = tmp.path().join("relay-elevation.sock");
    for d in [&home, &xdg_runtime, &rclone_root, &svc_dir] {
        std::fs::create_dir_all(d)?;
    }
    install_test_shims(&shim_bin)?;
    install_service_shims(&shim_bin)?;
    let _pid_guard = ServicePidGuard(svc_dir.join("pid"));
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let approve_flag = Arc::new(AtomicBool::new(true));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay_tx = spawn_toggleable_relay(
        &relay_sock,
        sk,
        kid,
        Arc::clone(&approve_flag),
        Arc::clone(&observed),
    )
    .await?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let sibling_latchd = Path::new(latch_bin).with_file_name("latchd");
    let latchd_bin = if sibling_latchd.exists() {
        sibling_latchd
    } else {
        let test_exe = std::env::current_exe()?;
        let helper_latchd = shim_bin.join("latchd");
        write_executable(
            &helper_latchd,
            &format!(
                "#!/bin/sh\ncfg=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--config\" ]; then\n    cfg=\"$2\"\n    shift 2\n  else\n    shift\n  fi\ndone\nexec env LATCH_TEST_LATCHD_CONFIG=\"$cfg\" '{}' --ignored --exact latchd_test_helper --nocapture\n",
                test_exe.display()
            ),
        )?;
        helper_latchd
    };
    for tool in ["latch-approve-fido2", "fido2-assert", "fido2-token"] {
        write_executable(&shim_bin.join(tool), "#!/bin/sh\nexit 0\n")?;
    }
    let run = |args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root);
        cmd.env("FAKE_SERVICE_DIR", &svc_dir).args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output()
    };
    let uid = latch_platform::current_uid();

    let personal_start_missing = run(&["profile", "start", "personal"], &[])?;
    assert!(!personal_start_missing.status.success());
    assert!(String::from_utf8_lossy(&personal_start_missing.stderr).contains("config not found"));
    let personal_stop_idle = run(&["profile", "stop", "personal"], &[])?;
    assert!(
        personal_stop_idle.status.success(),
        "{}",
        String::from_utf8_lossy(&personal_stop_idle.stderr)
    );
    assert!(String::from_utf8_lossy(&personal_stop_idle.stdout).contains("was not running"));
    let personal_destroy = run(&["profile", "destroy", "personal"], &[])?;
    assert!(!personal_destroy.status.success());
    assert!(
        String::from_utf8_lossy(&personal_destroy.stderr)
            .contains("refusing to destroy reserved `personal` profile")
    );

    let bad_bw = run(
        &["profile", "create", "bw-bad", "--backend", "bitwarden"],
        &[],
    )?;
    assert!(!bad_bw.status.success());
    assert!(String::from_utf8_lossy(&bad_bw.stderr).contains("--bitwarden-url"));
    assert!(
        !home
            .join(".config/latch/profiles/bw-bad/latch.toml")
            .exists()
    );

    let created = run(
        &[
            "profile",
            "create",
            "svc",
            "--backend",
            "local",
            "--keys-dir",
            &keys_dir.display().to_string(),
            "--approver-socket",
            &relay_sock.display().to_string(),
            "--json",
        ],
        &[],
    )?;
    assert!(
        created.status.success(),
        "profile create failed: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    let created_json: serde_json::Value = serde_json::from_slice(&created.stdout)?;
    let cfg_path = PathBuf::from(
        created_json["config_path"]
            .as_str()
            .ok_or("no config_path")?,
    );
    let data_dir = PathBuf::from(created_json["data_dir"].as_str().ok_or("no data_dir")?);
    let mut cfg = DaemonConfig::load_from_path(&cfg_path)?;
    cfg.daemon.allow_non_root_keys_dir = true;
    cfg.daemon.reverse_proxy_addr = Some("127.0.0.1:0".parse()?);
    cfg.daemon.forward_proxy_addr = Some("127.0.0.1:0".parse()?);
    std::fs::write(&cfg_path, toml::to_string_pretty(&cfg)?)?;
    let canonical_cfg = std::fs::canonicalize(&cfg_path)?;

    let (service_path, service_label, manager_log) = if macos {
        (
            home.join("Library/LaunchAgents/dev.latch.daemon.svc.plist"),
            "dev.latch.daemon.svc",
            svc_dir.join("launchctl.log"),
        )
    } else {
        (
            home.join(".config/systemd/user/latchd-svc.service"),
            "latchd-svc.service",
            svc_dir.join("systemctl.log"),
        )
    };
    let identity_path = data_dir.join("se-identity.txt");
    let sealed_path = data_dir.join("master-key.age");

    if macos {
        let locked_screen = run(&["profile", "start", "svc"], &[("FAKE_SE_FAIL", "1")])?;
        assert!(!locked_screen.status.success());
        let stderr = String::from_utf8_lossy(&locked_screen.stderr);
        assert!(stderr.contains("-25308"), "{stderr}");
        assert!(
            stderr.contains("unlock the Mac screen once and retry, or pass --no-se"),
            "{stderr}"
        );
        assert!(!identity_path.exists());
        assert!(!sealed_path.exists());
        assert!(!service_path.exists());
        let untouched = DaemonConfig::load_from_path(&cfg_path)?;
        assert!(untouched.daemon.sealed_master_key_path.is_none());
        assert!(untouched.daemon.age_se_identity_path.is_none());
    }

    let started = run(&["profile", "start", "svc", "--json"], &[])?;
    assert!(
        started.status.success(),
        "profile start failed: {}\nlatchd log:\n{}",
        String::from_utf8_lossy(&started.stderr),
        std::fs::read_to_string(svc_dir.join("latchd.log")).unwrap_or_default()
    );
    let started_json: serde_json::Value = serde_json::from_slice(&started.stdout)?;
    assert_eq!(started_json["profile"], "svc");
    assert_eq!(started_json["running"], true);
    assert_eq!(started_json["locked"], !macos);
    assert_eq!(started_json["secure_enclave"], macos);
    assert_eq!(started_json["secure_enclave_provisioned"], macos);
    assert_eq!(started_json["service_label"], service_label);
    assert_eq!(
        started_json["service_path"],
        service_path.display().to_string()
    );
    assert_eq!(
        started_json["config_path"],
        canonical_cfg.display().to_string()
    );
    assert_eq!(
        started_json["agent_socket"],
        cfg.daemon.agent_socket.display().to_string()
    );
    for key in ["reverse_proxy_addr", "forward_proxy_addr"] {
        let addr = started_json[key].as_str().ok_or("missing proxy addr")?;
        assert!(
            addr.starts_with("127.0.0.1:") && !addr.ends_with(":0"),
            "{addr}"
        );
    }
    assert_eq!(
        std::fs::metadata(&service_path)?.permissions().mode() & 0o777,
        0o600
    );
    let definition = std::fs::read_to_string(&service_path)?;
    let canonical_latchd = std::fs::canonicalize(&latchd_bin)?;
    if macos {
        assert!(definition.contains(&format!(
            "<key>ProgramArguments</key>\n\t<array>\n\t\t<string>{}</string>\n\t\t<string>--config</string>\n\t\t<string>{}</string>\n\t</array>",
            canonical_latchd.display(),
            canonical_cfg.display()
        )));
        assert!(definition.contains(&format!("<key>{}</key>", sealed_path.display())));
        assert!(definition.contains(&format!(
            "<key>PATH</key>\n\t\t<string>{}:/usr/bin:/bin</string>",
            shim_bin.display()
        )));
        for p in [&identity_path, &sealed_path] {
            assert_eq!(std::fs::metadata(p)?.permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(
            std::fs::metadata(&cfg_path)?.permissions().mode() & 0o777,
            0o600
        );
        let sealed_cfg = DaemonConfig::load_from_path(&cfg_path)?;
        assert_eq!(
            sealed_cfg.daemon.sealed_master_key_path.as_deref(),
            Some(sealed_path.as_path())
        );
        assert_eq!(
            sealed_cfg.daemon.age_se_identity_path.as_deref(),
            Some(identity_path.as_path())
        );
        assert!(sealed_cfg.daemon.allow_non_root_keys_dir);
        assert!(
            std::fs::read_to_string(&manager_log)?
                .contains(&format!("bootstrap gui/{uid} {}", service_path.display()))
        );
    } else {
        assert!(definition.contains(&format!(
            "ExecStart={} --config {}\n",
            canonical_latchd.display(),
            canonical_cfg.display()
        )));
        let log = std::fs::read_to_string(&manager_log)?;
        assert!(log.contains("--user daemon-reload"));
        assert!(log.contains("--user enable --now latchd-svc.service"));
    }

    let listed = run(&["profile", "list", "--json"], &[])?;
    assert!(listed.status.success());
    let listed_json: serde_json::Value = serde_json::from_slice(&listed.stdout)?;
    let entries = listed_json.as_array().ok_or("profile list not an array")?;
    let svc_entry = entries
        .iter()
        .find(|e| e["profile"] == "svc")
        .ok_or("svc missing from profile list")?;
    assert_eq!(svc_entry["running"], true);
    assert_eq!(svc_entry["locked"], !macos);
    let personal_entry = entries
        .iter()
        .find(|e| e["profile"] == "personal")
        .ok_or("personal missing from profile list")?;
    assert!(personal_entry["config_path"].is_null());

    let stopped = run(&["profile", "stop", "svc", "--json"], &[])?;
    assert!(
        stopped.status.success(),
        "profile stop failed: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    let stopped_json: serde_json::Value = serde_json::from_slice(&stopped.stdout)?;
    assert_eq!(stopped_json["stopped"], true);
    assert_eq!(stopped_json["shutdown_sent"], true);
    assert_eq!(stopped_json["service_label"], service_label);
    assert!(std::os::unix::net::UnixStream::connect(&cfg.daemon.agent_socket).is_err());
    assert!(service_path.exists());
    let stop_line = if macos {
        format!("bootout gui/{uid} {}", service_path.display())
    } else {
        "--user stop latchd-svc.service".to_owned()
    };
    assert!(std::fs::read_to_string(&manager_log)?.contains(&stop_line));

    let stopped_again = run(&["profile", "stop", "svc"], &[])?;
    assert!(stopped_again.status.success());
    assert!(String::from_utf8_lossy(&stopped_again.stdout).contains("was not running"));

    let restarted = run(&["profile", "start", "svc", "--json"], &[])?;
    assert!(
        restarted.status.success(),
        "profile restart failed: {}",
        String::from_utf8_lossy(&restarted.stderr)
    );
    let restarted_json: serde_json::Value = serde_json::from_slice(&restarted.stdout)?;
    assert_eq!(restarted_json["secure_enclave_provisioned"], false);
    assert_eq!(restarted_json["locked"], !macos);

    let failed_uninstall = run(
        &["profile", "destroy", "svc"],
        &[("FAKE_SERVICE_UNINSTALL_FAIL", "1")],
    )?;
    assert!(!failed_uninstall.status.success());
    assert!(
        cfg_path.exists(),
        "config must not be deleted on uninstall error"
    );
    assert!(
        data_dir.exists(),
        "data dir must not be deleted on uninstall error"
    );

    let restarted_again = run(&["profile", "start", "svc", "--json"], &[])?;
    assert!(
        restarted_again.status.success(),
        "profile restart after failed uninstall failed: {}",
        String::from_utf8_lossy(&restarted_again.stderr)
    );

    let destroyed = run(&["profile", "destroy", "svc", "--json"], &[])?;
    assert!(
        destroyed.status.success(),
        "profile destroy failed: {}",
        String::from_utf8_lossy(&destroyed.stderr)
    );
    assert!(!service_path.exists());
    assert!(!cfg_path.exists());
    assert!(!data_dir.exists());
    let uninstall_line = if macos {
        format!("bootout gui/{uid} {}", service_path.display())
    } else {
        "--user disable --now latchd-svc.service".to_owned()
    };
    let manager_calls = std::fs::read_to_string(&manager_log)?;
    assert!(
        manager_calls
            .lines()
            .last()
            .is_some_and(|l| { l == uninstall_line || (!macos && l == "--user daemon-reload") })
    );
    assert!(manager_calls.contains(&uninstall_line));
    assert!(wait_for(std::time::Duration::from_secs(5), || {
        std::os::unix::net::UnixStream::connect(&cfg.daemon.agent_socket).is_err()
    }));

    let init_started = run(
        &[
            "init",
            "--yes",
            "--approver",
            "none",
            "--unseal",
            "passphrase",
            "--start",
            "--json",
        ],
        &[],
    )?;
    assert!(
        init_started.status.success(),
        "latch init --start failed: {}\nlatchd log:\n{}",
        String::from_utf8_lossy(&init_started.stderr),
        std::fs::read_to_string(svc_dir.join("latchd.log")).unwrap_or_default()
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init_started.stdout)?;
    assert_eq!(init_json["profile"], "personal");
    assert_eq!(init_json["service"]["profile"], "personal");
    assert_eq!(init_json["service"]["running"], true);
    let personal_status = run(&["status", "--json"], &[])?;
    assert!(
        personal_status.status.success(),
        "personal status failed: {}",
        String::from_utf8_lossy(&personal_status.stderr)
    );
    let personal_stopped = run(&["profile", "stop", "personal", "--json"], &[])?;
    assert!(
        personal_stopped.status.success(),
        "personal stop failed: {}",
        String::from_utf8_lossy(&personal_stopped.stderr)
    );
    let personal_stopped_json: serde_json::Value =
        serde_json::from_slice(&personal_stopped.stdout)?;
    assert_eq!(personal_stopped_json["profile"], "personal");
    assert_eq!(personal_stopped_json["stopped"], true);

    let _ = relay_tx.send(());
    Ok(())
}

#[test]
fn profile_create_bitwarden_email_flag_and_omission_note() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_runtime = tmp.path().join("run");
    let shim_bin = tmp.path().join("shims");
    let rclone_root = tmp.path().join("rclone-root");
    for d in [&home, &xdg_runtime, &shim_bin, &rclone_root] {
        std::fs::create_dir_all(d)?;
    }
    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let run = |args: &[&str]| {
        latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
            .args(args)
            .output()
    };

    let bad = run(&[
        "profile",
        "create",
        "local-bad",
        "--backend",
        "local",
        "--bitwarden-email",
        "alice@example.com",
    ])?;
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("--bitwarden-email"));

    let with_email = run(&[
        "profile",
        "create",
        "bw-with-email",
        "--backend",
        "bitwarden",
        "--bitwarden-url",
        "https://vault.example",
        "--bitwarden-email",
        "bob@example.com",
        "--json",
    ])?;
    assert!(
        with_email.status.success(),
        "{}",
        String::from_utf8_lossy(&with_email.stderr)
    );
    let with_json: serde_json::Value = serde_json::from_slice(&with_email.stdout)?;
    assert!(with_json.get("note").is_none());
    let with_cfg = DaemonConfig::load_from_path(Path::new(
        with_json["config_path"].as_str().ok_or("config_path")?,
    ))?;
    assert_eq!(
        with_cfg
            .bitwarden
            .as_ref()
            .and_then(|bw| bw.email.as_deref()),
        Some("bob@example.com")
    );

    let without_email = run(&[
        "profile",
        "create",
        "bw-no-email",
        "--backend",
        "bitwarden",
        "--bitwarden-url",
        "https://vault.example",
        "--json",
    ])?;
    assert!(
        without_email.status.success(),
        "{}",
        String::from_utf8_lossy(&without_email.stderr)
    );
    let without_json: serde_json::Value = serde_json::from_slice(&without_email.stdout)?;
    let note = without_json["note"]
        .as_str()
        .ok_or("expected omission note in profile create JSON")?;
    assert!(note.contains("[bitwarden].email"), "{note}");
    assert!(note.contains("latch vault sync"), "{note}");
    let without_cfg = DaemonConfig::load_from_path(Path::new(
        without_json["config_path"].as_str().ok_or("config_path")?,
    ))?;
    assert_eq!(
        without_cfg
            .bitwarden
            .as_ref()
            .and_then(|bw| bw.email.as_deref()),
        None
    );

    let without_email_text = run(&[
        "profile",
        "create",
        "bw-no-email-text",
        "--backend",
        "bitwarden",
        "--bitwarden-url",
        "https://vault.example",
    ])?;
    assert!(
        without_email_text.status.success(),
        "{}",
        String::from_utf8_lossy(&without_email_text.stderr)
    );
    let text = String::from_utf8_lossy(&without_email_text.stdout);
    assert!(text.contains("[bitwarden].email"), "{text}");
    assert!(text.contains("latch vault sync"), "{text}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_start_stop_personal_honors_latch_config_and_aborts_when_socket_stays_open()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_runtime = tmp.path().join("run");
    let shim_bin = tmp.path().join("shims");
    let rclone_root = tmp.path().join("rclone-root");
    let svc_dir = tmp.path().join("svc");
    for d in [&home, &xdg_runtime, &rclone_root, &svc_dir] {
        std::fs::create_dir_all(d)?;
    }
    install_test_shims(&shim_bin)?;
    install_service_shims(&shim_bin)?;
    let _pid_guard = ServicePidGuard(svc_dir.join("pid"));

    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let sibling_latchd = Path::new(latch_bin).with_file_name("latchd");
    if !sibling_latchd.exists() {
        let test_exe = std::env::current_exe()?;
        write_executable(
            &shim_bin.join("latchd"),
            &format!(
                "#!/bin/sh\ncfg=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--config\" ]; then\n    cfg=\"$2\"\n    shift 2\n  else\n    shift\n  fi\ndone\nexec env LATCH_TEST_LATCHD_CONFIG=\"$cfg\" '{}' --ignored --exact latchd_test_helper --nocapture\n",
                test_exe.display()
            ),
        )?;
    }

    let run = |args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root);
        cmd.env("FAKE_SERVICE_DIR", &svc_dir).args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output()
    };

    let custom_cfg = tmp.path().join("alt-personal/latch.toml");
    let custom_cfg_arg = custom_cfg.display().to_string();
    let inited = run(
        &[
            "init",
            "--yes",
            "--approver",
            "none",
            "--unseal",
            "passphrase",
            "--config",
            &custom_cfg_arg,
        ],
        &[],
    )?;
    assert!(
        inited.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&inited.stderr)
    );
    assert!(
        !home.join(".config/latch/latch.toml").exists(),
        "default personal config must not exist for this test"
    );
    let alt_rt = tmp.path().join("alt-run");
    std::fs::create_dir_all(&alt_rt)?;
    let mut parsed_cfg = DaemonConfig::load_from_path(&custom_cfg)?;
    parsed_cfg.daemon.agent_socket = alt_rt.join("agent.sock");
    parsed_cfg.daemon.admin_socket = alt_rt.join("admin.sock");
    parsed_cfg.daemon.ssh_agent_socket = Some(alt_rt.join("ssh-agent.sock"));
    std::fs::write(&custom_cfg, toml::to_string_pretty(&parsed_cfg)?)?;
    let canonical_custom = std::fs::canonicalize(&custom_cfg)?;

    let started = run(
        &["profile", "start", "personal", "--json"],
        &[("LATCH_CONFIG", &custom_cfg_arg)],
    )?;
    assert!(
        started.status.success(),
        "profile start personal with LATCH_CONFIG failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );
    let started_json: serde_json::Value = serde_json::from_slice(&started.stdout)?;
    assert_eq!(started_json["profile"], "personal");
    assert_eq!(started_json["running"], true);
    assert_eq!(
        started_json["config_path"],
        canonical_custom.display().to_string()
    );
    assert_eq!(
        started_json["agent_socket"],
        parsed_cfg.daemon.agent_socket.display().to_string()
    );

    let named_ignored = run(
        &["profile", "start", "ghost"],
        &[("LATCH_CONFIG", &custom_cfg_arg)],
    )?;
    assert!(
        !named_ignored.status.success(),
        "named profile must ignore LATCH_CONFIG"
    );
    assert!(
        String::from_utf8_lossy(&named_ignored.stderr).contains("config not found"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&named_ignored.stderr)
    );

    let stopped = run(
        &["profile", "stop", "personal", "--json"],
        &[("LATCH_CONFIG", &custom_cfg_arg)],
    )?;
    assert!(
        stopped.status.success(),
        "profile stop personal with LATCH_CONFIG failed: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    let stopped_json: serde_json::Value = serde_json::from_slice(&stopped.stdout)?;
    assert_eq!(stopped_json["stopped"], true);
    assert_eq!(stopped_json["shutdown_sent"], true);
    assert!(
        std::os::unix::net::UnixStream::connect(&parsed_cfg.daemon.agent_socket).is_err(),
        "custom agent socket must be closed after stop"
    );

    let stuck_cfg_path = tmp.path().join("stuck/latch.toml");
    let stuck_cfg_arg = stuck_cfg_path.display().to_string();
    let stuck_init = run(
        &[
            "init",
            "--yes",
            "--approver",
            "none",
            "--unseal",
            "passphrase",
            "--config",
            &stuck_cfg_arg,
        ],
        &[],
    )?;
    assert!(
        stuck_init.status.success(),
        "stuck init failed: {}",
        String::from_utf8_lossy(&stuck_init.stderr)
    );
    let stuck_rt = tmp.path().join("stuck-run");
    std::fs::create_dir_all(&stuck_rt)?;
    let mut stuck_cfg = DaemonConfig::load_from_path(&stuck_cfg_path)?;
    stuck_cfg.daemon.agent_socket = stuck_rt.join("agent.sock");
    stuck_cfg.daemon.admin_socket = stuck_rt.join("admin.sock");
    std::fs::write(&stuck_cfg_path, toml::to_string_pretty(&stuck_cfg)?)?;

    let stubborn = std::os::unix::net::UnixListener::bind(&stuck_cfg.daemon.agent_socket)?;
    stubborn.set_nonblocking(true)?;
    let keep_listening = Arc::new(AtomicBool::new(true));
    let keep_listening_bg = Arc::clone(&keep_listening);
    let accept_thread = std::thread::spawn(move || {
        while keep_listening_bg.load(Ordering::SeqCst) {
            let _ = stubborn.accept();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    });

    let aborted = run(
        &["profile", "start", "personal", "--config", &stuck_cfg_arg],
        &[],
    )?;
    keep_listening.store(false, Ordering::SeqCst);
    let _ = accept_thread.join();

    assert!(
        !aborted.status.success(),
        "profile start must abort when previous agent socket stays open"
    );
    let aborted_stderr = String::from_utf8_lossy(&aborted.stderr);
    assert!(
        aborted_stderr.contains("still accepting connections"),
        "unexpected stderr: {aborted_stderr}"
    );
    Ok(())
}

mod vault_delete {
    use super::*;
    use axum::extract::{Path as ApiPath, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{delete, get, post, put};
    use axum::{Form, Json, Router};
    use latch_bitwarden::{
        CipherLogin, CipherLoginUri, PreloginResponse, SyncCipher, SyncFolder, SyncProfile,
        SyncResponse, TokenResponse,
    };
    use latch_crypto::bitwarden::{SymmetricKey, encrypt_type2};
    use latch_crypto::kdf::{
        KdfPolicy, KdfSpec, derive_master_key_with_policy, stretch_master_key,
    };
    use latch_crypto::store::VaultMasterKey;
    use latch_platform::MemoryUnsealer;
    use latch_protocol::{
        AdminEnvelope, AdminRequest, AdminResponse, AdminResponsePayload, BitwardenSyncCredentials,
        DecisionCode, PROTOCOL_VERSION,
    };
    use std::collections::HashMap;
    use std::process::Output;
    use tokio::net::{TcpListener, UnixStream};

    const ITEM: &str = "0b09efa4-14bd-4d73-906c-7b37711e1667";
    const FOLDER: &str = "personal";
    const EMAIL: &str = "delete@example.com";
    const MASTER: &str = "synthetic-master";
    const API_ID: &str = "user.delete";
    const API_SECRET: &str = "delete-api-secret-value";
    const BEARER: &str = "delete-bearer";
    const PASSWORD: &str = "vault-delete-password-31337";
    const NOTES: &str = "vault-delete-private-notes";

    struct Remote {
        sync: SyncResponse,
        writes: Vec<(bool, String)>,
    }

    type Shared = Arc<Mutex<Remote>>;

    fn authorized(headers: &HeaderMap) -> bool {
        headers.get("authorization").and_then(|v| v.to_str().ok())
            == Some(&format!("Bearer {BEARER}"))
    }

    async fn mutate(remote: Shared, headers: HeaderMap, id: String, permanent: bool) -> StatusCode {
        if !authorized(&headers) {
            return StatusCode::UNAUTHORIZED;
        }
        let mut remote = remote.lock().await;
        remote.writes.push((permanent, id.clone()));
        let ciphers = &mut remote.sync.ciphers;
        let Some(index) = ciphers.iter().position(|c| c.id == id) else {
            return StatusCode::NOT_FOUND;
        };
        if permanent {
            ciphers.remove(index);
        } else {
            ciphers[index].deleted_date = Some("2026-12-17T17:03:00Z".into());
        }
        StatusCode::NO_CONTENT
    }

    fn mock_bitwarden(remote: Shared) -> Router {
        Router::new()
            .route(
                "/identity/accounts/prelogin",
                post(|| async {
                    Json(PreloginResponse {
                        kdf: 1,
                        kdf_iterations: 2,
                        kdf_memory: Some(4),
                        kdf_parallelism: Some(1),
                    })
                }),
            )
            .route(
                "/identity/connect/token",
                post(
                    |State(remote): State<Shared>, Form(form): Form<HashMap<String, String>>| async move {
                        if form.get("client_id").map(String::as_str) != Some(API_ID)
                            || form.get("client_secret").map(String::as_str) != Some(API_SECRET)
                        {
                            return Err(StatusCode::UNAUTHORIZED);
                        }
                        let key = remote.lock().await.sync.profile.key.clone();
                        Ok(Json(TokenResponse {
                            access_token: BEARER.to_owned(),
                            expires_in: 3600,
                            token_type: "Bearer".to_owned(),
                            refresh_token: None,
                            key: Some(key),
                            private_key: None,
                            kdf: Some(1),
                            kdf_iterations: Some(2),
                            kdf_memory: Some(4),
                            kdf_parallelism: Some(1),
                        }))
                    },
                ),
            )
            .route(
                "/api/sync",
                get(|State(remote): State<Shared>, headers: HeaderMap| async move {
                    if !authorized(&headers) {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    Ok(Json(remote.lock().await.sync.clone()))
                }),
            )
            .route(
                "/api/ciphers/{id}/delete",
                put(
                    |State(remote): State<Shared>, headers, ApiPath(id)| async move {
                        mutate(remote, headers, id, false).await
                    },
                ),
            )
            .route(
                "/api/ciphers/{id}",
                delete(
                    |State(remote): State<Shared>, headers, ApiPath(id)| async move {
                        mutate(remote, headers, id, true).await
                    },
                ),
            )
            .with_state(remote)
    }

    fn login_cipher(
        key: &SymmetricKey,
        id: &str,
        name: &str,
    ) -> Result<SyncCipher, Box<dyn std::error::Error>> {
        Ok(SyncCipher {
            reprompt: 0,
            attachments: Vec::new(),
            id: id.to_owned(),
            cipher_type: 1,
            revision_date: "2026-12-11T09:00:00Z".to_owned(),
            deleted_date: None,
            organization_id: None,
            folder_id: Some(FOLDER.to_owned()),
            collection_ids: Vec::new(),
            key: None,
            data: None,
            name: Some(key.encrypt(name.as_bytes())?),
            notes: Some(key.encrypt(NOTES.as_bytes())?),
            login: Some(CipherLogin {
                username: Some(key.encrypt(b"ops@example.com")?),
                password: Some(key.encrypt(PASSWORD.as_bytes())?),
                totp: None,
                uris: vec![CipherLoginUri {
                    uri: Some(key.encrypt(b"https://db.example.com")?),
                    r#match: None,
                }],
                fido2_credentials: Vec::new(),
            }),
            fields: Vec::new(),
        })
    }

    fn remote_vault() -> Result<Shared, Box<dyn std::error::Error>> {
        let master_key = derive_master_key_with_policy(
            MASTER.as_bytes(),
            EMAIL,
            KdfSpec::Argon2id {
                iterations: 2,
                memory_kib: 4096,
                parallelism: 1,
            },
            KdfPolicy::custom_for_tests(1_000, 1024, 1),
        )?;
        let stretched = stretch_master_key(&master_key)?;
        let key = SymmetricKey::generate_v1()?;
        let sync = SyncResponse {
            profile: SyncProfile {
                id: "vault-delete".to_owned(),
                email: EMAIL.to_owned(),
                key: encrypt_type2(
                    stretched.enc_key(),
                    stretched.mac_key(),
                    key.to_secret_bytes().as_slice(),
                )?,
                private_key: None,
                organizations: Vec::new(),
            },
            folders: vec![SyncFolder {
                id: FOLDER.to_owned(),
                name: key.encrypt(b"Ops\nKeys")?,
                revision_date: String::new(),
            }],
            collections: Vec::new(),
            ciphers: vec![
                login_cipher(&key, ITEM, "Prod \u{202e}DB")?,
                login_cipher(&key, "6f1c2a3b-4d5e-4f60-8172-839405162738", "Other")?,
            ],
        };
        Ok(Arc::new(Mutex::new(Remote {
            sync,
            writes: Vec::new(),
        })))
    }

    async fn admin_rpc(
        sock: &Path,
        request: AdminRequest,
    ) -> Result<AdminResponse, Box<dyn std::error::Error>> {
        let line = encode_ndjson_line(&AdminEnvelope {
            v: PROTOCOL_VERSION,
            id: "vault-delete-test".to_owned(),
            request,
        })?;
        let mut stream = UnixStream::connect(sock).await?;
        stream.write_all(line.as_bytes()).await?;
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).await?;
        Ok(decode_ndjson_line(&reply)?)
    }

    async fn latch(admin_sock: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_latch"));
        cmd.arg("--admin-socket").arg(admin_sock).args(args);
        Ok(tokio::task::spawn_blocking(move || cmd.output()).await??)
    }

    fn text(out: &Output) -> (String, String) {
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn expect(out: &Output, code: i32) -> (String, String) {
        let (stdout, stderr) = text(out);
        assert_eq!(
            out.status.code(),
            Some(code),
            "stdout={stdout}\nstderr={stderr}"
        );
        for value in [PASSWORD, NOTES, "ops@example.com", API_SECRET] {
            assert!(
                !stdout.contains(value) && !stderr.contains(value),
                "{value:?} leaked:\nstdout={stdout:?}\nstderr={stderr:?}"
            );
        }
        let human = if stdout.starts_with('{') {
            stderr.clone()
        } else {
            format!("{stdout}{stderr}")
        };
        assert!(
            !human.contains('\u{202e}') && !human.contains('\t'),
            "unsafe terminal text:\nstdout={stdout:?}\nstderr={stderr:?}"
        );
        (stdout, stderr)
    }

    fn has_line(stdout: &str, line: &str) -> bool {
        stdout.lines().any(|l| l == line)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vault_delete_plan_pending_approval_token_and_wait() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let keys_dir = dir.join("keys");
        let (sk, kid) = setup_enrolled_key(&keys_dir)?;
        let observed = Arc::new(Mutex::new(Vec::new()));
        let relay_sock = dir.join("elevation.sock");
        let _relay = spawn_toggleable_relay(
            &relay_sock,
            sk,
            kid.clone(),
            Arc::new(AtomicBool::new(true)),
            Arc::clone(&observed),
        )
        .await?;

        let remote = remote_vault()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let app = mock_bitwarden(Arc::clone(&remote));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg: DaemonConfig = serde_json::from_value(serde_json::json!({
            "approvers": [{"kind": "relay_socket", "name": "relay", "socket": relay_sock}],
            "daemon": {
                "agent_socket": dir.join("agent.sock"),
                "admin_socket": dir.join("admin.sock"),
                "vault_db_path": dir.join("vault.sqlite"),
                "audit_log_path": dir.join("audit.jsonl"),
                "audit_head_path": dir.join("audit.head"),
                "keys_dirs": [keys_dir],
                "allow_non_root_keys_dir": true,
                "allow_debugger_attach": true,
            },
            "vault": {"backend": "local"},
        }))?;
        let daemon = LatchDaemon::start(
            cfg,
            None,
            Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
            Vec::new(),
        )
        .await?;
        {
            let mut cfg = daemon.state().config.write().map_err(|_| "config lock")?;
            cfg.vault = serde_json::from_value(serde_json::json!({"backend": "bitwarden"}))?;
            cfg.bitwarden = serde_json::from_value(serde_json::json!({
                "base_url": format!("http://{addr}"),
                "device_identifier": "vault-delete-cli",
                "allowed_folder_ids": [FOLDER],
                "include_personal_logins": true,
                "email": EMAIL,
                "test_kdf_policy": true,
            }))?;
        }
        daemon
            .state()
            .sync_bitwarden(
                Some(BitwardenSyncCredentials {
                    master_password: Some(MASTER.into()),
                    api_client_id: Some(API_ID.into()),
                    api_client_secret: Some(API_SECRET.into()),
                }),
                true,
            )
            .await?;
        let admin_sock = daemon.admin_socket_path().to_path_buf();

        let (plan, _) = expect(
            &latch(&admin_sock, &["vault", "delete", ITEM, "--dry-run"]).await?,
            0,
        );
        for line in [
            "vault delete plan (dry run; nothing changed)",
            "action: trash",
            "name: Prod DB",
            &format!("item_id: {ITEM}"),
            "kind: login",
            &format!("folder: Ops Keys ({FOLDER})"),
            "revision_date: 2026-12-11T09:00:00Z",
            "already_trashed: no",
            "attachments: 0",
            "oauth_overlay: no",
            "approval_capability: latch.admin.vault_trash",
        ] {
            assert!(has_line(&plan, line), "missing {line:?} in:\n{plan}");
        }
        assert!(
            plan.contains(&format!("approval_target: TRASH {ITEM} ")),
            "{plan}"
        );
        assert!(
            plan.lines().any(|l| l.starts_with("projected_items: ")),
            "{plan}"
        );

        let (json, _) = expect(
            &latch(
                &admin_sock,
                &[
                    "--json",
                    "vault",
                    "delete",
                    ITEM,
                    "--permanent",
                    "--dry-run",
                ],
            )
            .await?,
            0,
        );
        let resp: AdminResponse = serde_json::from_str(&json)?;
        assert_eq!(resp.code, DecisionCode::Ok);
        let Some(AdminResponsePayload::VaultDeletePlan(plan)) = resp.payload else {
            return Err(format!("expected a plan: {json}").into());
        };
        assert!(plan.permanent && !plan.already_trashed);
        assert_eq!(plan.item_id, ITEM);
        assert_eq!(plan.approval_cap_id, "latch.admin.vault_purge");
        assert!(plan.approval_target.starts_with(&format!("PURGE {ITEM} ")));
        assert!(
            observed.lock().await.is_empty(),
            "dry run asked for approval"
        );
        assert!(remote.lock().await.writes.is_empty());

        let (stdout, stderr) = expect(&latch(&admin_sock, &["vault", "delete", ITEM]).await?, 4);
        let request_id = stdout
            .trim()
            .strip_prefix("needs_approval request_id=")
            .and_then(|rest| rest.split(' ').next())
            .ok_or_else(|| format!("no request_id in {stdout:?}"))?
            .to_owned();
        assert!(stdout.contains(" expires_at="), "{stdout}");
        assert!(stderr.starts_with("latch: needs_approval ("), "{stderr}");
        assert!(
            stderr.contains(&format!("request_id={request_id}")),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!("`latch approve {request_id}`")),
            "{stderr}"
        );
        assert!(stderr.contains("latch.admin.vault_trash"), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "`latch vault delete {ITEM} --request-id {request_id}`"
            )),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!("`latch vault delete {ITEM} --wait`")),
            "{stderr}"
        );
        assert!(remote.lock().await.writes.is_empty());

        let granted = admin_rpc(
            &admin_sock,
            AdminRequest::WaitAdminApproval {
                request_id,
                timeout_secs: 10,
            },
        )
        .await?;
        let Some(AdminResponsePayload::AdminApprovalGranted { approval_token, .. }) =
            granted.payload
        else {
            return Err(format!("approval not granted: {:?}", granted.message).into());
        };
        let (stdout, _) = expect(
            &latch(
                &admin_sock,
                &["vault", "delete", ITEM, "--approval-token", &approval_token],
            )
            .await?,
            0,
        );
        for line in [
            "outcome: trashed",
            "name: Prod DB",
            &format!("item_id: {ITEM}"),
            &format!("folder: Ops Keys ({FOLDER})"),
            "remote_mutated: yes",
            "local_mirror_evicted: yes",
            &format!("approving_key_id: {kid}"),
        ] {
            assert!(has_line(&stdout, line), "missing {line:?} in:\n{stdout}");
        }
        assert_eq!(remote.lock().await.writes, [(false, ITEM.to_owned())]);
        let (_, stderr) = expect(
            &latch(
                &admin_sock,
                &["vault", "delete", ITEM, "--approval-token", &approval_token],
            )
            .await?,
            4,
        );
        assert!(stderr.starts_with("latch: "), "{stderr}");

        let out = latch(
            &admin_sock,
            &["--json", "vault", "delete", ITEM, "--permanent"],
        )
        .await?;
        let (json, stderr) = expect(&out, 4);
        let resp: AdminResponse = serde_json::from_str(&json)?;
        assert_eq!(resp.code, DecisionCode::NeedsApproval);
        let Some(AdminResponsePayload::AdminApprovalPending { request_id, .. }) = resp.payload
        else {
            return Err(format!("expected a pending approval: {json}").into());
        };
        assert!(
            stderr.contains(&format!("request_id={request_id}")),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!("`latch vault delete {ITEM} --permanent --wait`")),
            "{stderr}"
        );

        let (stdout, stderr) = expect(
            &latch(
                &admin_sock,
                &[
                    "vault",
                    "delete",
                    ITEM,
                    "--permanent",
                    "--request-id",
                    &request_id,
                    "--wait=10",
                ],
            )
            .await?,
            0,
        );
        assert!(
            !stdout.contains("approval_token") && !stderr.contains("approval_token"),
            "raw approval token leaked into output"
        );
        for line in [
            "outcome: permanently_deleted",
            &format!("item_id: {ITEM}"),
            "remote_mutated: yes",
            &format!("approving_key_id: {kid}"),
        ] {
            assert!(has_line(&stdout, line), "missing {line:?} in:\n{stdout}");
        }
        assert_eq!(
            remote.lock().await.writes,
            [(false, ITEM.to_owned()), (true, ITEM.to_owned())]
        );
        let methods: Vec<Vec<String>> = observed
            .lock()
            .await
            .iter()
            .map(|p| p.capability.methods.clone())
            .collect();
        assert_eq!(
            methods.first().map(Vec::as_slice),
            Some(&["trash".to_owned()][..])
        );
        assert_eq!(
            methods.last().map(Vec::as_slice),
            Some(&["permanent_delete".to_owned()][..])
        );

        let (stdout, _) = expect(
            &latch(
                &admin_sock,
                &["--json", "vault", "delete", ITEM, "--dry-run"],
            )
            .await?,
            4,
        );
        let resp: AdminResponse = serde_json::from_str(&stdout)?;
        assert_ne!(resp.code, DecisionCode::Ok);
        daemon.shutdown().await;
        Ok(())
    }
}

#[tokio::test]
async fn cli_fleet_propagate_resumes_with_request_id_and_approval_token_without_repreparing()
-> TestResult {
    use latch_bitwarden::{DecryptedLogin, VaultItem};
    use latch_crypto::store::VaultMasterKey;
    use latch_daemon::{CapabilityConfig, DaemonSection, UnsealMode, VaultBackend, VaultConfig};
    use latch_platform::MemoryUnsealer;
    use latch_protocol::{
        AdminEnvelope, AdminRequest, AdminResponse, AdminResponsePayload, ApprovalResponse,
        ApprovalTier, AuthScheme, CapId, CapVerb, DecisionCode, PendingState,
    };

    let make_exec_cap = |id: &str, item_id: &str, env_var: &str| CapabilityConfig {
        id: id.to_owned(),
        verb: CapVerb::Exec,
        description: format!("Exec capability {id}"),
        target: None,
        methods: vec!["GET".to_owned()],
        approval_tier: ApprovalTier::Auto,
        state: PendingState::Active,
        default_ttl_secs: 300,
        default_max_uses: None,
        vault_item_id: Some(item_id.to_owned()),
        vault_id: None,
        vault_field: None,
        service_prefix: None,
        forward_mitm: false,
        scheme: "https".to_owned(),
        host: None,
        port: None,
        path_glob: "/**".to_owned(),
        slot_header: "Authorization".to_owned(),
        slot_body_field: None,
        allow_credential_minting: false,
        oauth_capture: false,
        oauth_token_url: None,
        oauth_scope: None,
        oauth_audience: None,
        oauth_client_id: None,
        block_redirects: false,
        allow_private_ip: false,
        max_request_body_bytes: None,
        auth_scheme: AuthScheme::None,
        base_url_env: None,
        placeholder_prefix: None,
        placeholder: None,
        header_prefix: None,
        oci_key_id: None,
        aws_region: None,
        aws_service: None,
        aws_allowed_regions: Vec::new(),
        aws_endpoint_override: None,
        github_app_id: None,
        github_installation_id: None,
        github_api_base: None,
        tailscale_api_base: None,
        env_var: Some(env_var.to_owned()),
        ssh_allow_sshsig: false,
        ssh_allow_login: true,
        ssh_require_session_bind: true,
        ssh_allowed_host_keys_b64: Vec::new(),
        ssh_allow_forwarding: false,
        browser_fillable: false,
        cookie_domain: None,
        allowed_cookie_names: Vec::new(),
        upstream_base_path: String::new(),
    };

    let send_admin = |sock: &Path, request: AdminRequest| {
        let sock = sock.to_path_buf();
        async move {
            let mut stream = tokio::net::UnixStream::connect(&sock).await?;
            let line = encode_ndjson_line(&AdminEnvelope {
                v: 1,
                id: "cli-fleet-test".to_owned(),
                request,
            })?;
            stream.write_all(line.as_bytes()).await?;
            stream.flush().await?;
            let mut reader = BufReader::new(stream);
            let mut reply = String::new();
            reader.read_line(&mut reply).await?;
            let resp: AdminResponse = decode_ndjson_line(&reply)?;
            Ok::<_, Box<dyn std::error::Error>>(resp)
        }
    };

    let tmp = tempfile::tempdir()?;
    let shim_dir = tmp.path().join("shims");
    std::fs::create_dir_all(&shim_dir)?;
    let ssh_log = tmp.path().join("ssh-calls.log");
    write_executable(
        &shim_dir.join("ssh"),
        r#"#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--" ]; then
    shift
    break
  fi
  shift
done
host="$1"
shift
cmd="$1"
printf '%s\n' "$cmd" >> "$FAKE_SSH_LOG"
exec /bin/sh -c "$cmd"
"#,
    )?;

    let src_dir = tmp.path().join("src");
    let src_keys = src_dir.join("keys");
    std::fs::create_dir_all(&src_keys)?;
    let sk = SigningKey::random(&mut OsRng);
    let spki = sk.verifying_key().to_public_key_der()?;
    let kid = key_id(spki.as_bytes());
    let key_file = KeyFile {
        version: 1,
        key_id: kid.clone(),
        label: "fleet-cli-test".to_owned(),
        alg: "es256".to_owned(),
        public_key: b64::encode(spki.as_bytes()),
        security_level: "strongbox".to_owned(),
        enrolled_at: "2026-12-20T00:00:00Z".to_owned(),
        attestation_summary: None,
        webauthn: None,
        synced: false,
        aaguid: None,
    };
    std::fs::write(
        src_keys.join(format!("{kid}.json")),
        serde_json::to_vec_pretty(&key_file)?,
    )?;

    let make_daemon_section =
        |dir: &Path, keys_dir: PathBuf, hostname: &str, unseal_mode: Option<UnsealMode>| {
            Ok::<_, Box<dyn std::error::Error>>(DaemonSection {
                agent_socket: dir.join("agent.sock"),
                browser_socket: None,
                admin_socket: dir.join("admin.sock"),
                ssh_agent_socket: None,
                reverse_proxy_addr: Some("127.0.0.1:0".parse()?),
                forward_proxy_addr: Some("127.0.0.1:0".parse()?),
                vault_db_path: dir.join("vault.sqlite"),
                audit_log_path: dir.join("audit.jsonl"),
                audit_head_path: dir.join("audit.head"),
                keys_dirs: vec![keys_dir],
                backup_dir: None,
                user: "alice".to_owned(),
                hostname: hostname.to_owned(),
                machine_id: b64::encode(&[0x55u8; 32]),
                browser_cookie_socket: None,
                allow_synced_passkeys: false,
                allow_loopback_http: false,
                blocked_env_prefixes: latch_daemon::config::default_blocked_env_prefixes(),
                default_adhoc_route_tier: ApprovalTier::SignedApproval,
                default_inject_file_tier: ApprovalTier::SignedApproval,
                default_credential_helper_tier: ApprovalTier::SignedApproval,
                allow_non_root_keys_dir: true,
                allow_debugger_attach: true,
                allow_loopback_proxy_targets: true,
                strict_forward_proxy: true,
                global_oauth_capture_guard: false,
                allowlisted_tunnel_hosts: Vec::new(),
                agent_allowed_uids: Vec::new(),
                ssh_allowed_uids: Vec::new(),
                browser_allowed_uids: Vec::new(),
                admin_allowed_uids: Vec::new(),
                agent_socket_group: None,
                agent_socket_mode: Some(0o600),
                ssh_socket_mode: Some(0o600),
                unseal_mode,
                age_se_identity_path: None,
                sealed_master_key_path: None,
                age_bin: None,
                profile: Some("personal".to_owned()),
                allow_vault_browser_fill: false,
                default_browser_fill_tier: ApprovalTier::SignedApproval,
                default_vault_exec_tier: ApprovalTier::SignedApproval,
                capture_exec_approval_tier: ApprovalTier::Auto,
                capture_save_approval_tier: ApprovalTier::Auto,
                generate_login_approval_tier: ApprovalTier::Auto,
                generate_alias_approval_tier: ApprovalTier::Auto,
                auto_sync_interval_secs: None,
            })
        };

    let src_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: make_daemon_section(&src_dir, src_keys, "macbook.lan", None)?,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![make_exec_cap("deploy.exec", "item-exec", "DEPLOY_TOK")],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: vec![latch_daemon::FleetTargetConfig {
            name: "worker-01.lan".to_owned(),
            ssh_host: "worker-01.lan".to_owned(),
            capabilities: vec![CapId::new("deploy.exec")?],
            remote_profile: Some("personal".to_owned()),
            remote_admin_socket: None,
            remote_latch_bin: None,
            prune: true,
            allow_shared_items: false,
        }],
    };
    let xdg_cfg = tmp.path().join("xdg-cfg");
    std::fs::create_dir_all(xdg_cfg.join("latch"))?;
    std::fs::write(xdg_cfg.join("latch/latch.toml"), toml::to_string(&src_cfg)?)?;
    let src_daemon = LatchDaemon::start(
        src_cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    src_daemon.state().store_vault_item(&VaultItem {
        id: "item-exec".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-20T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "Deploy".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: None,
            password: Some("cli-resume-secret".to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    let dst_dir = tmp.path().join("dst");
    let dst_keys = dst_dir.join("keys");
    std::fs::create_dir_all(&dst_keys)?;
    let mut dst_sec = make_daemon_section(
        &dst_dir,
        dst_keys,
        "worker-01.lan",
        Some(UnsealMode::Ephemeral),
    )?;
    dst_sec.vault_db_path = dst_dir.join("never-created/vault.sqlite");
    let dst_cfg = DaemonConfig {
        config_version: 2,
        approvers: Vec::new(),
        vaults: Vec::new(),
        daemon: dst_sec,
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: vec![make_exec_cap("deploy.exec", "item-exec", "DEPLOY_TOK")],
        alias_providers: Vec::new(),
        scoped_listeners: Vec::new(),
        fleet_targets: Vec::new(),
    };
    let dst_daemon = LatchDaemon::start(dst_cfg, None, None, Vec::new()).await?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let path_env = format!(
        "{}:{}",
        shim_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run_cli = |args: Vec<String>| {
        let path_env = path_env.clone();
        let ssh_log = ssh_log.clone();
        let xdg_cfg = xdg_cfg.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                Command::new(latch_bin)
                    .args(&args)
                    .env("PATH", path_env)
                    .env("FAKE_SSH_LOG", ssh_log)
                    .env("XDG_CONFIG_HOME", xdg_cfg)
                    .output()
            })
            .await?
        }
    };

    let src_sock = src_daemon.admin_socket_path().display().to_string();
    let dst_sock = dst_daemon.admin_socket_path().display().to_string();

    let out1 = run_cli(vec![
        "--admin-socket".to_owned(),
        src_sock.clone(),
        "--json".to_owned(),
        "fleet".to_owned(),
        "propagate".to_owned(),
        "worker-01.lan".to_owned(),
        "--cap".to_owned(),
        "deploy.exec".to_owned(),
        "--remote-profile".to_owned(),
        "worker".to_owned(),
        "--remote-admin-socket".to_owned(),
        dst_sock.clone(),
        "--remote-latch-bin".to_owned(),
        latch_bin.to_owned(),
        "--wait".to_owned(),
        "0".to_owned(),
    ])
    .await?;
    assert_eq!(
        out1.status.code(),
        Some(4),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let pend1: AdminResponse = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(pend1.code, DecisionCode::NeedsApproval);
    let Some(AdminResponsePayload::PropagateSliceApprovalPending {
        request_id: req1,
        receive_id: rcv1,
        ..
    }) = pend1.payload
    else {
        return Err(format!("expected PropagateSliceApprovalPending, got {pend1:?}").into());
    };

    let payload1 = send_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::GetPendingApproval {
            request_id: req1.clone(),
        },
    )
    .await?;
    let Some(AdminResponsePayload::PendingApprovalPayload { payload_b64url, .. }) =
        payload1.payload
    else {
        return Err("expected PendingApprovalPayload".into());
    };
    let canonical = b64::decode(&payload_b64url).ok_or("invalid b64url")?;
    let sig: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &canonical));
    let delivered1 = send_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::DeliverApproval {
            request_id: req1.clone(),
            payload_b64url,
            response: ApprovalResponse {
                key_id: kid.clone(),
                alg: "es256-der".to_owned(),
                signature: b64::encode(sig.as_bytes()),
                webauthn: None,
            },
        },
    )
    .await?;
    assert!(delivered1.ok);

    let resume1 = run_cli(vec![
        "--admin-socket".to_owned(),
        src_sock.clone(),
        "--json".to_owned(),
        "fleet".to_owned(),
        "propagate".to_owned(),
        "worker-01.lan".to_owned(),
        "--remote-admin-socket".to_owned(),
        dst_sock.clone(),
        "--remote-latch-bin".to_owned(),
        latch_bin.to_owned(),
        "--request-id".to_owned(),
        req1,
    ])
    .await?;
    assert_eq!(
        resume1.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&resume1.stdout),
        String::from_utf8_lossy(&resume1.stderr)
    );
    assert!(!dst_daemon.state().is_locked());
    let log_after_req = std::fs::read_to_string(&ssh_log)?;
    let prepare_count_1 = log_after_req
        .lines()
        .filter(|line| line.contains("prepare-receive"))
        .count();
    assert_eq!(prepare_count_1, 1, "ssh log:\n{log_after_req}");
    assert!(
        log_after_req.lines().any(|line| {
            line.contains("receive")
                && line.contains(&rcv1)
                && line.contains("--prune")
                && line.contains("'--profile' 'worker'")
        }),
        "ssh log:\n{log_after_req}"
    );

    let out2 = run_cli(vec![
        "--admin-socket".to_owned(),
        src_sock.clone(),
        "--json".to_owned(),
        "fleet".to_owned(),
        "propagate".to_owned(),
        "worker-01.lan".to_owned(),
        "--cap".to_owned(),
        "deploy.exec".to_owned(),
        "--no-prune".to_owned(),
        "--remote-admin-socket".to_owned(),
        dst_sock.clone(),
        "--remote-latch-bin".to_owned(),
        latch_bin.to_owned(),
        "--wait".to_owned(),
        "0".to_owned(),
    ])
    .await?;
    assert_eq!(out2.status.code(), Some(4));
    let pend2: AdminResponse = serde_json::from_slice(&out2.stdout)?;
    let Some(AdminResponsePayload::PropagateSliceApprovalPending {
        request_id: req2,
        receive_id: rcv2,
        ..
    }) = pend2.payload
    else {
        return Err(format!("expected second pending, got {pend2:?}").into());
    };

    let payload2 = send_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::GetPendingApproval {
            request_id: req2.clone(),
        },
    )
    .await?;
    let Some(AdminResponsePayload::PendingApprovalPayload {
        payload_b64url: p2_b64,
        ..
    }) = payload2.payload
    else {
        return Err("expected second PendingApprovalPayload".into());
    };
    let canonical2 = b64::decode(&p2_b64).ok_or("invalid b64url")?;
    let sig2: DerSignature = sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &canonical2));
    let delivered2 = send_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::DeliverApproval {
            request_id: req2.clone(),
            payload_b64url: p2_b64,
            response: ApprovalResponse {
                key_id: kid,
                alg: "es256-der".to_owned(),
                signature: b64::encode(sig2.as_bytes()),
                webauthn: None,
            },
        },
    )
    .await?;
    assert!(delivered2.ok);
    let granted2 = send_admin(
        src_daemon.admin_socket_path(),
        AdminRequest::WaitAdminApproval {
            request_id: req2,
            timeout_secs: 5,
        },
    )
    .await?;
    let Some(AdminResponsePayload::AdminApprovalGranted { approval_token, .. }) = granted2.payload
    else {
        return Err(format!("expected AdminApprovalGranted, got {granted2:?}").into());
    };

    let resume2 = run_cli(vec![
        "--admin-socket".to_owned(),
        src_sock,
        "--json".to_owned(),
        "fleet".to_owned(),
        "propagate".to_owned(),
        "worker-01.lan".to_owned(),
        "--remote-admin-socket".to_owned(),
        dst_sock,
        "--remote-latch-bin".to_owned(),
        latch_bin.to_owned(),
        "--approval-token".to_owned(),
        approval_token,
    ])
    .await?;
    assert_eq!(
        resume2.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&resume2.stdout),
        String::from_utf8_lossy(&resume2.stderr)
    );
    let summary2: serde_json::Value = serde_json::from_slice(&resume2.stdout)?;
    assert_eq!(
        summary2["active_capabilities"],
        serde_json::json!([CapId::new("deploy.exec")?.as_str()])
    );
    let log_after_tok = std::fs::read_to_string(&ssh_log)?;
    let prepare_count_2 = log_after_tok
        .lines()
        .filter(|line| line.contains("prepare-receive"))
        .count();
    assert_eq!(prepare_count_2, 2, "ssh log:\n{log_after_tok}");
    assert!(
        log_after_tok.lines().any(|line| {
            line.contains("receive") && line.contains(&rcv2) && line.contains("--no-prune")
        }),
        "ssh log:\n{log_after_tok}"
    );

    src_daemon.shutdown().await;
    dst_daemon.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_scoped_forward_proxy_run_over_unix_socket_bridge_matches_vsock_topology()
-> Result<(), Box<dyn std::error::Error>> {
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use latch_bitwarden::{DecryptedLogin, VaultItem};
    use latch_crypto::store::VaultMasterKey;
    use latch_platform::MemoryUnsealer;
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::net::{TcpListener, UnixStream};

    const GH_SECRET: &str = "ghp_scoped_forward_mitm_secret_9876543210";

    let tmp = tempfile::tempdir()?;
    let root = tmp.path().to_path_buf();
    let keys_dir = root.join("keys");
    std::fs::create_dir_all(&keys_dir)?;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = upstream_listener.local_addr()?.port();
    let upstream_task = tokio::spawn(async move {
        let app = Router::new().route(
            "/repos/org/demo",
            get(|headers: HeaderMap| async move {
                let expected = format!("Bearer {GH_SECRET}");
                if headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v == expected)
                {
                    (StatusCode::OK, "gh-scoped-ok")
                } else {
                    (StatusCode::UNAUTHORIZED, "bad-auth")
                }
            }),
        );
        let _ = axum::serve(upstream_listener, app).await;
    });

    let bridge_listener = TcpListener::bind("127.0.0.1:0").await?;
    let bridge_addr = bridge_listener.local_addr()?;
    let uid = latch_platform::current_uid();

    let raw = format!(
        r#"
config_version = 2

[vault]
backend = "local"

[daemon]
agent_socket = "{p}/agent.sock"
admin_socket = "{p}/admin.sock"
reverse_proxy_addr = "127.0.0.1:0"
forward_proxy_addr = "127.0.0.1:0"
vault_db_path = "{r}/vault.sqlite"
audit_log_path = "{r}/audit.jsonl"
audit_head_path = "{r}/audit.head"
keys_dirs = ["{r}/keys"]
allow_non_root_keys_dir = true
allow_debugger_attach = true
allow_loopback_proxy_targets = true
agent_socket_mode = 384

[[capabilities]]
id = "github.read"
verb = "http"
approval_tier = "auto"
scheme = "http"
host = "127.0.0.1"
port = {upstream_port}
path_glob = "/repos/**"
methods = ["GET"]
auth_scheme = "bearer"
vault_item_id = "gh-item"
forward_mitm = true

[[capabilities]]
id = "github.admin"
verb = "http"
approval_tier = "auto"
scheme = "http"
host = "127.0.0.1"
port = {upstream_port}
path_glob = "/**"
methods = ["GET", "POST"]
auth_scheme = "bearer"
vault_item_id = "gh-item"
forward_mitm = true

[[scoped_listeners]]
name = "russet"
agent_socket = "{r}/russet/agent.sock"
allowed_uids = [{uid}]
capabilities = ["github.read"]
forward_proxy_socket = "{r}/russet/forward-proxy.sock"
advertised_forward_proxy_addr = "{bridge_addr}"

[[scoped_listeners]]
name = "rev-only"
agent_socket = "{r}/rev-only/agent.sock"
allowed_uids = [{uid}]
capabilities = ["github.read"]
reverse_proxy_addr = "127.0.0.1:0"
"#,
        p = root.join("primary").display(),
        r = root.display(),
    );

    let cfg = DaemonConfig::load_from_str(&raw)?;
    let daemon = LatchDaemon::start(
        cfg,
        None,
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;
    daemon.state().store_vault_item(&VaultItem {
        id: "gh-item".to_owned(),
        cipher_type: 1,
        revision_date: "2026-12-21T00:00:00Z".to_owned(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        browser_fillable: false,
        name: "GitHub Read".to_owned(),
        notes: None,
        login: Some(DecryptedLogin {
            username: Some("bot".to_owned()),
            password: Some(GH_SECRET.to_owned()),
            totp: None,
            uris: Vec::new(),
            passkeys: Vec::new(),
        }),
        fields: Vec::new(),
    })?;

    let fwd_sock = daemon
        .scoped_forward_proxy_socket_path("russet")
        .ok_or("russet forward proxy socket")?
        .clone();
    let bridge = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = bridge_listener.accept().await else {
                break;
            };
            let fwd_sock = fwd_sock.clone();
            tokio::spawn(async move {
                let Ok(mut unix) = UnixStream::connect(&fwd_sock).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
            });
        }
    });

    let latch_bin = env!("CARGO_BIN_EXE_latch");
    let russet_agent = daemon
        .scoped_agent_socket_path("russet")
        .ok_or("russet agent socket")?
        .display()
        .to_string();
    let rev_only_agent = daemon
        .scoped_agent_socket_path("rev-only")
        .ok_or("rev-only agent socket")?
        .display()
        .to_string();

    let status_out = tokio::task::spawn_blocking({
        let russet_agent = russet_agent.clone();
        move || {
            Command::new(latch_bin)
                .args(["--agent-socket", &russet_agent, "--json", "status"])
                .output()
        }
    })
    .await??;
    assert!(
        status_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout)?;
    assert_eq!(
        status_json["payload"]["forward_proxy_addr"],
        bridge_addr.to_string()
    );
    assert_eq!(status_json["payload"]["ca_cert_pem"], daemon.ca_cert_pem());

    let out_dir = root.join("run-out");
    std::fs::create_dir(&out_dir)?;
    let script = r#"
env > "$OUT/env"
touch "$OUT/ready"
i=0
while [ ! -f "$OUT/go" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
printf 'proxy=%s\n' "$HTTPS_PROXY"
"#;
    let mut cmd = Command::new(latch_bin);
    for var in [
        "LATCH_LEASE_TOKEN",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "AWS_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "CARGO_HTTP_CAINFO",
        "NODE_EXTRA_CA_CERTS",
        "DENO_CERT",
        "NODE_USE_ENV_PROXY",
    ] {
        cmd.env_remove(var);
    }
    let child = cmd
        .env("OUT", &out_dir)
        .args([
            "--agent-socket",
            &russet_agent,
            "--session-id",
            "vm-session",
            "run",
            "--proxy",
            "github.read",
            "--",
            "env",
            "GH_TOKEN=latch-proxy-placeholder",
            "/bin/sh",
            "-c",
            script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    for _ in 0..400 {
        if out_dir.join("ready").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(out_dir.join("ready").exists(), "child did not reach ready");

    let env_map: std::collections::BTreeMap<String, String> =
        std::fs::read_to_string(out_dir.join("env"))?
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
    let proxy = env_map
        .get("HTTPS_PROXY")
        .ok_or("missing HTTPS_PROXY")?
        .clone();
    let proxy_url = url::Url::parse(&proxy)?;
    assert_eq!(proxy_url.host_str(), Some("127.0.0.1"));
    assert_eq!(proxy_url.port(), Some(bridge_addr.port()));
    assert_eq!(
        env_map.get("GH_TOKEN").map(String::as_str),
        Some("latch-proxy-placeholder")
    );
    let extra_ca_path = env_map
        .get("NODE_EXTRA_CA_CERTS")
        .ok_or("missing NODE_EXTRA_CA_CERTS")?;
    let extra_ca_pem = std::fs::read(extra_ca_path)?;
    assert!(
        String::from_utf8_lossy(&extra_ca_pem).contains(daemon.ca_cert_pem().trim()),
        "CA file missing daemon session CA"
    );

    let mitm_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy)?)
        .add_root_certificate(reqwest::Certificate::from_pem(&extra_ca_pem)?)
        .build()?;
    let target_url = format!("https://127.0.0.1:{upstream_port}/repos/org/demo");
    let resp = mitm_client
        .get(&target_url)
        .bearer_auth("latch-proxy-placeholder")
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await?, "gh-scoped-ok");

    std::fs::write(out_dir.join("go"), b"")?;
    let output = tokio::task::spawn_blocking(move || child.wait_with_output()).await??;
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?;
    let run_token = proxy_url.password().ok_or("missing proxy password")?;
    assert!(!stdout.contains(run_token), "run token leaked: {stdout}");
    assert!(!stdout.contains(GH_SECRET), "secret leaked: {stdout}");

    let after = mitm_client
        .get(&target_url)
        .bearer_auth("latch-proxy-placeholder")
        .send()
        .await;
    assert!(after.is_err() || after.is_ok_and(|r| r.status() != 200));

    let out_of_scope = tokio::task::spawn_blocking({
        let russet_agent = russet_agent.clone();
        move || {
            Command::new(latch_bin)
                .args([
                    "--agent-socket",
                    &russet_agent,
                    "run",
                    "--proxy",
                    "github.admin",
                    "--",
                    "true",
                ])
                .output()
        }
    })
    .await??;
    assert!(!out_of_scope.status.success());

    let rev_only = tokio::task::spawn_blocking(move || {
        Command::new(latch_bin)
            .args([
                "--agent-socket",
                &rev_only_agent,
                "run",
                "--proxy",
                "github.read",
                "--",
                "true",
            ])
            .output()
    })
    .await??;
    assert!(!rev_only.status.success());

    bridge.abort();
    upstream_task.abort();
    daemon.shutdown().await;
    Ok(())
}
