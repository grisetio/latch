use latch_crypto::store::VaultMasterKey;
use latch_daemon::{DaemonConfig, DaemonSection, LatchDaemon, VaultBackend, VaultConfig};
use latch_platform::MemoryUnsealer;
use latch_protocol::{
    CapabilityApprovalPayload, KeyFile, LATCH_CAPABILITY_CONTEXT, b64, decode_ndjson_line,
    encode_ndjson_line, key_id, signed_message,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use rand::rngs::OsRng;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{Mutex, oneshot};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_executable(path: &Path, content: &str) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::write(path, content)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

/// Installs deterministic POSIX `/bin/sh` shims for `age-keygen`, `age`, `ssh`, `rclone`, and
/// `sops-pq` so tests run cleanly inside the hermetic Nix build sandbox without external binaries.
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
  printf 'age-encryption.org/v1\n'
  if [ "$FAKE_AGE_EMIT_CLASSICAL" = "1" ]; then
    printf -- '-> X25519 fakeclassicalstanza\n'
  else
    printf -- '-> mlkem768x25519 fakepqstanza\n'
  fi
  printf 'AAAA\n'
  printf -- '--- FAKEMACVALUE\n'
  cat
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
        &bin_dir.join("sops-pq"),
        r#"#!/bin/sh
if [ "$1" = "-d" ] && [ -f "$2" ]; then
  printf 'stripe_sops_key: "sk_live_sops_secret_123"\n'
  printf 'db_sops_pass: "db_sops_password_456"\n'
  exit 0
fi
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

async fn spawn_toggleable_t3_relay(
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
    let betake_dir = tmp.path().join("betake-acme-profile");
    let keys_dir = tmp.path().join("keys");
    let t3_sock = tmp.path().join("t3-elevation.sock");

    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&xdg_runtime)?;
    std::fs::create_dir_all(&rclone_root)?;
    std::fs::create_dir_all(&betake_dir)?;
    std::fs::write(betake_dir.join("cookies.db"), b"dummy-browser-profile")?;

    install_test_shims(&shim_bin)?;
    let (sk, kid) = setup_enrolled_key(&keys_dir)?;
    let approve_flag = Arc::new(AtomicBool::new(true));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay_tx = spawn_toggleable_t3_relay(
        &t3_sock,
        sk,
        kid,
        Arc::clone(&approve_flag),
        Arc::clone(&observed),
    )
    .await?;

    let latch_bin = env!("CARGO_BIN_EXE_latch");

    // 1. `latch profile create acme --backend local --backup-mode crypto-shred ...`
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
            "--betake-profile",
            &betake_dir.display().to_string(),
            "--keys-dir",
            &keys_dir.display().to_string(),
            "--t3-elevation-socket",
            &t3_sock.display().to_string(),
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

    // Duplicate `profile create acme` must fail
    let dup_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["profile", "create", "acme", "--backend", "local"])
        .output()?;
    assert!(!dup_out.status.success());

    // Load created config (enable allow_non_root_keys_dir + ephemeral proxy ports for test) and start daemon!
    let mut acme_cfg = DaemonConfig::load_from_path(&cfg_path)?;
    acme_cfg.daemon.allow_non_root_keys_dir = true;
    acme_cfg.daemon.age_bin = Some(shim_bin.join("age"));
    acme_cfg.daemon.reverse_proxy_addr = "127.0.0.1:0".parse()?;
    acme_cfg.daemon.forward_proxy_addr = "127.0.0.1:0".parse()?;
    let daemon = LatchDaemon::start(
        acme_cfg,
        Some(cfg_path.clone()),
        Some(Arc::new(MemoryUnsealer::new(VaultMasterKey::generate()?))),
        Vec::new(),
    )
    .await?;

    // 2. `latch --profile acme secret set`, `import-sops`, `list` (value-free!), `delete`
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
    let sops_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args([
            "--profile",
            "acme",
            "secret",
            "import-sops",
            &sops_file.display().to_string(),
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

    // 3. `latch profile list` reports `acme` running (unlocked)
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

    // 4. `backup run` MUST reject classical age headers!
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

    // 5. `backup run` succeeds across local1 + local2 + ssh + rclone (testing MD5 fallback too!)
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

    // 6. `backup list` sees the backup on all 4 targets
    let blist_out = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "list", "--json"])
        .output()?;
    assert!(blist_out.status.success());
    let blist_json: serde_json::Value = serde_json::from_slice(&blist_out.stdout)?;
    assert_eq!(blist_json.as_array().map(Vec::len), Some(4));
    for target_inv in blist_json.as_array().ok_or("expected array")? {
        assert_eq!(target_inv["stamps"].as_array().map(Vec::len), Some(1));
    }

    // 7. Delete all secrets, then `backup restore latest --from nas` recovers all 3 items!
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

    // 8. `backup purge --dry-run` touches nothing; denied `backup purge` fails closed; approved purges all!
    let purge_dry = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "purge", "--dry-run"])
        .output()?;
    assert!(purge_dry.status.success());

    approve_flag.store(false, Ordering::SeqCst);
    let purge_denied = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["--profile", "acme", "backup", "purge"])
        .output()?;
    assert!(!purge_denied.status.success());
    // Files MUST still exist after denied purge!
    assert_eq!(std::fs::read_dir(&local1)?.count(), 2);

    approve_flag.store(true, Ordering::SeqCst);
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

    // 9. Re-run backup so `profile destroy` also exercises remote target purge, and test `profile handover --export-to`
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

    // 10. `profile destroy acme`: dry-run touches nothing, denied fails closed, approved wipes ALL!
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
    assert!(betake_dir.exists());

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
    assert!(!betake_dir.exists());
    assert_eq!(std::fs::read_dir(&local1)?.count(), 0);
    assert_eq!(std::fs::read_dir(&local2)?.count(), 0);
    assert_eq!(std::fs::read_dir(&ssh_dir)?.count(), 0);
    assert_eq!(
        std::fs::read_dir(rclone_root.join("acme-backups"))?.count(),
        0
    );

    // Verify T3 received `[acme]` host.name label on hardware approvals!
    {
        let obs = observed.lock().await;
        assert!(obs.iter().any(|p| p.host.name.ends_with(" [acme]")));
        assert!(
            obs.iter()
                .any(|p| p.capability.id.as_str() == "latch.admin.destroy_profile")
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

    // 11. Stopped profile destroy: fails closed when NO daemon is running, succeeds via `personal` daemon fallback!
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
                "--t3-elevation-socket",
                &t3_sock.display().to_string(),
            ])
            .output()?
            .status
            .success()
    );
    let beta_cfg = home.join(".config/latch/profiles/beta/latch.toml");
    assert!(beta_cfg.exists());

    // No daemon running at all -> MUST fail closed!
    let no_daemon_destroy = latch_cmd(latch_bin, &home, &xdg_runtime, &shim_bin, &rclone_root)
        .args(["profile", "destroy", "beta"])
        .output()?;
    assert!(!no_daemon_destroy.status.success());
    assert!(beta_cfg.exists());

    // Start `personal` daemon at default XDG_RUNTIME_DIR/latch/admin.sock -> fallback approval succeeds!
    let personal_rt = xdg_runtime.join("latch");
    std::fs::create_dir_all(&personal_rt)?;
    let personal_cfg = DaemonConfig {
        daemon: DaemonSection {
            agent_socket: personal_rt.join("agent.sock"),
            betake_socket: personal_rt.join("betake.sock"),
            admin_socket: personal_rt.join("admin.sock"),
            ssh_agent_socket: personal_rt.join("ssh-agent.sock"),
            reverse_proxy_addr: "127.0.0.1:0".parse()?,
            forward_proxy_addr: "127.0.0.1:0".parse()?,
            vault_db_path: tmp.path().join("personal-vault.sqlite"),
            audit_log_path: tmp.path().join("personal-audit.jsonl"),
            audit_head_path: tmp.path().join("personal-audit.head"),
            keys_dir: keys_dir.clone(),
            backup_dir: None,
            user: "kgriset".to_owned(),
            hostname: "macbook-pro".to_owned(),
            machine_id: b64::encode(&[0x77u8; 32]),
            t3_elevation_socket: Some(t3_sock.clone()),
            betake_cookie_socket: None,
            allow_synced_passkeys: false,
            allow_loopback_http: false,
            allow_non_root_keys_dir: true,
            allow_debugger_attach: true,
            allow_loopback_proxy_targets: true,
            strict_forward_proxy: true,
            global_oauth_capture_guard: false,
            allowlisted_tunnel_hosts: Vec::new(),
            agent_allowed_uids: Vec::new(),
            ssh_allowed_uids: Vec::new(),
            betake_allowed_uids: Vec::new(),
            admin_allowed_uids: Vec::new(),
            agent_socket_group: None,
            agent_socket_mode: Some(0o600),
            ssh_socket_mode: Some(0o600),
            age_se_identity_path: None,
            sealed_master_key_path: None,
            age_bin: Some(shim_bin.join("age")),
            profile: None,
            allow_vault_browser_fill: false,
            auto_sync_interval_secs: None,
        },
        vault: Some(VaultConfig {
            backend: VaultBackend::Local,
        }),
        bitwarden: None,
        backup: None,
        capabilities: Vec::new(),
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
