use latch_conformance::{Result, schema_gen};
use latch_daemon::{DaemonConfig, LatchDaemon, StarterSpec, StarterUnseal, StarterVault};
use latch_platform::ProfilePaths;
use latch_protocol::{
    ApproverTransportMessage as Message, ApproverTransportRequest as Request,
    CapabilityApprovalPayload, WebauthnAssertion, b64, decode_ndjson_line, encode_ndjson_line,
    key_id,
};
use latch_vault::{ExecProviderConfig, ExecVaultProvider};
use p256::{
    ecdsa::{DerSignature, SigningKey, signature::Signer as _},
    pkcs8::EncodePublicKey as _,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Output;
use tokio::process::Command;

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_latch-conformance"));
    cmd.current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
    cmd
}

fn passed(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn published_artifacts_match_the_generator_and_runner() -> Result {
    let dir = tempfile::tempdir()?;
    passed(
        cli()
            .args(["--generate-schemas", "--out"])
            .arg(dir.path())
            .output()
            .await?,
    );
    let schemas = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/v1");
    assert_eq!(fs::read_dir(&schemas)?.count(), 5);
    for name in schema_gen::schemas().keys() {
        assert_eq!(
            fs::read(schemas.join(name))?,
            fs::read(dir.path().join(name))?,
            "{name}"
        );
    }
    let output = cli()
        .args(["--vectors", "--format", "json"])
        .output()
        .await?;
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout)?,
        json!({"ok":true,"target":"vectors"})
    );
    passed(output);
    fs::write(dir.path().join("audit-v1.schema.json"), r#"{"not":true}"#)?;
    let bad = cli()
        .args(["--vectors", "--schemas-dir"])
        .arg(dir.path())
        .output()
        .await?;
    assert_eq!(bad.status.code(), Some(1));
    Ok(())
}

#[tokio::test]
async fn daemon_answers_read_only_probes() -> Result {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    let config = DaemonConfig::starter(StarterSpec {
        paths: ProfilePaths::for_profile_with_base("personal", root, root, root)?,
        vault: StarterVault::Local,
        approvers: vec![],
        keys_dirs: vec![],
        proxy_ports: None,
        allow_vault_browser_fill: false,
        enable_browser_socket: true,
        unseal: StarterUnseal::None,
        backup: None,
    })?;
    let daemon = LatchDaemon::start(config, None, None, vec![]).await?;
    let agent = cli()
        .arg("--target-agent")
        .arg(daemon.agent_socket_path())
        .args(["--session-id", "test"])
        .output()
        .await?;
    let missing = cli()
        .arg("--target-agent")
        .arg(daemon.agent_socket_path())
        .args(["--test-cap", "absent"])
        .output()
        .await?;
    let browser = cli()
        .arg("--target-browser")
        .arg(
            daemon
                .browser_socket_path()
                .ok_or("missing browser socket")?,
        )
        .output()
        .await?;
    daemon.shutdown().await;
    passed(agent);
    passed(browser);
    assert_eq!(missing.status.code(), Some(1));
    Ok(())
}

const NOW: i64 = 1793318410;
const RP: &str = "approve.latch.test";
const ORIGIN: &str = "https://approve.latch.test";

fn signing_key() -> Result<(SigningKey, String, String)> {
    let key = SigningKey::from_slice(&[0x44; 32])?;
    let spki = key.verifying_key().to_public_key_der()?;
    Ok((key, key_id(spki.as_bytes()), b64::encode(spki.as_bytes())))
}

fn sign(bytes: &[u8]) -> Result<Message> {
    let payload = CapabilityApprovalPayload::from_canonical_bytes(bytes)?;
    let (key, id, _) = signing_key()?;
    if payload.expires_at <= NOW || !payload.key_ids.contains(&id) {
        return Err("invalid challenge".into());
    }
    let client = latch_helpers::fido2::build_client_data_json(bytes, ORIGIN)?;
    let mut auth = Sha256::digest(RP).to_vec();
    auth.extend([5, 0, 0, 0, 0]);
    let mut signed = auth.clone();
    signed.extend(Sha256::digest(&client));
    let signature: DerSignature = key.sign(&signed);
    Ok(Message::Response {
        decision: "approve".into(),
        key_id: Some(id),
        alg: Some("webauthn-es256".into()),
        signature: Some(b64::encode(signature.as_bytes())),
        webauthn: Some(WebauthnAssertion {
            authenticator_data: b64::encode(&auth),
            client_data_json: b64::encode(&client),
        }),
    })
}

#[test]
#[ignore = "invoked as a standalone NDJSON approver by the parent test"]
fn mock_approver() -> Result {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let request: Request = decode_ndjson_line(&line)?;
    assert!(request.is_request());
    let bytes = b64::decode(&request.payload).ok_or("bad payload")?;
    let mut message = sign(&bytes).unwrap_or(Message::Cancel { reason: None });
    if std::env::var_os("BAD_TEST_SIGNATURE").is_some()
        && let Message::Response { signature, .. } = &mut message
    {
        *signature = Some("AQ".into());
    }
    std::io::stderr().write_all(encode_ndjson_line(&message)?.as_bytes())?;
    Ok(())
}

#[tokio::test]
async fn exec_approver_must_reject_bad_requests_and_sign_the_exact_challenge() -> Result {
    let dir = tempfile::tempdir()?;
    let (_, id, public) = signing_key()?;
    let file = json!({"version":1,"keyId":id,"alg":"webauthn-es256","publicKey":public,
        "label":"TEST_ONLY","securityLevel":"unattested","enrolledAt":"2026-01-01T00:00:00Z",
        "webauthn":{"rpId":RP,"origin":ORIGIN,"credentialId":"AQID"}});
    fs::write(
        dir.path().join(format!("{id}.json")),
        serde_json::to_vec(&file)?,
    )?;
    for tamper in [false, true] {
        let prefix = if tamper {
            "export BAD_TEST_SIGNATURE=1; "
        } else {
            ""
        };
        let script = format!(
            r#"{prefix}exec "$0" --ignored --exact mock_approver --nocapture 2>&1 >/dev/null"#
        );
        let output = cli()
            .args(["--target-approver", "sh", "--arg", "-c", "--arg"])
            .arg(script)
            .arg("--arg")
            .arg(std::env::current_exe()?)
            .arg("--keys-dir")
            .arg(dir.path())
            .arg("--now")
            .arg(NOW.to_string())
            .output()
            .await?;
        if tamper {
            assert_eq!(output.status.code(), Some(1));
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("signature verification failed")
            );
        } else {
            passed(output);
        }
    }
    Ok(())
}

#[tokio::test]
async fn example_helper_conforms_and_works_in_the_vault_provider() -> Result {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join("helper");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/exec-vault-helper.sh"),
        &path,
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    let output = cli()
        .arg("--target-vault-exec")
        .arg(&path)
        .args([
            "--item",
            "demo-service",
            "--field",
            "password",
            "--missing-item",
            "absent",
        ])
        .output()
        .await?;
    assert!(!String::from_utf8_lossy(&output.stdout).contains("demo-placeholder"));
    passed(output);
    let provider = ExecVaultProvider::new(ExecProviderConfig::new("demo", path))?;
    let items = provider.list_metadata().await?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].item_id, "demo-service");
    let field = provider
        .resolve_field(&items[0].item_id, "password")
        .await?;
    assert_eq!(field.value.as_str(), "demo-placeholder-password");
    let totp = provider.resolve_field(&items[0].item_id, "totp").await?;
    assert!(totp.totp_remaining_secs.is_some());
    assert_eq!(totp.value.as_str().len(), 6);
    Ok(())
}

#[tokio::test]
async fn bad_cli_and_bounded_helper_failures_are_distinct() -> Result {
    for args in [
        vec![],
        vec!["--generate-schemas"],
        vec!["--vectors", "--target-agent", "socket"],
        vec!["--target-approver", "cmd"],
        vec!["--vectors", "--item", "x"],
        vec!["--target-agent", "socket", "--vectors-dir", "x"],
        vec!["--vectors", "--out", "x"],
        vec!["--vectors", "--session-id", "x"],
        vec!["--vectors", "--keys-dir", "x"],
        vec!["--vectors", "--arg", "x"],
        vec!["--vectors", "--timeout-secs", "0"],
    ] {
        assert_eq!(cli().args(args).output().await?.status.code(), Some(2));
    }
    for script in [
        "exec sleep 30",
        r#"printf '%65536s\n' '{"items":[]}'"#,
        "echo TEST_ONLY_invalid_reply",
        "echo '{}'",
        "echo '{\"items\":[]}'; echo '{}'",
    ] {
        let output = cli()
            .args([
                "--target-vault-exec",
                "sh",
                "--arg",
                "-c",
                "--arg",
                script,
                "--format",
                "json",
                "--timeout-secs",
                "1",
            ])
            .output()
            .await?;
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout)?["ok"],
            false
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("TEST_ONLY"));
    }
    Ok(())
}
