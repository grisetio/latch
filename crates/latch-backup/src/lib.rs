//! Multi-target encrypted vault backup engine (`ssh`, `rclone`, `local`) for Latch.
//!
//! Exports go through `latchd`'s admin plane, are restore-verified in process against a fresh
//! in-memory `VaultStore`, wrap the recovery key with a post-quantum-only `age` recipient, and
//! upload with hash verification. `prune` and `purge` always require a Tier 3 hardware-signed
//! approval. Socket I/O and the approval ceremony belong to the caller through
//! [`AdminTransport`]; every operation returns a value-free report the caller prints.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use latch_crypto::random_bytes;
use latch_crypto::store::{BackupKey, VaultMasterKey, VaultStore};
use latch_daemon::{
    BackupConfig, BackupTargetConfig, DaemonConfig, validate_pq_age_recipient,
    verify_age_pq_only_header,
};
use latch_protocol::{
    AdminRequest, AdminResponse, ApprovalTier, BackupMaterial, DecisionCode, DestructiveAction,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroize as _;

/// Admin-plane access the backup engine needs. The caller owns the socket client and the
/// hardware approval ceremony; this crate only decides what to request.
pub trait AdminTransport {
    fn send(&self, socket: &Path, request: AdminRequest) -> Result<AdminResponse, String>;

    /// Requests, waits for, and consumes a Tier 3 hardware-signed approval for `action` on
    /// `target`. Returns the approving key ID; fails closed when no approval is granted.
    fn hardware_approval(
        &self,
        socket: &Path,
        action: DestructiveAction,
        target: &str,
    ) -> Result<String, String>;
}

/// Where a backup operation reads its config and which admin socket it talks to.
pub struct BackupContext<'a> {
    /// Resolved `latch.toml` for the profile being backed up.
    pub config_path: &'a Path,
    /// Explicit admin socket for a profile name, overriding the config's
    /// `[daemon].admin_socket` (for example a `--admin-socket` flag).
    pub admin_socket_for: &'a dyn Fn(&str) -> Option<PathBuf>,
    pub transport: &'a dyn AdminTransport,
}

struct Loaded {
    cfg: DaemonConfig,
    profile: String,
    backup: BackupConfig,
    admin_socket: PathBuf,
}

impl BackupContext<'_> {
    fn load(&self) -> Result<Loaded, String> {
        let cfg = DaemonConfig::load_from_path(self.config_path).map_err(|e| e.to_string())?;
        let profile = cfg.effective_profile().to_owned();
        let backup = cfg.backup.clone().ok_or_else(|| {
            format!(
                "no `[backup]` section configured in `{}`",
                self.config_path.display()
            )
        })?;
        let admin_socket =
            (self.admin_socket_for)(&profile).unwrap_or_else(|| cfg.daemon.admin_socket.clone());
        Ok(Loaded {
            cfg,
            profile,
            backup,
            admin_socket,
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct TargetStampInventory {
    pub target_name: String,
    pub target_type: String,
    pub destination: String,
    pub stamps: Vec<BackupStampEntry>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BackupStampEntry {
    pub stamp: String,
    pub has_backup: bool,
    pub has_key_age: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct UploadedTargetResult {
    pub target_name: String,
    pub target_type: String,
    pub backup_dest: String,
    pub key_dest: String,
    pub backup_sha256: String,
    pub key_sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackupFileKind {
    Backup,
    KeyAge,
}

pub fn is_valid_backup_stamp(stamp: &str) -> bool {
    let b = stamp.as_bytes();
    b.len() == 16
        && b.get(0..8)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
        && b.get(8) == Some(&b'T')
        && b.get(9..15)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
        && b.get(15) == Some(&b'Z')
}

fn parse_profile_backup_filename<'a>(
    profile: &str,
    filename: &'a str,
) -> Option<(&'a str, BackupFileKind)> {
    let prefix = backup_prefix(profile);
    let rest = filename.strip_prefix(&prefix)?;
    if let Some(stamp) = rest.strip_suffix(".backup")
        && is_valid_backup_stamp(stamp)
    {
        return Some((stamp, BackupFileKind::Backup));
    }
    if let Some(stamp) = rest.strip_suffix(".key.age")
        && is_valid_backup_stamp(stamp)
    {
        return Some((stamp, BackupFileKind::KeyAge));
    }
    None
}

fn backup_prefix(profile: &str) -> String {
    format!("latch-vault-{profile}-")
}

fn backup_filenames(profile: &str, stamp: &str) -> (String, String) {
    let prefix = backup_prefix(profile);
    (
        format!("{prefix}{stamp}.backup"),
        format!("{prefix}{stamp}.key.age"),
    )
}

pub fn shell_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Pure-Rust RFC 1321 MD5 digest for `rclone hashsum md5` fallback (e.g. Google Drive remotes
/// that do not expose SHA-256). Used solely for upload integrity checks, never for security.
pub fn md5_hex(data: &[u8]) -> String {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            let b = chunk.get(off..off + 4).unwrap_or(&[0, 0, 0, 0]);
            *word = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(SHIFTS[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    hex::encode(out)
}

fn select_targets<'a>(
    targets: &'a [BackupTargetConfig],
    filter_name: Option<&str>,
) -> Result<Vec<&'a BackupTargetConfig>, String> {
    if targets.is_empty() {
        return Err("no `[backup].targets` configured".to_owned());
    }
    if let Some(name) = filter_name {
        let found: Vec<&BackupTargetConfig> = targets.iter().filter(|t| t.name() == name).collect();
        if found.is_empty() {
            return Err(format!("backup target `{name}` not found in config"));
        }
        return Ok(found);
    }
    Ok(targets.iter().collect())
}

fn create_tempdir_0700() -> Result<tempfile::TempDir, String> {
    let dir = tempfile::tempdir().map_err(|e| format!("failed creating temp dir: {e}"))?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed setting 0700 on temp dir: {e}"))?;
    Ok(dir)
}

fn write_0600_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed creating `{}`: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("failed writing `{}`: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed syncing `{}`: {e}", path.display()))?;
    Ok(())
}

fn age_encrypt_to_pq_recipient(recipient: &str, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    validate_pq_age_recipient(recipient).map_err(|e| e.to_string())?;
    let mut child = Command::new("age")
        .arg("-e")
        .arg("-r")
        .arg(recipient)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning `age -e`: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(plaintext)
            .map_err(|e| format!("failed writing to `age` stdin: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for `age`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`age -e` failed (status {}): {}",
            output.status,
            stderr.trim()
        ));
    }
    verify_age_pq_only_header(&output.stdout)?;
    Ok(output.stdout)
}

fn age_decrypt_with_identity(
    identity_path: &Path,
    ciphertext_path: &Path,
) -> Result<Vec<u8>, String> {
    let output = Command::new("age")
        .arg("-d")
        .arg("-i")
        .arg(identity_path)
        .arg(ciphertext_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed spawning `age -d`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`age -d` failed (status {}): {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(output.stdout)
}

/// Computes the minimum number of restored vault items required during `backup run`
/// restore verification.
///
/// Honors an explicit `[backup].min_items` override verbatim; otherwise counts vault-backed
/// capabilities excluding `approval_tier = "deny"` tombstones.
pub fn effective_min_items(cfg: &DaemonConfig, backup_cfg: &BackupConfig) -> usize {
    backup_cfg.min_items.unwrap_or_else(|| {
        cfg.capabilities
            .iter()
            .filter(|c| c.vault_item_id.is_some() && c.approval_tier != ApprovalTier::Deny)
            .count()
    })
}

/// Outcome of `backup run`. `failures` lists targets that did not receive a verified copy.
#[derive(Clone, Debug, Serialize)]
pub struct RunReport {
    pub profile: String,
    pub stamp: String,
    pub items_restored_verified: usize,
    pub min_items: usize,
    pub uploads: Vec<UploadedTargetResult>,
    pub failures: Vec<String>,
}

impl fmt::Display for RunReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "backup `{}` restore-verified ({} items >= {})",
            self.stamp, self.items_restored_verified, self.min_items
        )?;
        for r in &self.uploads {
            write!(
                f,
                "\n  [ok] {} ({}): {} (sha256={}) & {} (sha256={})",
                r.target_name,
                r.target_type,
                r.backup_dest,
                r.backup_sha256,
                r.key_dest,
                r.key_sha256
            )?;
        }
        for failure in &self.failures {
            write!(f, "\n  [fail] {failure}")?;
        }
        Ok(())
    }
}

/// Exports an encrypted vault backup through `admin.sock`, restore-verifies it in process,
/// PQ-wraps its recovery key, and uploads both files to every selected target.
pub fn backup_run(
    ctx: &BackupContext<'_>,
    target_filter: Option<&str>,
) -> Result<RunReport, String> {
    let Loaded {
        cfg,
        profile: eff_profile,
        backup: backup_cfg,
        admin_socket: admin_sock,
    } = ctx.load()?;
    validate_pq_age_recipient(&backup_cfg.recipient).map_err(|e| e.to_string())?;
    let targets = select_targets(&backup_cfg.targets, target_filter)?;

    // 1. Generate 32 random bytes in RAM (zeroized on drop)
    let mut raw_key = random_bytes::<32>().map_err(|e| e.to_string())?;
    let mut raw_key_b64 = URL_SAFE_NO_PAD.encode(raw_key);

    // 2. Create 0700 tempdir and export encrypted backup via admin.sock
    let tmp = create_tempdir_0700()?;
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let (backup_name, key_name) = backup_filenames(&eff_profile, &stamp);
    let local_backup_path = tmp.path().join(&backup_name);
    let local_key_path = tmp.path().join(&key_name);

    let export_resp = ctx
        .transport
        .send(
            &admin_sock,
            AdminRequest::Backup {
                output_path: local_backup_path.display().to_string(),
                material: BackupMaterial {
                    passphrase: None,
                    raw_key_b64url: Some(raw_key_b64.clone()),
                },
            },
        )
        .map_err(|e| {
            raw_key.zeroize();
            raw_key_b64.zeroize();
            format!("admin.sock backup export failed: {e}")
        })?;
    if export_resp.code != DecisionCode::Ok {
        raw_key.zeroize();
        raw_key_b64.zeroize();
        return Err(format!(
            "vault backup export refused ({}): {}",
            export_resp.code,
            export_resp.message.as_deref().unwrap_or("unknown error")
        ));
    }

    // 3. Restore-verify the .backup file directly in-process against a fresh VaultStore.
    let backup_bytes = std::fs::read(&local_backup_path).map_err(|e| {
        raw_key.zeroize();
        raw_key_b64.zeroize();
        format!("failed reading exported backup: {e}")
    })?;
    let verify_mk = VaultMasterKey::generate().map_err(|e| e.to_string())?;
    let verify_store = VaultStore::open_in_memory(verify_mk).map_err(|e| e.to_string())?;
    let restored_count = verify_store
        .import_encrypted_backup(&backup_bytes, &BackupKey::RawKey(raw_key))
        .map_err(|e| {
            raw_key.zeroize();
            raw_key_b64.zeroize();
            format!("in-process restore verification FAILED: {e}")
        })?;
    let min_items = effective_min_items(&cfg, &backup_cfg);
    if restored_count < min_items {
        raw_key.zeroize();
        raw_key_b64.zeroize();
        return Err(format!(
            "restore verification failed: restored {restored_count} items, expected at least {min_items}"
        ));
    }

    // 4. Wrap recovery key with PQ-only `age -e -r <recipient>` and verify the header.
    let mut key_payload = format!("{raw_key_b64}\n").into_bytes();
    let wrapped_key_res = age_encrypt_to_pq_recipient(&backup_cfg.recipient, &key_payload);
    key_payload.zeroize();
    raw_key.zeroize();
    raw_key_b64.zeroize();
    let wrapped_key_bytes = wrapped_key_res?;
    write_0600_file(&local_key_path, &wrapped_key_bytes)?;

    let backup_sha256 = sha256_hex(&backup_bytes);
    let backup_md5 = md5_hex(&backup_bytes);
    let key_sha256 = sha256_hex(&wrapped_key_bytes);
    let key_md5 = md5_hex(&wrapped_key_bytes);

    // 5. Upload both files to every selected target and verify integrity.
    let mut uploads = Vec::with_capacity(targets.len());
    let mut failures = Vec::new();
    for target in targets {
        match upload_pair_to_target(
            target,
            &local_backup_path,
            &backup_name,
            &backup_bytes,
            &backup_sha256,
            &backup_md5,
            &local_key_path,
            &key_name,
            &wrapped_key_bytes,
            &key_sha256,
            &key_md5,
        ) {
            Ok((b_dest, k_dest)) => uploads.push(UploadedTargetResult {
                target_name: target.name().to_owned(),
                target_type: target.kind_str().to_owned(),
                backup_dest: b_dest,
                key_dest: k_dest,
                backup_sha256: backup_sha256.clone(),
                key_sha256: key_sha256.clone(),
            }),
            Err(e) => failures.push(format!("target `{}` failed: {e}", target.name())),
        }
    }

    Ok(RunReport {
        profile: eff_profile,
        stamp,
        items_restored_verified: restored_count,
        min_items,
        uploads,
        failures,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "upload helper takes local paths, bytes, and precomputed sha256/md5 digests for both files"
)]
fn upload_pair_to_target(
    target: &BackupTargetConfig,
    backup_local: &Path,
    backup_name: &str,
    backup_bytes: &[u8],
    backup_sha256: &str,
    backup_md5: &str,
    key_local: &Path,
    key_name: &str,
    key_bytes: &[u8],
    key_sha256: &str,
    key_md5: &str,
) -> Result<(String, String), String> {
    match target {
        BackupTargetConfig::Local { path, .. } => {
            std::fs::create_dir_all(path).map_err(|e| {
                format!("failed creating local target dir `{}`: {e}", path.display())
            })?;
            let b_dest = upload_local_atomic(path, backup_name, backup_bytes, backup_sha256)?;
            let k_dest = upload_local_atomic(path, key_name, key_bytes, key_sha256)?;
            Ok((b_dest.display().to_string(), k_dest.display().to_string()))
        }
        BackupTargetConfig::Ssh {
            host, remote_dir, ..
        } => {
            let mkdir_cmd = format!("install -d -m 0700 {}", shell_single_quote(remote_dir));
            run_ssh_command(host, &mkdir_cmd, None)?;
            let b_dest =
                upload_ssh_atomic(host, remote_dir, backup_name, backup_bytes, backup_sha256)?;
            let k_dest = upload_ssh_atomic(host, remote_dir, key_name, key_bytes, key_sha256)?;
            Ok((b_dest, k_dest))
        }
        BackupTargetConfig::Rclone { remote, .. } => {
            let b_dest = upload_rclone_verified(
                remote,
                backup_local,
                backup_name,
                backup_sha256,
                backup_md5,
            )?;
            let k_dest = upload_rclone_verified(remote, key_local, key_name, key_sha256, key_md5)?;
            Ok((b_dest, k_dest))
        }
    }
}

fn upload_local_atomic(
    dir: &Path,
    filename: &str,
    bytes: &[u8],
    expected_sha256: &str,
) -> Result<PathBuf, String> {
    let suffix = hex::encode(random_bytes::<8>().map_err(|e| e.to_string())?);
    let tmp_path = dir.join(format!(".{filename}.tmp.{suffix}"));
    let final_path = dir.join(filename);
    write_0600_file(&tmp_path, bytes)?;
    std::fs::rename(&tmp_path, &final_path)
        .map_err(|e| format!("failed renaming `{}`: {e}", final_path.display()))?;
    let readback = std::fs::read(&final_path)
        .map_err(|e| format!("failed reading back `{}`: {e}", final_path.display()))?;
    let actual = sha256_hex(&readback);
    if actual != expected_sha256 {
        return Err(format!(
            "local SHA-256 mismatch on `{}`: expected {expected_sha256}, got {actual}",
            final_path.display()
        ));
    }
    Ok(final_path)
}

fn run_ssh_command(
    host: &str,
    remote_cmd: &str,
    stdin_bytes: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new("ssh");
    cmd.arg("--").arg(host).arg(remote_cmd);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning `ssh` for `{host}`: {e}"))?;
    if let Some(data) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(data)
            .map_err(|e| format!("failed writing stdin to `ssh`: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for `ssh`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "ssh command on `{host}` failed (status {}): {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(output.stdout)
}

fn upload_ssh_atomic(
    host: &str,
    remote_dir: &str,
    filename: &str,
    bytes: &[u8],
    expected_sha256: &str,
) -> Result<String, String> {
    let dir_clean = remote_dir.trim_end_matches('/');
    let suffix = hex::encode(random_bytes::<8>().map_err(|e| e.to_string())?);
    let tmp_remote = format!("{dir_clean}/.{filename}.tmp.{suffix}");
    let final_remote = format!("{dir_clean}/{filename}");
    let q_tmp = shell_single_quote(&tmp_remote);
    let q_final = shell_single_quote(&final_remote);
    let script = format!(
        "umask 077 && cat > {q_tmp} && chmod 600 {q_tmp} && mv -f {q_tmp} {q_final} && (sha256sum {q_final} 2>/dev/null || shasum -a 256 {q_final})"
    );
    let stdout = run_ssh_command(host, &script, Some(bytes))?;
    let stdout_str = String::from_utf8_lossy(&stdout);
    let actual = stdout_str
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if actual != expected_sha256 {
        return Err(format!(
            "remote SHA-256 mismatch on `{host}:{final_remote}`: expected {expected_sha256}, got `{actual}`"
        ));
    }
    Ok(format!("{host}:{final_remote}"))
}

fn upload_rclone_verified(
    remote: &str,
    local_path: &Path,
    filename: &str,
    expected_sha256: &str,
    expected_md5: &str,
) -> Result<String, String> {
    let base = remote.trim_end_matches('/');
    let dest = format!("{base}/{filename}");

    let copy_out = Command::new("rclone")
        .arg("copyto")
        .arg(local_path)
        .arg(&dest)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed spawning `rclone copyto`: {e}"))?;
    if !copy_out.status.success() {
        let stderr = String::from_utf8_lossy(&copy_out.stderr);
        return Err(format!(
            "`rclone copyto` to `{dest}` failed (status {}): {}",
            copy_out.status,
            stderr.trim()
        ));
    }

    // Try SHA-256 first, fall back to MD5 when remote (e.g. Google Drive) does not support SHA-256.
    if let Some(remote_sha) = rclone_hashsum("sha256", &dest) {
        if remote_sha.eq_ignore_ascii_case(expected_sha256) {
            return Ok(dest);
        }
        return Err(format!(
            "rclone SHA-256 mismatch on `{dest}`: expected {expected_sha256}, got {remote_sha}"
        ));
    }
    if let Some(remote_md5) = rclone_hashsum("md5", &dest) {
        if remote_md5.eq_ignore_ascii_case(expected_md5) {
            return Ok(dest);
        }
        return Err(format!(
            "rclone MD5 mismatch on `{dest}`: expected {expected_md5}, got {remote_md5}"
        ));
    }
    Err(format!(
        "rclone hash verification failed on `{dest}` (neither sha256 nor md5 supported/returned)"
    ))
}

fn rclone_hashsum(alg: &str, dest: &str) -> Option<String> {
    let out = Command::new("rclone")
        .args(["hashsum", alg, dest])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let expected_len = if alg == "sha256" { 64 } else { 32 };
    let text = String::from_utf8_lossy(&out.stdout);
    let token = text.split_whitespace().next()?;
    if token.len() == expected_len && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

fn list_target_filenames(target: &BackupTargetConfig) -> Result<Vec<String>, String> {
    match target {
        BackupTargetConfig::Local { path, .. } => {
            if !path.exists() {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            let entries = std::fs::read_dir(path)
                .map_err(|e| format!("failed listing `{}`: {e}", path.display()))?;
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    out.push(name.to_owned());
                }
            }
            Ok(out)
        }
        BackupTargetConfig::Ssh {
            host, remote_dir, ..
        } => {
            let cmd = format!(
                "ls -1 {} 2>/dev/null || true",
                shell_single_quote(remote_dir)
            );
            let out = run_ssh_command(host, &cmd, None)?;
            Ok(String::from_utf8_lossy(&out)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect())
        }
        BackupTargetConfig::Rclone { remote, .. } => {
            let out = Command::new("rclone")
                .args(["lsf", remote.trim_end_matches('/')])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| format!("failed spawning `rclone lsf`: {e}"))?;
            if !out.status.success() {
                return Ok(Vec::new());
            }
            Ok(String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|l| l.trim().trim_end_matches('/'))
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect())
        }
    }
}

pub fn list_profile_backups_on_targets(
    profile: &str,
    targets: &[BackupTargetConfig],
) -> Result<Vec<TargetStampInventory>, String> {
    let mut inventories = Vec::with_capacity(targets.len());

    for target in targets {
        let files = list_target_filenames(target)?;
        let mut by_stamp: BTreeMap<String, (bool, bool)> = BTreeMap::new();
        for name in files {
            let Some((stamp, kind)) = parse_profile_backup_filename(profile, &name) else {
                continue;
            };
            let slot = by_stamp.entry(stamp.to_owned()).or_insert((false, false));
            match kind {
                BackupFileKind::Backup => slot.0 = true,
                BackupFileKind::KeyAge => slot.1 = true,
            }
        }
        let mut stamps: Vec<BackupStampEntry> = by_stamp
            .into_iter()
            .map(|(stamp, (has_backup, has_key_age))| BackupStampEntry {
                stamp,
                has_backup,
                has_key_age,
            })
            .collect();
        stamps.sort_by(|a, b| b.stamp.cmp(&a.stamp));

        inventories.push(TargetStampInventory {
            target_name: target.name().to_owned(),
            target_type: target.kind_str().to_owned(),
            destination: target.destination_display(),
            stamps,
        });
    }
    Ok(inventories)
}

fn download_file_from_target(
    target: &BackupTargetConfig,
    filename: &str,
    local_dest: &Path,
) -> Result<(), String> {
    match target {
        BackupTargetConfig::Local { path, .. } => {
            let src = path.join(filename);
            let bytes = std::fs::read(&src)
                .map_err(|e| format!("failed reading `{}`: {e}", src.display()))?;
            write_0600_file(local_dest, &bytes)
        }
        BackupTargetConfig::Ssh {
            host, remote_dir, ..
        } => {
            let remote_path = format!("{}/{}", remote_dir.trim_end_matches('/'), filename);
            let cmd = format!("cat {}", shell_single_quote(&remote_path));
            let bytes = run_ssh_command(host, &cmd, None)?;
            write_0600_file(local_dest, &bytes)
        }
        BackupTargetConfig::Rclone { remote, .. } => {
            let src = format!("{}/{}", remote.trim_end_matches('/'), filename);
            let out = Command::new("rclone")
                .arg("copyto")
                .arg(&src)
                .arg(local_dest)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| format!("failed spawning `rclone copyto`: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(format!(
                    "`rclone copyto` from `{src}` failed (status {}): {}",
                    out.status,
                    stderr.trim()
                ));
            }
            let _ = std::fs::set_permissions(local_dest, std::fs::Permissions::from_mode(0o600));
            Ok(())
        }
    }
}

fn delete_files_on_target(target: &BackupTargetConfig, filenames: &[String]) -> Result<(), String> {
    if filenames.is_empty() {
        return Ok(());
    }
    match target {
        BackupTargetConfig::Local { path, .. } => {
            for f in filenames {
                let p = path.join(f);
                if p.exists() {
                    std::fs::remove_file(&p)
                        .map_err(|e| format!("failed removing `{}`: {e}", p.display()))?;
                }
            }
            Ok(())
        }
        BackupTargetConfig::Ssh {
            host, remote_dir, ..
        } => {
            let base = remote_dir.trim_end_matches('/');
            let quoted: Vec<String> = filenames
                .iter()
                .map(|f| shell_single_quote(&format!("{base}/{f}")))
                .collect();
            let cmd = format!("rm -f {}", quoted.join(" "));
            let _ = run_ssh_command(host, &cmd, None)?;
            Ok(())
        }
        BackupTargetConfig::Rclone { remote, .. } => {
            let base = remote.trim_end_matches('/');
            for f in filenames {
                let target_file = format!("{base}/{f}");
                let out = Command::new("rclone")
                    .args(["deletefile", &target_file])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .output()
                    .map_err(|e| format!("failed spawning `rclone deletefile`: {e}"))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(format!(
                        "`rclone deletefile {target_file}` failed (status {}): {}",
                        out.status,
                        stderr.trim()
                    ));
                }
            }
            Ok(())
        }
    }
}

pub fn purge_profile_backups_on_targets(
    profile: &str,
    targets: &[BackupTargetConfig],
) -> Result<Vec<String>, String> {
    let mut deleted = Vec::new();
    for target in targets {
        let files = list_target_filenames(target)?;
        let matching: Vec<String> = files
            .into_iter()
            .filter(|f| parse_profile_backup_filename(profile, f).is_some())
            .collect();
        delete_files_on_target(target, &matching)?;
        for f in matching {
            deleted.push(format!("{}:{f}", target.name()));
        }
    }
    Ok(deleted)
}

/// Plans filenames to prune for a single target (stamps sorted newest-first).
/// Only complete `(has_backup && has_key_age)` pairs count toward `keep`, so a failed/incomplete
/// upload can never evict the last restorable backup.
pub fn plan_prune_stamps(profile: &str, stamps: &[BackupStampEntry], keep: usize) -> Vec<String> {
    let mut to_delete = Vec::new();
    let mut complete_kept = 0usize;
    for entry in stamps {
        let is_complete = entry.has_backup && entry.has_key_age;
        if is_complete {
            if complete_kept < keep {
                complete_kept += 1;
                continue;
            }
        } else if complete_kept < keep {
            continue;
        }
        let (b, k) = backup_filenames(profile, &entry.stamp);
        if entry.has_backup {
            to_delete.push(b);
        }
        if entry.has_key_age {
            to_delete.push(k);
        }
    }
    to_delete
}

/// Backup stamps per target for `backup list`.
#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct ListReport(pub Vec<TargetStampInventory>);

impl fmt::Display for ListReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for inv in &self.0 {
            if !first {
                writeln!(f)?;
            }
            first = false;
            write!(
                f,
                "Target `{}` ({}): {}",
                inv.target_name, inv.target_type, inv.destination
            )?;
            if inv.stamps.is_empty() {
                write!(f, "\n  (no backups)")?;
            }
            for s in &inv.stamps {
                write!(
                    f,
                    "\n  {}  backup={}  key_age={}",
                    s.stamp, s.has_backup, s.has_key_age
                )?;
            }
        }
        Ok(())
    }
}

/// Lists this profile's backup stamps on the selected targets. Needs no daemon.
pub fn backup_list(config_path: &Path, target_filter: Option<&str>) -> Result<ListReport, String> {
    let cfg = DaemonConfig::load_from_path(config_path).map_err(|e| e.to_string())?;
    let backup_cfg = cfg.backup.as_ref().ok_or_else(|| {
        format!(
            "no `[backup]` section configured in `{}`",
            config_path.display()
        )
    })?;
    let selected: Vec<BackupTargetConfig> = select_targets(&backup_cfg.targets, target_filter)?
        .into_iter()
        .cloned()
        .collect();
    list_profile_backups_on_targets(cfg.effective_profile(), &selected).map(ListReport)
}

#[derive(Clone, Debug, Serialize)]
pub struct RestoreReport {
    pub profile: String,
    pub stamp: String,
    pub from: String,
    pub items_imported: u64,
}

impl fmt::Display for RestoreReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "restored backup `{}` from `{}` ({} items imported)",
            self.stamp, self.from, self.items_imported
        )
    }
}

/// What `backup restore` downloads and how it unwraps the recovery key.
pub struct RestoreRequest<'a> {
    /// Stamp (`YYYYMMDDTHHMMSSZ`) or `latest`.
    pub stamp: &'a str,
    pub from_target: &'a str,
    pub identity_path: &'a Path,
    /// Optional `age`-sealed identity unwrapped by `identity_path` first (two-stage unwrap).
    pub sealed_key_path: Option<&'a Path>,
}

/// Downloads, unwraps, and imports a backup snapshot into the profile's running daemon.
pub fn backup_restore(
    ctx: &BackupContext<'_>,
    request: &RestoreRequest<'_>,
) -> Result<RestoreReport, String> {
    let Loaded {
        profile: eff_profile,
        backup: backup_cfg,
        admin_socket: admin_sock,
        ..
    } = ctx.load()?;
    let from_target = request.from_target;
    let target = select_targets(&backup_cfg.targets, Some(from_target))?
        .into_iter()
        .next()
        .ok_or_else(|| format!("backup target `{from_target}` not found"))?;

    let stamp = if request.stamp == "latest" {
        let invs = list_profile_backups_on_targets(&eff_profile, std::slice::from_ref(target))?;
        invs.first()
            .and_then(|inv| {
                inv.stamps
                    .iter()
                    .find(|s| s.has_backup && s.has_key_age)
                    .map(|s| s.stamp.clone())
            })
            .ok_or_else(|| format!("no complete backup stamps found on target `{from_target}`"))?
    } else {
        if !is_valid_backup_stamp(request.stamp) {
            return Err(format!(
                "invalid backup stamp `{}`: expected `YYYYMMDDTHHMMSSZ` or `latest`",
                request.stamp
            ));
        }
        request.stamp.to_owned()
    };

    let tmp = create_tempdir_0700()?;
    let (backup_name, key_name) = backup_filenames(&eff_profile, &stamp);
    let local_backup = tmp.path().join(&backup_name);
    let local_key = tmp.path().join(&key_name);

    download_file_from_target(target, &backup_name, &local_backup)?;
    download_file_from_target(target, &key_name, &local_key)?;

    // Unwrap the recovery key in memory (supporting an optional two-stage `--sealed-key`).
    let mut unwrapped_bytes = if let Some(sealed_path) = request.sealed_key_path {
        let mut inner_identity = age_decrypt_with_identity(request.identity_path, sealed_path)?;
        let temp_id_path = tmp.path().join("unsealed-identity.txt");
        let written = write_0600_file(&temp_id_path, &inner_identity);
        inner_identity.zeroize();
        written?;
        age_decrypt_with_identity(&temp_id_path, &local_key)?
    } else {
        age_decrypt_with_identity(request.identity_path, &local_key)?
    };
    let recovery_key = std::str::from_utf8(&unwrapped_bytes)
        .map(|s| s.trim().to_owned())
        .map_err(|_| "decrypted recovery key is not valid UTF-8".to_owned());
    unwrapped_bytes.zeroize();

    let import_resp = ctx
        .transport
        .send(
            &admin_sock,
            AdminRequest::ImportBackup {
                input_path: local_backup.display().to_string(),
                material: BackupMaterial {
                    passphrase: None,
                    raw_key_b64url: Some(recovery_key?),
                },
            },
        )
        .map_err(|e| format!("admin.sock backup import failed: {e}"))?;

    if import_resp.code != DecisionCode::Ok {
        return Err(format!(
            "vault backup import failed ({}): {}",
            import_resp.code,
            import_resp.message.as_deref().unwrap_or("unknown error")
        ));
    }

    Ok(RestoreReport {
        profile: eff_profile,
        stamp,
        from: from_target.to_owned(),
        items_imported: import_resp
            .details
            .get("items_imported")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    })
}

/// Outcome of `backup prune` or `backup purge`.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum DeleteReport {
    /// `--dry-run`: the files that would be deleted; nothing was approved or removed.
    DryRun {
        profile: String,
        action: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        keep: Option<usize>,
        dry_run: bool,
        files: Vec<String>,
    },
    /// Nothing matched, so no approval was requested.
    Nothing { pruned: usize },
    /// Files deleted after a hardware-signed approval.
    Deleted {
        profile: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pruned: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        purged: Option<usize>,
        approving_key_id: String,
        files: Vec<String>,
    },
}

impl fmt::Display for DeleteReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DryRun {
                action,
                keep,
                files,
                ..
            } => {
                let command = match keep {
                    Some(keep) => format!("backup {action} --keep {keep}"),
                    None => format!("backup {action}"),
                };
                write!(
                    f,
                    "DRY RUN — `{command}` would delete {} files:",
                    files.len()
                )?;
                for file in files {
                    write!(f, "\n  {file}")?;
                }
                Ok(())
            }
            Self::Nothing { .. } => f.write_str("nothing to prune"),
            Self::Deleted {
                pruned,
                approving_key_id,
                files,
                ..
            } => {
                let verb = if pruned.is_some() { "pruned" } else { "purged" };
                write!(
                    f,
                    "{verb} {} backup files (approved by key `{approving_key_id}`)",
                    files.len()
                )
            }
        }
    }
}

/// Prunes old backup stamps keeping the newest `keep` complete pairs per target. Deleting
/// requires a hardware-signed approval unless `dry_run`.
pub fn backup_prune(
    ctx: &BackupContext<'_>,
    keep: usize,
    target_filter: Option<&str>,
    dry_run: bool,
) -> Result<DeleteReport, String> {
    let Loaded {
        profile: eff_profile,
        backup: backup_cfg,
        admin_socket: admin_sock,
        ..
    } = ctx.load()?;
    let selected: Vec<BackupTargetConfig> = select_targets(&backup_cfg.targets, target_filter)?
        .into_iter()
        .cloned()
        .collect();

    let inventories = list_profile_backups_on_targets(&eff_profile, &selected)?;
    let mut plan: Vec<(BackupTargetConfig, Vec<String>)> = Vec::new();
    let mut files = Vec::new();
    for (target, inv) in selected.into_iter().zip(inventories) {
        let to_delete = plan_prune_stamps(&eff_profile, &inv.stamps, keep);
        for f in &to_delete {
            files.push(format!("{}:{f}", target.name()));
        }
        plan.push((target, to_delete));
    }

    if dry_run {
        return Ok(DeleteReport::DryRun {
            profile: eff_profile,
            action: "prune",
            keep: Some(keep),
            dry_run: true,
            files,
        });
    }
    if files.is_empty() {
        return Ok(DeleteReport::Nothing { pruned: 0 });
    }

    let approval_target = format!("prune:{eff_profile}:keep={keep}:files={}", files.len());
    let approving_key_id = ctx.transport.hardware_approval(
        &admin_sock,
        DestructiveAction::PruneBackups,
        &approval_target,
    )?;
    for (target, target_files) in &plan {
        delete_files_on_target(target, target_files)?;
    }
    Ok(DeleteReport::Deleted {
        profile: eff_profile,
        pruned: Some(files.len()),
        purged: None,
        approving_key_id,
        files,
    })
}

/// Purges every backup file of this profile on the selected targets. Always requires a
/// hardware-signed approval unless `dry_run` (there is no `--yes` bypass).
pub fn backup_purge(
    ctx: &BackupContext<'_>,
    target_filter: Option<&str>,
    dry_run: bool,
) -> Result<DeleteReport, String> {
    let Loaded {
        profile: eff_profile,
        backup: backup_cfg,
        admin_socket: admin_sock,
        ..
    } = ctx.load()?;
    let selected: Vec<BackupTargetConfig> = select_targets(&backup_cfg.targets, target_filter)?
        .into_iter()
        .cloned()
        .collect();

    let mut plan: Vec<(BackupTargetConfig, Vec<String>)> = Vec::new();
    let mut files = Vec::new();
    let mut target_names = BTreeSet::new();
    for target in selected {
        target_names.insert(target.name().to_owned());
        let matching: Vec<String> = list_target_filenames(&target)?
            .into_iter()
            .filter(|f| parse_profile_backup_filename(&eff_profile, f).is_some())
            .collect();
        for f in &matching {
            files.push(format!("{}:{f}", target.name()));
        }
        plan.push((target, matching));
    }

    if dry_run {
        return Ok(DeleteReport::DryRun {
            profile: eff_profile,
            action: "purge",
            keep: None,
            dry_run: true,
            files,
        });
    }

    let target_list: Vec<String> = target_names.into_iter().collect();
    let approval_target = format!("purge:{eff_profile}:targets={}", target_list.join(","));
    let approving_key_id = ctx.transport.hardware_approval(
        &admin_sock,
        DestructiveAction::PurgeBackups,
        &approval_target,
    )?;
    for (target, target_files) in &plan {
        delete_files_on_target(target, target_files)?;
    }
    Ok(DeleteReport::Deleted {
        profile: eff_profile,
        pruned: None,
        purged: Some(files.len()),
        approving_key_id,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn age_pq_only_header_verification_accepts_pq_and_rejects_classical() {
        let good_pq =
            b"age-encryption.org/v1\n-> mlkem768x25519 abcdef123456\nAAAA\n--- MACVALUE\npayload";
        assert!(verify_age_pq_only_header(good_pq).is_ok());

        let good_tagpq =
            b"age-encryption.org/v1\n-> mlkem768x25519-tag abcdef\nAAAA\n--- MACVALUE\npayload";
        assert!(verify_age_pq_only_header(good_tagpq).is_ok());

        for bad in [
            &b"age-encryption.org/v1\n-> X25519 abcdef\nAAAA\n--- MACVALUE\npayload"[..],
            &b"age-encryption.org/v1\n-> piv-p256 abcdef\nAAAA\n--- MACVALUE\npayload"[..],
            &b"age-encryption.org/v1\n-> scrypt salt 18\nAAAA\n--- MACVALUE\npayload"[..],
            &b"age-encryption.org/v1\n-> mlkem768x25519 abc\n-> X25519 def\n--- MAC\npayload"[..],
            &b"age-encryption.org/v1\n--- MAC\npayload"[..],
        ] {
            assert!(
                verify_age_pq_only_header(bad).is_err(),
                "expected classical/mixed header rejection"
            );
        }
    }

    #[test]
    fn shell_single_quote_escapes_embedded_quotes() {
        assert_eq!(shell_single_quote("/var/backups"), "'/var/backups'");
        assert_eq!(shell_single_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn strict_backup_filename_parser_prevents_profile_prefix_collision_and_traversal()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(is_valid_backup_stamp("20261211T153000Z"));
        for bad in [
            "",
            "latest",
            "../escape",
            "20261211T15300Z",
            "20261211T153000",
            "20261211X153000Z",
            "prod-20261211T153000Z",
            "20261211T153000Z/../../etc/passwd",
        ] {
            assert!(!is_valid_backup_stamp(bad), "expected invalid stamp: {bad}");
        }

        let dir = tempfile::tempdir()?;
        let acme_b = "latch-vault-acme-20261211T120000Z.backup";
        let acme_k = "latch-vault-acme-20261211T120000Z.key.age";
        let prod_b = "latch-vault-acme-prod-20261211T130000Z.backup";
        let prod_k = "latch-vault-acme-prod-20261211T130000Z.key.age";
        for f in [acme_b, acme_k, prod_b, prod_k] {
            std::fs::write(dir.path().join(f), b"data")?;
        }
        let target = BackupTargetConfig::Local {
            name: "disk".to_owned(),
            path: dir.path().to_path_buf(),
        };

        let acme_invs = list_profile_backups_on_targets("acme", std::slice::from_ref(&target))?;
        assert_eq!(acme_invs.len(), 1);
        assert_eq!(acme_invs[0].stamps.len(), 1);
        assert_eq!(acme_invs[0].stamps[0].stamp, "20261211T120000Z");

        let prod_invs =
            list_profile_backups_on_targets("acme-prod", std::slice::from_ref(&target))?;
        assert_eq!(prod_invs[0].stamps.len(), 1);
        assert_eq!(prod_invs[0].stamps[0].stamp, "20261211T130000Z");

        // Purging `acme` MUST NOT touch `acme-prod`'s files!
        let deleted = purge_profile_backups_on_targets("acme", std::slice::from_ref(&target))?;
        assert_eq!(deleted.len(), 2);
        assert!(!dir.path().join(acme_b).exists());
        assert!(!dir.path().join(acme_k).exists());
        assert!(dir.path().join(prod_b).exists());
        assert!(dir.path().join(prod_k).exists());
        Ok(())
    }

    #[test]
    fn prune_counts_only_complete_backup_pairs_toward_keep() {
        let stamps = vec![
            // Newest is an incomplete failed upload (missing .key.age)
            BackupStampEntry {
                stamp: "20261211T150000Z".to_owned(),
                has_backup: true,
                has_key_age: false,
            },
            // Only complete restorable backup
            BackupStampEntry {
                stamp: "20261211T140000Z".to_owned(),
                has_backup: true,
                has_key_age: true,
            },
            // Older complete backup
            BackupStampEntry {
                stamp: "20261211T130000Z".to_owned(),
                has_backup: true,
                has_key_age: true,
            },
            // Older incomplete orphan
            BackupStampEntry {
                stamp: "20261211T120000Z".to_owned(),
                has_backup: false,
                has_key_age: true,
            },
        ];

        // keep=1 MUST keep 140000Z (last complete pair) and prune 130000Z + 120000Z!
        let del = plan_prune_stamps("acme", &stamps, 1);
        assert_eq!(
            del,
            vec![
                "latch-vault-acme-20261211T130000Z.backup".to_owned(),
                "latch-vault-acme-20261211T130000Z.key.age".to_owned(),
                "latch-vault-acme-20261211T120000Z.key.age".to_owned(),
            ]
        );

        // keep=2 keeps both complete pairs (140000Z and 130000Z), pruning only older 120000Z!
        let del2 = plan_prune_stamps("acme", &stamps, 2);
        assert_eq!(
            del2,
            vec!["latch-vault-acme-20261211T120000Z.key.age".to_owned()]
        );

        // keep=0 prunes everything including incomplete newest
        let del0 = plan_prune_stamps("acme", &stamps, 0);
        assert_eq!(del0.len(), 6);
    }

    fn test_backup_config(min_items: Option<usize>) -> BackupConfig {
        BackupConfig {
            recipient: "age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq".to_owned(),
            min_items,
            key_mode: latch_daemon::BackupKeyMode::default(),
            local_key_path: None,
            targets: Vec::new(),
        }
    }

    fn test_daemon_config(
        capabilities_toml: &str,
    ) -> Result<DaemonConfig, Box<dyn std::error::Error>> {
        let raw = format!(
            r#"[daemon]
agent_socket = "/tmp/latch-test/agent.sock"
admin_socket = "/tmp/latch-test/admin.sock"
vault_db_path = "/tmp/latch-test/vault.db"
audit_log_path = "/tmp/latch-test/audit.jsonl"
audit_head_path = "/tmp/latch-test/audit.head"
keys_dirs = ["/tmp/latch-test/keys"]
{capabilities_toml}
"#
        );
        Ok(DaemonConfig::load_from_str(&raw)?)
    }

    #[test]
    fn effective_min_items_counts_active_vault_backed_capabilities_and_excludes_deny_and_unbacked()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = test_daemon_config(
            r#"
[[capabilities]]
id = "auto.backed"
verb = "http"
approval_tier = "auto"
vault_item_id = "item-auto"

[[capabilities]]
id = "signed.backed"
verb = "http"
approval_tier = "signed_approval"
vault_item_id = "item-signed"

[[capabilities]]
id = "deny.tombstone"
verb = "http"
approval_tier = "deny"
vault_item_id = "item-denied"

[[capabilities]]
id = "auto.unbacked"
verb = "http"
approval_tier = "auto"

[[capabilities]]
id = "signed.unbacked"
verb = "http"
approval_tier = "signed_approval"

[[capabilities]]
id = "deny.unbacked"
verb = "http"
approval_tier = "deny"
"#,
        )?;
        let backup_cfg = test_backup_config(None);

        assert_eq!(effective_min_items(&cfg, &backup_cfg), 2);
        Ok(())
    }

    #[test]
    fn effective_min_items_is_zero_when_only_deny_tombstones_or_unbacked_exist()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = test_daemon_config(
            r#"
[[capabilities]]
id = "deny.tombstone.one"
verb = "http"
approval_tier = "deny"
vault_item_id = "item-1"

[[capabilities]]
id = "deny.tombstone.two"
verb = "http"
approval_tier = "deny"
vault_item_id = "item-2"

[[capabilities]]
id = "auto.unbacked"
verb = "http"
approval_tier = "auto"
"#,
        )?;
        let backup_cfg = test_backup_config(None);

        assert_eq!(effective_min_items(&cfg, &backup_cfg), 0);
        Ok(())
    }

    #[test]
    fn effective_min_items_respects_explicit_override_verbatim()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = test_daemon_config(
            r#"
[[capabilities]]
id = "auto.backed"
verb = "http"
approval_tier = "auto"
vault_item_id = "item-auto"

[[capabilities]]
id = "signed.backed"
verb = "http"
approval_tier = "signed_approval"
vault_item_id = "item-signed"

[[capabilities]]
id = "deny.tombstone"
verb = "http"
approval_tier = "deny"
vault_item_id = "item-denied"
"#,
        )?;

        assert_eq!(effective_min_items(&cfg, &test_backup_config(Some(0))), 0);
        assert_eq!(effective_min_items(&cfg, &test_backup_config(Some(1))), 1);
        assert_eq!(effective_min_items(&cfg, &test_backup_config(Some(5))), 5);
        Ok(())
    }
}
