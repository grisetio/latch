//! Tamper-evident SHA-256 hash-chained append-only JSONL audit ledger with external head anchor.

use latch_protocol::DecisionCode;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

const AUDIT_HASH_CONTEXT: &[u8] = b"latch-audit-v1\0";
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum AuditVerifyError {
    #[error("I/O error reading audit ledger or anchor: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed JSON at line {line}: {message}")]
    MalformedLine { line: usize, message: String },
    #[error("sequence gap or reordering at line {line}: expected seq {expected}, got {actual}")]
    SequenceMismatch {
        line: usize,
        expected: u64,
        actual: u64,
    },
    #[error("prev_hash mismatch at line {line} (seq {seq})")]
    PrevHashMismatch { line: usize, seq: u64 },
    #[error("entry_hash mismatch (tampering detected) at line {line} (seq {seq})")]
    EntryHashMismatch { line: usize, seq: u64 },
    #[error("malformed head-hash anchor file")]
    MalformedAnchor,
    #[error(
        "head-hash anchor mismatch (truncation or tampering): expected seq={expected_seq} hash={expected_hash}, log ended at seq={actual_seq} hash={actual_hash}"
    )]
    AnchorMismatch {
        expected_seq: u64,
        expected_hash: String,
        actual_seq: u64,
        actual_hash: String,
    },
    #[error("decision `{0}` is not a recordable audit decision")]
    UnrecordableDecision(DecisionCode),
}

/// Value-free audit event. Never carries secret values or HTTP request bodies.
///
/// The serialization is frozen as audit format v1: each entry hash covers the compact JSON of
/// this struct in declaration order, and verification re-serializes the parsed event. Renaming,
/// reordering, or retyping a field, or adding one that is always emitted, would make every
/// existing ledger fail verification. `thread_id` therefore keeps its legacy name, and new
/// optional data must be `skip_serializing_if` absent. The golden-vector tests pin the bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp_unix: i64,
    pub thread_id: String,
    pub caller_uid: u32,
    pub session_id: String,
    pub cap_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_slot: Option<String>,
    /// Never `DecisionCode::Unknown`: that fallback would re-serialize as `"unknown"` and break
    /// the entry hash, so recorded codes must be ones this build knows.
    #[serde(deserialize_with = "deserialize_recorded_decision")]
    pub decision: DecisionCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approving_key_id: Option<String>,
}

fn deserialize_recorded_decision<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<DecisionCode, D::Error> {
    let raw = String::deserialize(deserializer)?;
    let code: DecisionCode =
        serde_json::from_value(serde_json::Value::String(raw.clone())).map_err(D::Error::custom)?;
    if code == DecisionCode::Unknown {
        return Err(D::Error::custom(format!(
            "unrecognized audit decision `{raw}`"
        )));
    }
    Ok(code)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    #[serde(flatten)]
    pub event: AuditEvent,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditVerifySummary {
    pub entries_verified: u64,
    pub head_hash: String,
}

fn compute_entry_hash(prev_hash: &str, event: &AuditEvent) -> Result<String, AuditVerifyError> {
    let event_json = serde_json::to_vec(event).map_err(|e| AuditVerifyError::MalformedLine {
        line: usize::try_from(event.seq).unwrap_or(0),
        message: e.to_string(),
    })?;
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_HASH_CONTEXT);
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\0");
    hasher.update(&event_json);
    Ok(hex::encode(hasher.finalize()))
}

fn parse_anchor(raw: &str) -> Result<(u64, String), AuditVerifyError> {
    let trimmed = raw.trim();
    let Some((seq_str, hash)) = trimmed.split_once(':') else {
        return Err(AuditVerifyError::MalformedAnchor);
    };
    let seq = seq_str
        .parse::<u64>()
        .map_err(|_| AuditVerifyError::MalformedAnchor)?;
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AuditVerifyError::MalformedAnchor);
    }
    Ok((seq, hash.to_owned()))
}

pub struct AuditLedger {
    log_path: PathBuf,
    anchor_path: PathBuf,
    last_seq: u64,
    head_hash: String,
}

impl AuditLedger {
    /// Opens an existing ledger (verifying its entire chain + external anchor first) or creates a new one.
    pub fn open(
        log_path: impl Into<PathBuf>,
        anchor_path: impl Into<PathBuf>,
    ) -> Result<Self, AuditVerifyError> {
        let log_path = log_path.into();
        let anchor_path = anchor_path.into();

        if log_path.exists() || anchor_path.exists() {
            let summary = match Self::verify_chain_with_recovery(&log_path, &anchor_path, true) {
                Ok((summary, needs_anchor_rewrite)) => {
                    if needs_anchor_rewrite {
                        write_anchor(&anchor_path, summary.entries_verified, &summary.head_hash)?;
                    }
                    summary
                }
                Err(e) => return Err(e),
            };
            Ok(Self {
                log_path,
                anchor_path,
                last_seq: summary.entries_verified,
                head_hash: summary.head_hash,
            })
        } else {
            let _ = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)?;
            write_anchor(&anchor_path, 0, GENESIS_HASH)?;
            Ok(Self {
                log_path,
                anchor_path,
                last_seq: 0,
                head_hash: GENESIS_HASH.to_owned(),
            })
        }
    }

    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Appends one value-free event to the JSONL log and updates the external head-hash anchor.
    pub fn append(&mut self, mut event: AuditEvent) -> Result<AuditRecord, AuditVerifyError> {
        if event.decision == DecisionCode::Unknown {
            return Err(AuditVerifyError::UnrecordableDecision(event.decision));
        }
        let next_seq = self.last_seq.saturating_add(1);
        event.seq = next_seq;
        let prev_hash = self.head_hash.clone();
        let entry_hash = compute_entry_hash(&prev_hash, &event)?;
        let record = AuditRecord {
            event,
            prev_hash,
            entry_hash: entry_hash.clone(),
        };

        let mut line =
            serde_json::to_string(&record).map_err(|e| AuditVerifyError::MalformedLine {
                line: usize::try_from(next_seq).unwrap_or(0),
                message: e.to_string(),
            })?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)?;
        file.write_all(line.as_bytes())?;
        file.sync_data()?;

        write_anchor(&self.anchor_path, next_seq, &entry_hash)?;
        self.last_seq = next_seq;
        self.head_hash = entry_hash;
        Ok(record)
    }

    /// Verifies the full hash chain from genesis through every JSONL line and checks the
    /// external head-hash anchor to detect truncation, deletion, insertion, or tampering.
    pub fn verify_chain(
        log_path: &Path,
        anchor_path: &Path,
    ) -> Result<AuditVerifySummary, AuditVerifyError> {
        let (summary, _) = Self::verify_chain_with_recovery(log_path, anchor_path, false)?;
        Ok(summary)
    }

    fn verify_chain_with_recovery(
        log_path: &Path,
        anchor_path: &Path,
        allow_single_entry_ahead: bool,
    ) -> Result<(AuditVerifySummary, bool), AuditVerifyError> {
        let anchor_raw = std::fs::read_to_string(anchor_path)?;
        let (expected_seq, expected_hash) = parse_anchor(&anchor_raw)?;

        let file = File::open(log_path)?;
        let reader = BufReader::new(file);

        let mut prev_hash = GENESIS_HASH.to_owned();
        let mut seq = 0u64;
        let mut hash_at_expected_seq: Option<String> = if expected_seq == 0 {
            Some(GENESIS_HASH.to_owned())
        } else {
            None
        };

        for (idx, line_res) in reader.lines().enumerate() {
            let line_num = idx + 1;
            let line = line_res?;
            if line.is_empty() {
                return Err(AuditVerifyError::MalformedLine {
                    line: line_num,
                    message: "empty line in JSONL audit log".to_owned(),
                });
            }
            let record: AuditRecord =
                serde_json::from_str(&line).map_err(|e| AuditVerifyError::MalformedLine {
                    line: line_num,
                    message: e.to_string(),
                })?;

            let expected_next_seq = seq.saturating_add(1);
            if record.event.seq != expected_next_seq {
                return Err(AuditVerifyError::SequenceMismatch {
                    line: line_num,
                    expected: expected_next_seq,
                    actual: record.event.seq,
                });
            }
            if record.prev_hash != prev_hash {
                return Err(AuditVerifyError::PrevHashMismatch {
                    line: line_num,
                    seq: record.event.seq,
                });
            }
            let recomputed = compute_entry_hash(&record.prev_hash, &record.event)?;
            if record.entry_hash != recomputed {
                return Err(AuditVerifyError::EntryHashMismatch {
                    line: line_num,
                    seq: record.event.seq,
                });
            }

            seq = record.event.seq;
            prev_hash = record.entry_hash;
            if seq == expected_seq {
                hash_at_expected_seq = Some(prev_hash.clone());
            }
        }

        if seq == expected_seq && prev_hash == expected_hash {
            return Ok((
                AuditVerifySummary {
                    entries_verified: seq,
                    head_hash: prev_hash,
                },
                false,
            ));
        }

        // S22 crash recovery: if the daemon crashed after appending one valid chained entry
        // and before updating the anchor file, recover cleanly when opened by the daemon.
        if allow_single_entry_ahead
            && seq == expected_seq.saturating_add(1)
            && hash_at_expected_seq.as_deref() == Some(expected_hash.as_str())
        {
            return Ok((
                AuditVerifySummary {
                    entries_verified: seq,
                    head_hash: prev_hash,
                },
                true,
            ));
        }

        Err(AuditVerifyError::AnchorMismatch {
            expected_seq,
            expected_hash,
            actual_seq: seq,
            actual_hash: prev_hash,
        })
    }
}

/// Distinguishes concurrent anchor writes within one process.
static ANCHOR_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temp path next to `anchor_path` that no other write (in this or another process) shares.
fn anchor_tmp_path(anchor_path: &Path) -> PathBuf {
    let mut tmp = anchor_path.as_os_str().to_os_string();
    tmp.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        ANCHOR_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    PathBuf::from(tmp)
}

fn write_anchor(anchor_path: &Path, seq: u64, head_hash: &str) -> Result<(), std::io::Error> {
    let tmp_path = anchor_tmp_path(anchor_path);
    let written = (|| {
        // `create_new` refuses to reuse a path a crashed writer with a recycled PID left behind.
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        writeln!(f, "{seq}:{head_hash}")?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, anchor_path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_event(cap: &str, decision: DecisionCode) -> AuditEvent {
        AuditEvent {
            seq: 0,
            timestamp_unix: 1_765_410_000,
            thread_id: "thread-1".to_owned(),
            caller_uid: 502,
            session_id: "sess-1".to_owned(),
            cap_id: cap.to_owned(),
            dest_host: Some("api.cloudflare.com".to_owned()),
            method: Some("POST".to_owned()),
            path_template: Some("/client/v4/zones/*/dns_records".to_owned()),
            header_slot: Some("Authorization".to_owned()),
            decision,
            lease_id: Some("lease_000001".to_owned()),
            approving_key_id: Some("doBaY6aYDBgHVCShPzJ3LQ".to_owned()),
        }
    }

    #[test]
    fn append_verify_and_detect_tampering_deletion_and_truncation() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log_path = dir.path().join("audit.jsonl");
        let anchor_path = dir.path().join("audit.head");

        let mut ledger = AuditLedger::open(&log_path, &anchor_path)?;
        ledger.append(sample_event("cf.dns.write", DecisionCode::Ok))?;
        ledger.append(sample_event("gh.repo.read", DecisionCode::Ok))?;
        ledger.append(sample_event("iam.keys", DecisionCode::PathDenied))?;

        let summary = AuditLedger::verify_chain(&log_path, &anchor_path)?;
        assert_eq!(summary.entries_verified, 3);
        assert_eq!(summary.head_hash, ledger.head_hash());

        let original = std::fs::read_to_string(&log_path)?;
        let lines: Vec<&str> = original.lines().collect();
        assert_eq!(lines.len(), 3);

        // 1. Detect truncation (removing the last line) via external head anchor
        let truncated = format!("{}\n{}\n", lines[0], lines[1]);
        std::fs::write(&log_path, truncated)?;
        assert!(matches!(
            AuditLedger::verify_chain(&log_path, &anchor_path),
            Err(AuditVerifyError::AnchorMismatch { .. })
        ));

        // 2. Detect middle-line deletion
        let deleted_mid = format!("{}\n{}\n", lines[0], lines[2]);
        std::fs::write(&log_path, deleted_mid)?;
        assert!(matches!(
            AuditLedger::verify_chain(&log_path, &anchor_path),
            Err(AuditVerifyError::SequenceMismatch { .. })
        ));

        // 3. Detect field tampering (changing PathDenied -> Ok)
        let tampered = original.replace("\"path_denied\"", "\"ok\"");
        std::fs::write(&log_path, tampered)?;
        assert!(matches!(
            AuditLedger::verify_chain(&log_path, &anchor_path),
            Err(AuditVerifyError::EntryHashMismatch { .. })
        ));

        // Restore original and confirm clean re-open
        std::fs::write(&log_path, original)?;
        let reopened = AuditLedger::open(&log_path, &anchor_path)?;
        assert_eq!(reopened.last_seq(), 3);
        Ok(())
    }

    #[test]
    fn open_recovers_single_entry_ahead_crash_and_rewrites_anchor() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log_path = dir.path().join("audit.jsonl");
        let anchor_path = dir.path().join("audit.head");

        let mut ledger = AuditLedger::open(&log_path, &anchor_path)?;
        let r1 = ledger.append(sample_event("cf.dns.write", DecisionCode::Ok))?;
        let r2 = ledger.append(sample_event("gh.repo.read", DecisionCode::Ok))?;

        // Simulate crash between JSONL append of r2 and anchor rewrite (anchor still at r1)
        std::fs::write(&anchor_path, format!("1:{}\n", r1.entry_hash))?;

        // Strict verify_chain notices mismatch, while open() recovers cleanly and rewrites anchor!
        assert!(AuditLedger::verify_chain(&log_path, &anchor_path).is_err());
        let recovered = AuditLedger::open(&log_path, &anchor_path)?;
        assert_eq!(recovered.last_seq(), 2);
        assert_eq!(recovered.head_hash(), r2.entry_hash);

        // After recovery, strict verify_chain passes!
        let summary = AuditLedger::verify_chain(&log_path, &anchor_path)?;
        assert_eq!(summary.entries_verified, 2);
        assert_eq!(summary.head_hash, r2.entry_hash);

        // Two entries ahead (not a single-entry crash) must still be rejected!
        let mut ledger2 = AuditLedger::open(&log_path, &anchor_path)?;
        let _r3 = ledger2.append(sample_event("cf.dns.write", DecisionCode::Ok))?;
        std::fs::write(&anchor_path, format!("1:{}\n", r1.entry_hash))?;
        assert!(matches!(
            AuditLedger::open(&log_path, &anchor_path),
            Err(AuditVerifyError::AnchorMismatch { .. })
        ));
        Ok(())
    }

    /// Golden v1 ledger. The JSON bytes and hashes were computed outside Rust
    /// (SHA-256 over `latch-audit-v1\0 || prev_hash || \0 || event_json`), so these tests fail
    /// if any change to `AuditEvent` or `DecisionCode` alters the hashed encoding.
    const GOLDEN_EVENT_1: &str = r#"{"seq":1,"timestamp_unix":1765410000,"thread_id":"thread-1","caller_uid":502,"session_id":"sess-1","cap_id":"cloudflare.dns.write","dest_host":"api.cloudflare.com","method":"POST","path_template":"/client/v4/zones/*/dns_records","header_slot":"Authorization","decision":"ok","lease_id":"lease_000001","approving_key_id":"doBaY6aYDBgHVCShPzJ3LQ"}"#;
    const GOLDEN_HASH_1: &str = "487a2f1c3d39eb7e6e28ca1a21ee83c899556ff0aa5af5c00b4ae1b2fd970cac";
    const GOLDEN_HASH_2: &str = "8b71f208b6cbd52a711abf0658dec974021b34ba6317c6ff6a2790cbab81d3b5";
    const GOLDEN_LEDGER: &str = concat!(
        r#"{"seq":1,"timestamp_unix":1765410000,"thread_id":"thread-1","caller_uid":502,"session_id":"sess-1","cap_id":"cloudflare.dns.write","dest_host":"api.cloudflare.com","method":"POST","path_template":"/client/v4/zones/*/dns_records","header_slot":"Authorization","decision":"ok","lease_id":"lease_000001","approving_key_id":"doBaY6aYDBgHVCShPzJ3LQ","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","entry_hash":"487a2f1c3d39eb7e6e28ca1a21ee83c899556ff0aa5af5c00b4ae1b2fd970cac"}"#,
        "\n",
        r#"{"seq":2,"timestamp_unix":1765410060,"thread_id":"thread-1","caller_uid":502,"session_id":"sess-1","cap_id":"agent.revoke_thread","method":"revoke_thread","decision":"lease_revoked","prev_hash":"487a2f1c3d39eb7e6e28ca1a21ee83c899556ff0aa5af5c00b4ae1b2fd970cac","entry_hash":"8b71f208b6cbd52a711abf0658dec974021b34ba6317c6ff6a2790cbab81d3b5"}"#,
        "\n",
    );

    #[test]
    fn v1_event_encoding_and_entry_hash_are_frozen() -> TestResult {
        let mut event = sample_event("cloudflare.dns.write", DecisionCode::Ok);
        event.seq = 1;
        assert_eq!(serde_json::to_string(&event)?, GOLDEN_EVENT_1);
        assert_eq!(compute_entry_hash(GENESIS_HASH, &event)?, GOLDEN_HASH_1);

        let dir = tempfile::tempdir()?;
        let log_path = dir.path().join("audit.jsonl");
        let anchor_path = dir.path().join("audit.head");
        let mut ledger = AuditLedger::open(&log_path, &anchor_path)?;
        let record = ledger.append(sample_event("cloudflare.dns.write", DecisionCode::Ok))?;
        assert_eq!(record.entry_hash, GOLDEN_HASH_1);
        let line = std::fs::read_to_string(&log_path)?;
        assert_eq!(
            line.lines().next(),
            GOLDEN_LEDGER.lines().next(),
            "appended record bytes changed"
        );
        Ok(())
    }

    #[test]
    fn existing_v1_ledger_still_verifies() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log_path = dir.path().join("audit.jsonl");
        let anchor_path = dir.path().join("audit.head");
        std::fs::write(&log_path, GOLDEN_LEDGER)?;
        std::fs::write(&anchor_path, format!("2:{GOLDEN_HASH_2}\n"))?;

        let summary = AuditLedger::verify_chain(&log_path, &anchor_path)?;
        assert_eq!(summary.entries_verified, 2);
        assert_eq!(summary.head_hash, GOLDEN_HASH_2);

        // Appending new-code events to an old ledger keeps the whole chain verifiable.
        let mut ledger = AuditLedger::open(&log_path, &anchor_path)?;
        assert_eq!(ledger.last_seq(), 2);
        let forbidden = ledger.append(sample_event("agent.run", DecisionCode::Forbidden))?;
        assert!(serde_json::to_string(&forbidden)?.contains(r#""decision":"forbidden""#));
        let summary = AuditLedger::verify_chain(&log_path, &anchor_path)?;
        assert_eq!(summary.entries_verified, 3);
        Ok(())
    }

    #[test]
    fn unknown_decisions_are_never_recorded_or_accepted() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log_path = dir.path().join("audit.jsonl");
        let anchor_path = dir.path().join("audit.head");
        let mut ledger = AuditLedger::open(&log_path, &anchor_path)?;
        assert!(matches!(
            ledger.append(sample_event("x", DecisionCode::Unknown)),
            Err(AuditVerifyError::UnrecordableDecision(
                DecisionCode::Unknown
            ))
        ));
        assert_eq!(ledger.last_seq(), 0);
        assert_eq!(std::fs::read_to_string(&log_path)?, "");

        // A record with a decision this build does not know is reported as malformed, not
        // silently mapped to `unknown` and then reported as tampering.
        let foreign = GOLDEN_LEDGER
            .lines()
            .next()
            .ok_or("golden ledger has a first line")?
            .replace(r#""decision":"ok""#, r#""decision":"quota_exceeded""#);
        std::fs::write(&log_path, format!("{foreign}\n"))?;
        std::fs::write(&anchor_path, format!("1:{GOLDEN_HASH_1}\n"))?;
        let err = AuditLedger::verify_chain(&log_path, &anchor_path)
            .err()
            .ok_or("foreign decision must fail verification")?;
        assert!(
            matches!(&err, AuditVerifyError::MalformedLine { line: 1, message } if message.contains("quota_exceeded")),
            "{err}"
        );
        Ok(())
    }

    #[test]
    fn concurrent_anchor_writes_never_share_a_temp_file() -> TestResult {
        let dir = tempfile::tempdir()?;
        let anchor_path = dir.path().join("audit.head");
        assert_ne!(anchor_tmp_path(&anchor_path), anchor_tmp_path(&anchor_path));

        let writers: Vec<_> = (0..8u64)
            .map(|seq| {
                let anchor_path = anchor_path.clone();
                std::thread::spawn(move || -> Result<(), std::io::Error> {
                    for _ in 0..25 {
                        write_anchor(&anchor_path, seq, GENESIS_HASH)?;
                    }
                    Ok(())
                })
            })
            .collect();
        for writer in writers {
            writer.join().map_err(|_| "anchor writer panicked")??;
        }

        let (seq, hash) = parse_anchor(&std::fs::read_to_string(&anchor_path)?)?;
        assert!(seq < 8);
        assert_eq!(hash, GENESIS_HASH);
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())?
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|name| name != "audit.head")
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        Ok(())
    }
}
