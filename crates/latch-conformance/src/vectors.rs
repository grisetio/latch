//! Portable cases are data, including the expected normalized wire forms,
//! signed bytes, error codes, and audit anchors. No network or daemon needed.
use crate::{
    Result,
    schema_gen::{Family, families},
    schema_validate::Validator,
};
use latch_policy::{AuditLedger, AuditRecord, AuditVerifyError, audit::GENESIS_HASH};
use latch_protocol::*;
use latch_vault::{SecretUriRef, VaultError, resolve_item_in_list};
use p256::{ecdsa::SigningKey, pkcs8::EncodePublicKey as _};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::fs;
use std::path::Path;

fn read<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> Result<T> {
    let bytes = fs::read(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{name}: {e}").into())
}

pub fn run(dir: &Path, schemas: &Path) -> Result {
    for (name, (family, roots)) in families() {
        let doc: Value = read(schemas, &format!("{name}-v1.schema.json"))?;
        let validator = Validator::new(&doc)?;
        if doc != family.document(name, roots) {
            return Err(format!("schema drift in {name}-v1").into());
        }
        let file = format!("{name}-v1.json");
        let result = match name {
            "approval" => approval(read(dir, &file)?, &validator),
            "audit" => audit(read(dir, &file)?, &validator),
            "agent" => {
                let Agent { frames, errors } = read(dir, &file)?;
                check_errors(errors)?;
                check_frames(frames, &family, &validator)
            }
            "browser" | "vault-exec" => {
                check_frames(read::<WireCases>(dir, &file)?.frames, &family, &validator)
            }
            _ => return Err(format!("no runner for {name}").into()),
        };
        result.map_err(|e| format!("{file}: {e}"))?;
    }
    uri(read(dir, "uri-v1.json")?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent {
    frames: Frames,
    errors: Vec<ErrorCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorCase {
    code: DecisionCode,
    detail: String,
    request_id: Option<String>,
    hint: Option<String>,
    expected: String,
}

fn check_errors(errors: Vec<ErrorCase>) -> Result {
    if errors.is_empty() {
        return Err("missing error cases".into());
    }
    for case in errors {
        if format_latch_error(
            case.code,
            &case.detail,
            case.request_id.as_deref(),
            case.hint.as_deref(),
        ) != case.expected
        {
            return Err(format!("{} error guidance changed", case.code).into());
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCases {
    frames: Frames,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frames {
    valid: Vec<Frame>,
    invalid: Vec<Frame>,
    schema_invalid: Vec<Frame>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    definition: String,
    frame: Value,
    canonical: Option<Value>,
}

fn check_frames(cases: Frames, family: &Family, schema: &Validator<'_>) -> Result {
    if cases.valid.is_empty() || cases.invalid.is_empty() || cases.schema_invalid.is_empty() {
        return Err("missing positive or negative frames".into());
    }
    let codec = |name: &str| {
        family
            .codecs
            .get(name)
            .ok_or_else(|| format!("unknown wire type {name}"))
    };
    for (i, case) in cases.valid.iter().enumerate() {
        let name = case.definition.as_str();
        schema.validate_def(name, &case.frame)?;
        schema.validate(&case.frame)?;
        let normalized = codec(name)?(case.frame.clone())?;
        if &normalized != case.canonical.as_ref().unwrap_or(&case.frame) {
            return Err(format!("{name} case {i}: unexpected re-encoding").into());
        }
        schema.validate_def(name, &normalized)?;
        schema.validate(&normalized)?;
    }
    for case in &cases.invalid {
        if codec(&case.definition)?(case.frame.clone()).is_ok() {
            return Err(format!("Rust accepted invalid {}", case.definition).into());
        }
    }
    for case in cases.invalid.iter().chain(&cases.schema_invalid) {
        if !family.defs.contains_key(case.definition.as_str())
            || schema.validate_def(&case.definition, &case.frame).is_ok()
        {
            return Err(
                format!("invalid {} was not rejected by its schema", case.definition).into(),
            );
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UriCases {
    valid: Vec<UriCase>,
    invalid: Vec<String>,
    items: Vec<Candidate>,
    queries: Vec<Query>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UriCase {
    input: String,
    vault: Option<String>,
    item: String,
    field: String,
    canonical: String,
}
#[derive(Deserialize)]
struct Candidate(String, String);
impl latch_vault::ItemCandidate for Candidate {
    fn candidate_id(&self) -> &str {
        &self.0
    }
    fn candidate_name(&self) -> &str {
        &self.1
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    query: String,
    expected: Value,
}

fn uri(cases: UriCases) -> Result {
    if cases.valid.is_empty() || cases.invalid.is_empty() || cases.queries.is_empty() {
        return Err("missing URI cases".into());
    }
    for entry in cases.valid {
        let parsed = SecretUriRef::parse(&entry.input)?;
        if parsed.vault != entry.vault
            || parsed.item != entry.item
            || parsed.field != entry.field
            || parsed.to_string() != entry.canonical
            || SecretUriRef::parse(&entry.canonical)? != parsed
        {
            return Err(format!("URI normalization mismatch for {}", entry.input).into());
        }
    }
    for input in cases.invalid {
        if SecretUriRef::parse(&input).is_ok() {
            return Err(format!("accepted invalid URI {input}").into());
        }
    }
    for case in cases.queries {
        let actual = match resolve_item_in_list(&cases.items, &case.query) {
            Ok(item) => json!(item.0),
            Err(VaultError::AmbiguousItem { candidates }) => json!(candidates),
            Err(VaultError::NotFound(_)) => json!("not_found"),
            Err(VaultError::InvalidReference(_)) => json!("invalid"),
            Err(error) => return Err(error.into()),
        };
        if actual != case.expected {
            return Err(format!("item resolution mismatch for {}", case.query).into());
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditCases {
    context: String,
    genesis: String,
    records: Vec<String>,
    anchor: String,
    crash_anchor: String,
    invalid: Vec<BadLedger>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BadLedger {
    records: Vec<String>,
    anchor: Option<String>,
    error: String,
}

fn audit(cases: AuditCases, schema: &Validator<'_>) -> Result {
    if cases.context.as_bytes() != b"latch-audit-v1\0"
        || cases.genesis != GENESIS_HASH
        || cases.records.len() != 2
        || cases.invalid.is_empty()
    {
        return Err("invalid audit fixtures".into());
    }
    let dir = tempfile::tempdir()?;
    let log = dir.path().join("audit.jsonl");
    let anchor = dir.path().join("audit.head");
    let mut ledger = AuditLedger::open(&log, &anchor)?;
    for line in &cases.records {
        schema.validate(&serde_json::from_str(line)?)?;
        let record: AuditRecord = decode_ndjson_line(line)?;
        let mut hash = Sha256::new();
        hash.update(cases.context.as_bytes());
        hash.update(ledger.head_hash());
        hash.update([0]);
        hash.update(serde_json::to_vec(&record.event)?);
        if hex::encode(hash.finalize()) != record.entry_hash
            || ledger.append(record.event.clone())? != record
        {
            return Err("audit hash or chain mismatch".into());
        }
    }
    let lines = |lines: &[String]| format!("{}\n", lines.join("\n"));
    if fs::read_to_string(&log)? != lines(&cases.records)
        || fs::read_to_string(&anchor)? != cases.anchor
    {
        return Err("audit bytes or anchor changed".into());
    }
    let expected = AuditLedger::verify_chain(&log, &anchor)?;
    fs::write(&anchor, &cases.crash_anchor)?;
    if !matches!(
        AuditLedger::verify_chain(&log, &anchor),
        Err(AuditVerifyError::AnchorMismatch { .. })
    ) {
        return Err("stale audit anchor not detected".into());
    }
    AuditLedger::open(&log, &anchor)?;
    if AuditLedger::verify_chain(&log, &anchor)? != expected
        || fs::read_to_string(&anchor)? != cases.anchor
    {
        return Err("audit crash recovery mismatch".into());
    }
    for bad in cases.invalid {
        fs::write(&log, lines(&bad.records))?;
        fs::write(&anchor, bad.anchor.as_ref().unwrap_or(&cases.anchor))?;
        let error = match AuditLedger::verify_chain(&log, &anchor) {
            Err(AuditVerifyError::MalformedLine { .. }) => "malformed_line",
            Err(AuditVerifyError::SequenceMismatch { .. }) => "sequence_mismatch",
            Err(AuditVerifyError::PrevHashMismatch { .. }) => "prev_hash_mismatch",
            Err(AuditVerifyError::EntryHashMismatch { .. }) => "entry_hash_mismatch",
            Err(AuditVerifyError::AnchorMismatch { .. }) => "anchor_mismatch",
            Err(other) => return Err(other.into()),
            Ok(_) => return Err("audit accepted invalid ledger".into()),
        };
        if error != bad.error || AuditLedger::open(&log, &anchor).is_ok() {
            return Err(format!("unexpected audit recovery for {}", bad.error).into());
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalCases {
    keys: Vec<TestKey>,
    sites: Vec<Site>,
    context: String,
    canonical: String,
    invalid: Vec<String>,
    challenge: String,
    verify: Vec<Verification>,
    webauthn_failures: Vec<Failure>,
    transport: Vec<Transport>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestKey {
    #[serde(rename = "TEST_ONLY_scalar_hex")]
    scalar: String,
    key_file: Value,
    comparison_code: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    rp_id: String,
    origin: String,
    valid: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    response: ApprovalResponse,
    now: i64,
    context: String,
    expected: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Failure {
    assertion: WebauthnAssertion,
    signature: String,
    expected: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transport {
    definition: String,
    line: String,
}

fn approval(cases: ApprovalCases, schema: &Validator<'_>) -> Result {
    let bytes = cases.canonical.as_bytes();
    let payload = CapabilityApprovalPayload::from_canonical_bytes(bytes)?;
    if cases.context.as_bytes() != LATCH_CAPABILITY_CONTEXT
        || payload.to_canonical_bytes()? != bytes
        || b64::encode(&webauthn_challenge(LATCH_CAPABILITY_CONTEXT, bytes)) != cases.challenge
    {
        return Err("approval bytes, context or challenge mismatch".into());
    }
    schema.validate_def(
        "CapabilityApprovalPayload",
        &serde_json::to_value(&payload)?,
    )?;
    if cases.invalid.is_empty()
        || cases.sites.is_empty()
        || cases.transport.is_empty()
        || cases.verify.is_empty()
        || cases.webauthn_failures.is_empty()
    {
        return Err("approval vectors incomplete".into());
    }
    let mut keys = Vec::new();
    for test in cases.keys {
        schema.validate_def("KeyFile", &test.key_file)?;
        let sk = SigningKey::from_slice(&hex::decode(test.scalar)?)?;
        let spki = sk.verifying_key().to_public_key_der()?;
        let id = key_id(spki.as_bytes());
        let key = parse_key_file(&format!("{id}.json"), &serde_json::to_vec(&test.key_file)?)
            .ok_or("rejected test key")?;
        if key.file.public_key != b64::encode(spki.as_bytes())
            || comparison_code(spki.as_bytes()) != test.comparison_code
        {
            return Err("SPKI or comparison code mismatch".into());
        }
        keys.push(key);
    }
    if !keys.iter().map(|k| &k.key_id).eq(payload.key_ids.iter()) {
        return Err("test key set mismatch".into());
    }
    for site in cases.sites {
        if webauthn_site(&site.rp_id, &site.origin).is_some() != site.valid {
            return Err("WebAuthn site mismatch".into());
        }
    }
    for invalid in cases.invalid {
        if CapabilityApprovalPayload::from_canonical_bytes(invalid.as_bytes()).is_ok() {
            return Err("accepted invalid canonical payload".into());
        }
    }
    for (i, test) in cases.verify.iter().enumerate() {
        let result = if test.context == cases.context {
            verify_capability(
                bytes,
                payload.expires_at,
                &test.response,
                &keys,
                test.now,
                false,
            )
        } else {
            verify_with_context(
                test.context.as_bytes(),
                bytes,
                payload.expires_at,
                &test.response,
                &keys,
                test.now,
                false,
            )
        };
        let outcome = match result {
            Ok(id) => {
                if id != test.response.key_id {
                    return Err("incorrect signer".into());
                }
                schema.validate_def("ApprovalResponse", &serde_json::to_value(&test.response)?)?;
                "ok"
            }
            Err(reason) => reason.as_str(),
        };
        if outcome != test.expected {
            return Err(format!(
                "verification {i}: expected {}, got {outcome}",
                test.expected
            )
            .into());
        }
    }
    let (key, binding) = keys
        .iter()
        .find_map(|k| k.file.webauthn.as_ref().map(|b| (k, b)))
        .ok_or("missing WebAuthn key")?;
    for case in cases.webauthn_failures {
        let sig = b64::decode(&case.signature).ok_or("invalid test signature")?;
        let failure = check_webauthn_with_context(
            LATCH_CAPABILITY_CONTEXT,
            &key.verifying_key,
            binding,
            bytes,
            &case.assertion,
            &sig,
            false,
        );
        if failure.err().map(WebauthnFailure::as_str) != Some(case.expected.as_str()) {
            return Err(format!("expected WebAuthn failure {}", case.expected).into());
        }
    }
    for case in cases.transport {
        schema.validate_def(&case.definition, &decode_ndjson_line(&case.line)?)?;
        let encoded = match case.definition.as_str() {
            "ApproverTransportRequest" => {
                encode_ndjson_line(&ApproverTransportRequest::new(b64::encode(bytes)))?
            }
            "ApproverTransportMessage" => {
                encode_ndjson_line(&decode_ndjson_line::<ApproverTransportMessage>(&case.line)?)?
            }
            "ApproverTransportResult" => {
                encode_ndjson_line(&decode_ndjson_line::<ApproverTransportResult>(&case.line)?)?
            }
            _ => return Err("unknown transport case".into()),
        };
        if encoded != case.line {
            return Err("transport bytes changed".into());
        }
    }
    Ok(())
}
