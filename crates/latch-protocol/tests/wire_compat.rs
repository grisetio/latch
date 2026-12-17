//! Wire and approval-signature compatibility vectors for `latch-protocol`.
//!
//! Every vector is self-contained: keys come from fixed public test scalars, and payloads and
//! signatures are built here (P-256 ECDSA signing is deterministic per RFC 6979). Key IDs, SPKI
//! encodings, and comparison codes are pinned to values computed by an independent
//! implementation.

use latch_protocol::approval::{
    ApprovalResponse, CapabilityApprovalPayload, CapabilityApprovalSpec, EnrolledKey, HostInfo,
    KeyFile, LATCH_CAPABILITY_CONTEXT, WebauthnAssertion, WebauthnBinding,
    check_webauthn_with_context, comparison_code, key_id, load_keys_dir, parse_key_file,
    parse_p256_spki, signed_message, verify_capability, verify_with_context, webauthn_challenge,
};
use latch_protocol::b64;
use latch_protocol::browser::{
    BrowserRequest, CaptureCheckRequest, CaptureCheckResponse, CaptureCheckSuccess,
    CaptureSecretRequest, CaptureSecretResponse, CaptureSecretSuccess, FillFailureCode,
    FillFailureResponse, ListForOriginRequest, ListForOriginResponse, OriginItemSummary,
    OriginPasskeySummary, ResolveFillRequest, ResolveFillSuccess, ResolvedFillValues,
    SignPasskeyRequest,
};
use latch_protocol::capability::{ApprovalTier, CapId, CapVerb};
use latch_protocol::generate::{
    AliasProviderSummary, ByteEncoding, EmailSpec, LoginIdentifierSlot, PassphraseCapitalize,
    PassphraseSpec, PasswordPreset, PasswordSpec, RandomPasswordSpec, SecretPreset, SecretSpec,
    UsernameSpec,
};
use latch_protocol::rpc::{
    AgentEnvelope, AgentRequest, AgentResponse, AgentResponsePayload, CaptureSummary, DecisionCode,
    HttpRunMode, RedactedExecEnv, RunOpenedPayload, VaultItemKind, VaultItemListEntry,
    VaultItemSummary, decode_ndjson_line, encode_ndjson_line, format_latch_error,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, Signature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type BoxResult<T> = Result<T, Box<dyn std::error::Error>>;

/// A domain context Latch never signs under; signatures made with it must not verify as
/// capability approvals, and capability signatures must not verify under it.
const FOREIGN_CONTEXT: &[u8] = b"other-context-v1\0";

const USER: &str = "alice";
const HOST: &str = "workstation.example";
const RP_ID: &str = "approve.latch.test";
const ORIGIN: &str = "https://approve.latch.test";
const CREDENTIAL_ID: &str = "AAECAwQFBgcICQoLDA0ODw";

const ISSUED_AT: i64 = 1_793_318_400;
const EXPIRES_AT: i64 = 1_793_318_500;
const NOW: i64 = 1_793_318_410;

/// TEST KEYS ONLY: each private scalar is one byte repeated 32 times, so they are public.
/// `(scalar byte, SPKI DER base64url, keyId, comparison code)`, computed independently.
const PINNED_KEYS: [(u8, &str, &str, &str); 4] = [
    (
        0x11,
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF_C2RDkoJ4-WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA",
        "doBaY6aYDBgHVCShPzJ3LQ",
        "ET05M-RX6K0",
    ),
    (
        0x22,
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1lqTl3yqPRsIGFL_V6eeRl8WYFdzBLrq1QXdOkhYnPNQGF6JU3LfYiHqOhN1V-Rz_dtnVfBb1QfDxTP86ckShQ",
        "v8uit0KoB7u3K1IvpGlMRg",
        "QZ5T5-DT2N0",
    ),
    (
        0x33,
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUadYCDOJjqGxg8vXNQpAmQeMbvHB4Y6XDNdoMDXyXn0BEFInErC1p8_wgWhUhphKlOaDHtrEbnNg-p2DSnqBoQ",
        "k-4-beUAKFhYiQCoOHPETg",
        "JFQ3W-VF500",
    ),
    (
        0x44,
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWzaJDay9fJqWu3Sh7iiz0tdbcuCaIO8lz45v2KnwNQ0OFL7Y1GgqNNg1OL3_W5bommZm7A21dF0C-hIQBy33Wg",
        "xSUbKpia35yr1zVk4gdg9Q",
        "RMJHP-AMRKB",
    ),
];

struct TestKey {
    signing: SigningKey,
    spki_b64: String,
    key_id: String,
}

impl TestKey {
    fn new(scalar: u8) -> BoxResult<Self> {
        let signing = SigningKey::from_slice(&[scalar; 32])?;
        let spki = signing.verifying_key().to_public_key_der()?;
        Ok(Self {
            key_id: key_id(spki.as_bytes()),
            spki_b64: b64::encode(spki.as_bytes()),
            signing,
        })
    }

    fn key_file(&self, webauthn: Option<WebauthnBinding>) -> KeyFile {
        KeyFile {
            version: 1,
            key_id: self.key_id.clone(),
            alg: if webauthn.is_some() {
                "webauthn-es256"
            } else {
                "es256"
            }
            .to_owned(),
            public_key: self.spki_b64.clone(),
            label: "Test key".to_owned(),
            security_level: if webauthn.is_some() {
                "unattested"
            } else {
                "strongbox"
            }
            .to_owned(),
            enrolled_at: "2026-01-01T00:00:00Z".to_owned(),
            attestation_summary: None,
            webauthn,
            synced: false,
            aaguid: None,
        }
    }

    /// Enrolls through the production key-file parser, so binding validation is exercised too.
    fn enrolled(&self, webauthn: Option<WebauthnBinding>) -> BoxResult<EnrolledKey> {
        let file = self.key_file(webauthn);
        parse_key_file(
            &format!("{}.json", self.key_id),
            &serde_json::to_vec(&file)?,
        )
        .ok_or_else(|| "key file rejected".into())
    }

    fn sign_der(&self, message: &[u8]) -> String {
        let signature: DerSignature = self.signing.sign(message);
        b64::encode(signature.as_bytes())
    }

    fn es256(&self, context: &[u8], payload: &[u8]) -> ApprovalResponse {
        ApprovalResponse {
            key_id: self.key_id.clone(),
            alg: "es256-der".to_owned(),
            signature: self.sign_der(&signed_message(context, payload)),
            webauthn: None,
        }
    }
}

/// The four pinned test keys: an `es256` device, an unenrolled device, a second `es256` device,
/// and a WebAuthn passkey bound to [`RP_ID`] / [`ORIGIN`].
struct Keys {
    device: TestKey,
    other: TestKey,
    second: TestKey,
    passkey: TestKey,
}

impl Keys {
    fn new() -> BoxResult<Self> {
        Ok(Self {
            device: TestKey::new(0x11)?,
            other: TestKey::new(0x22)?,
            second: TestKey::new(0x33)?,
            passkey: TestKey::new(0x44)?,
        })
    }

    fn binding() -> WebauthnBinding {
        WebauthnBinding {
            rp_id: RP_ID.to_owned(),
            origin: ORIGIN.to_owned(),
            credential_id: CREDENTIAL_ID.to_owned(),
        }
    }

    fn enrolled(&self) -> BoxResult<Vec<EnrolledKey>> {
        Ok(vec![
            self.device.enrolled(None)?,
            self.second.enrolled(None)?,
            self.passkey.enrolled(Some(Self::binding()))?,
        ])
    }
}

fn payload(keys: &Keys) -> BoxResult<CapabilityApprovalPayload> {
    let mut key_ids = vec![keys.device.key_id.clone(), keys.passkey.key_id.clone()];
    key_ids.sort();
    Ok(CapabilityApprovalPayload {
        v: 1,
        kind: "capability".to_owned(),
        nonce: b64::encode(&[0x42u8; 32]),
        issued_at: ISSUED_AT,
        expires_at: EXPIRES_AT,
        host: HostInfo {
            name: HOST.to_owned(),
            machine_id: b64::encode(&[0x11u8; 32]),
        },
        broker_key_id: keys.other.key_id.clone(),
        user: USER.to_owned(),
        caller_uid: 1000,
        session_id: "session-7c1f".to_owned(),
        capability: CapabilityApprovalSpec {
            id: CapId::new("dns.example.write")?,
            verb: CapVerb::Http.as_str().to_owned(),
            target: "https://api.dns.example/v1/zones/*/records*".to_owned(),
            methods: vec!["POST".to_owned(), "PUT".to_owned(), "PATCH".to_owned()],
            lease_ttl_secs: 900,
            max_uses: 20,
        },
        key_ids,
    })
}

fn outcome(result: &Result<String, latch_protocol::VerifyError>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(e) => e.as_str(),
    }
}

#[test]
fn test_keys_match_pinned_key_ids_spki_and_comparison_codes() -> TestResult {
    for (scalar, spki_b64, expected_id, expected_code) in PINNED_KEYS {
        let key = TestKey::new(scalar)?;
        assert_eq!(key.spki_b64, spki_b64, "SPKI for scalar {scalar:#x}");
        let spki = b64::decode(spki_b64).ok_or("bad spki")?;
        assert_eq!(key_id(&spki), expected_id);
        assert_eq!(comparison_code(&spki), expected_code);
        assert!(parse_p256_spki(&spki).is_some());
    }
    Ok(())
}

#[test]
fn capability_payload_canonical_bytes_are_pinned() -> TestResult {
    let keys = Keys::new()?;
    let payload = payload(&keys)?;
    let canonical = payload.to_canonical_bytes()?;
    let expected = concat!(
        r#"{"v":1,"kind":"capability","nonce":"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI","#,
        r#""issuedAt":1793318400,"expiresAt":1793318500,"#,
        r#""host":{"name":"workstation.example","machineId":"ERERERERERERERERERERERERERERERERERERERERERE"},"#,
        r#""brokerKeyId":"v8uit0KoB7u3K1IvpGlMRg","user":"alice","callerUid":1000,"#,
        r#""sessionId":"session-7c1f","capability":{"id":"dns.example.write","verb":"http","#,
        r#""target":"https://api.dns.example/v1/zones/*/records*","methods":["POST","PUT","PATCH"],"#,
        r#""leaseTtlSecs":900,"maxUses":20},"keyIds":["doBaY6aYDBgHVCShPzJ3LQ","xSUbKpia35yr1zVk4gdg9Q"]}"#,
    );
    assert_eq!(std::str::from_utf8(&canonical)?, expected);
    assert_eq!(
        CapabilityApprovalPayload::from_canonical_bytes(expected.as_bytes())?,
        payload
    );
    Ok(())
}

#[test]
fn capability_payload_parse_vectors() -> TestResult {
    let keys = Keys::new()?;
    let base = payload(&keys)?;
    let canonical = String::from_utf8(base.to_canonical_bytes()?)?;

    // Hostile display text survives canonical encoding unchanged.
    let mut hostile = base.clone();
    hostile.session_id = "session-\u{202e}evil".to_owned();
    hostile.capability.id = CapId::new("deploy.app.token")?;
    hostile.capability.verb = "exec".to_owned();
    hostile.capability.target = "deploy\nprod".to_owned();
    hostile.capability.methods = Vec::new();
    hostile.capability.lease_ttl_secs = 60;
    hostile.capability.max_uses = 1;
    let hostile_bytes = hostile.to_canonical_bytes()?;
    let parsed = CapabilityApprovalPayload::from_canonical_bytes(&hostile_bytes)?;
    assert_eq!(parsed, hostile);
    assert_eq!(parsed.to_canonical_bytes()?, hostile_bytes);

    let replace = |from: &str, to: &str| -> BoxResult<String> {
        if !canonical.contains(from) {
            return Err(format!("canonical payload lacks `{from}`").into());
        }
        Ok(canonical.replacen(from, to, 1))
    };
    let host_json = r#""host":{"name":"workstation.example","machineId":"ERERERERERERERERERERERERERERERERERERERERERE"},"#;
    let broker_json = r#""brokerKeyId":"v8uit0KoB7u3K1IvpGlMRg","#;
    let invalid = [
        ("missing_max_uses", replace(r#","maxUses":20"#, "")?),
        (
            "window_over_300",
            replace(r#""expiresAt":1793318500"#, r#""expiresAt":1793318701"#)?,
        ),
        (
            "expires_before_issued",
            replace(r#""expiresAt":1793318500"#, r#""expiresAt":1793318400"#)?,
        ),
        (
            "key_order",
            replace(
                &format!("{host_json}{broker_json}"),
                &format!("{broker_json}{host_json}"),
            )?,
        ),
        ("bom", format!("\u{feff}{canonical}")),
        ("whitespace", canonical.replacen(':', ": ", 1)),
        ("empty_method", replace(r#""PATCH""#, r#""""#)?),
        (
            "wrong_kind",
            replace(r#""kind":"capability""#, r#""kind":"sudo""#)?,
        ),
        ("version_2", replace(r#"{"v":1,"#, r#"{"v":2,"#)?),
        (
            "short_nonce",
            replace("QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI", "QkJC")?,
        ),
        (
            "unsorted_key_ids",
            replace(
                r#"["doBaY6aYDBgHVCShPzJ3LQ","xSUbKpia35yr1zVk4gdg9Q"]"#,
                r#"["xSUbKpia35yr1zVk4gdg9Q","doBaY6aYDBgHVCShPzJ3LQ"]"#,
            )?,
        ),
        (
            "unknown_field",
            replace(r#"{"v":1,"#, r#"{"v":1,"extra":0,"#)?,
        ),
    ];
    for (name, raw) in invalid {
        assert!(
            CapabilityApprovalPayload::from_canonical_bytes(raw.as_bytes()).is_err(),
            "parse vector `{name}` must be rejected"
        );
    }
    Ok(())
}

#[test]
fn es256_verify_vectors_match() -> TestResult {
    let keys = Keys::new()?;
    let canonical = payload(&keys)?.to_canonical_bytes()?;
    let enrolled = keys.enrolled()?;
    let device_only = vec![keys.device.enrolled(None)?];
    let ok = keys.device.es256(LATCH_CAPABILITY_CONTEXT, &canonical);

    // Verification accepts both low-S and high-S encodings of the same signature.
    let (low_s, high_s) = {
        let der = b64::decode(&ok.signature).ok_or("bad signature")?;
        let signature = Signature::from_der(&der)?;
        let low = signature.normalize_s().unwrap_or(signature);
        let (r, s) = low.split_scalars();
        let high = Signature::from_scalars(r, -s)?;
        assert!(
            high.normalize_s().is_some(),
            "flipped signature must be high-S"
        );
        let encode = |sig: Signature| ApprovalResponse {
            signature: b64::encode(sig.to_der().as_bytes()),
            ..ok.clone()
        };
        (encode(low), encode(high))
    };
    let raw_p1363 = {
        let der = b64::decode(&ok.signature).ok_or("bad signature")?;
        ApprovalResponse {
            signature: b64::encode(&Signature::from_der(&der)?.to_bytes()),
            ..ok.clone()
        }
    };
    let mut other_nonce = payload(&keys)?;
    other_nonce.nonce = b64::encode(&[0x43u8; 32]);
    let other_nonce = other_nonce.to_canonical_bytes()?;
    let mut flipped = canonical.clone();
    if let Some(byte) = flipped.last_mut() {
        *byte ^= 0x01;
    }

    let with = |f: &dyn Fn(&mut ApprovalResponse)| {
        let mut response = ok.clone();
        f(&mut response);
        response
    };
    // (name, signed payload, response, enrolled keys, now, expected outcome)
    type Case<'a> = (
        &'a str,
        &'a [u8],
        ApprovalResponse,
        &'a [EnrolledKey],
        i64,
        &'a str,
    );
    let cases: Vec<Case<'_>> = vec![
        ("ok", &canonical, ok.clone(), &enrolled, NOW, "ok"),
        ("ok_low_s", &canonical, low_s, &enrolled, NOW, "ok"),
        ("ok_high_s", &canonical, high_s, &enrolled, NOW, "ok"),
        (
            "foreign_context",
            &canonical,
            keys.device.es256(FOREIGN_CONTEXT, &canonical),
            &enrolled,
            NOW,
            "bad_signature",
        ),
        (
            "no_context",
            &canonical,
            keys.device.es256(b"", &canonical),
            &enrolled,
            NOW,
            "bad_signature",
        ),
        (
            "flipped_payload_byte",
            &flipped,
            ok.clone(),
            &enrolled,
            NOW,
            "bad_signature",
        ),
        (
            "wrong_key_claims_enrolled_id",
            &canonical,
            ApprovalResponse {
                key_id: keys.device.key_id.clone(),
                ..keys.other.es256(LATCH_CAPABILITY_CONTEXT, &canonical)
            },
            &enrolled,
            NOW,
            "bad_signature",
        ),
        (
            "unenrolled_key_id",
            &canonical,
            keys.other.es256(LATCH_CAPABILITY_CONTEXT, &canonical),
            &enrolled,
            NOW,
            "unknown_key",
        ),
        (
            "enrolled_elsewhere",
            &canonical,
            keys.second.es256(LATCH_CAPABILITY_CONTEXT, &canonical),
            &device_only,
            NOW,
            "unknown_key",
        ),
        (
            "malformed_key_id",
            &canonical,
            with(&|r| r.key_id = "../../etc/passwd".to_owned()),
            &enrolled,
            NOW,
            "unknown_key",
        ),
        (
            "expired",
            &canonical,
            ok.clone(),
            &enrolled,
            EXPIRES_AT + 1,
            "expired",
        ),
        (
            "expired_at_boundary",
            &canonical,
            ok.clone(),
            &enrolled,
            EXPIRES_AT,
            "expired",
        ),
        (
            "valid_one_second_before_expiry",
            &canonical,
            ok.clone(),
            &enrolled,
            EXPIRES_AT - 1,
            "ok",
        ),
        (
            "signature_over_other_nonce",
            &canonical,
            keys.device.es256(LATCH_CAPABILITY_CONTEXT, &other_nonce),
            &enrolled,
            NOW,
            "bad_signature",
        ),
        (
            "raw_p1363_signature",
            &canonical,
            raw_p1363,
            &enrolled,
            NOW,
            "bad_signature",
        ),
        (
            "empty_signature",
            &canonical,
            with(&|r| r.signature = String::new()),
            &enrolled,
            NOW,
            "bad_signature",
        ),
        (
            "webauthn_alg_on_es256_key",
            &canonical,
            with(&|r| r.alg = "webauthn-es256".to_owned()),
            &enrolled,
            NOW,
            "bad_signature",
        ),
        (
            "unknown_alg",
            &canonical,
            with(&|r| r.alg = "rs256".to_owned()),
            &enrolled,
            NOW,
            "unsupported_alg",
        ),
        // Contract error order: unsupported_alg -> unknown_key -> expired -> bad_signature.
        (
            "order_alg_before_key_and_expiry",
            &canonical,
            with(&|r| {
                r.alg = "rs256".to_owned();
                r.key_id = "../../etc/passwd".to_owned();
            }),
            &enrolled,
            EXPIRES_AT,
            "unsupported_alg",
        ),
        (
            "order_key_before_expiry",
            &canonical,
            keys.other.es256(LATCH_CAPABILITY_CONTEXT, &canonical),
            &enrolled,
            EXPIRES_AT,
            "unknown_key",
        ),
        (
            "order_expiry_before_signature",
            &canonical,
            with(&|r| r.signature = String::new()),
            &enrolled,
            EXPIRES_AT,
            "expired",
        ),
    ];
    for (name, signed_payload, response, keys, now, expected) in cases {
        let result = verify_capability(signed_payload, EXPIRES_AT, &response, keys, now, false);
        assert_eq!(outcome(&result), expected, "verify vector `{name}`");
        if expected == "ok" {
            assert_eq!(result.as_deref(), Ok(response.key_id.as_str()));
        }
    }
    Ok(())
}

/// Builds one WebAuthn assertion over `payload` the way a browser and authenticator would.
struct Assertion<'a> {
    signer: &'a TestKey,
    context: &'a [u8],
    payload: &'a [u8],
    kind: &'a str,
    origin: &'a str,
    cross_origin: Option<bool>,
    extra_client_data: bool,
    rp_id: &'a str,
    flags: u8,
    truncate_authenticator_data: bool,
}

impl<'a> Assertion<'a> {
    fn new(signer: &'a TestKey, payload: &'a [u8]) -> Self {
        Self {
            signer,
            context: LATCH_CAPABILITY_CONTEXT,
            payload,
            kind: "webauthn.get",
            origin: ORIGIN,
            cross_origin: Some(false),
            extra_client_data: false,
            rp_id: RP_ID,
            flags: 0x05,
            truncate_authenticator_data: false,
        }
    }

    fn response(&self, key_id: &str) -> BoxResult<ApprovalResponse> {
        let mut client_data = serde_json::Map::new();
        client_data.insert("type".to_owned(), self.kind.into());
        client_data.insert(
            "challenge".to_owned(),
            b64::encode(&webauthn_challenge(self.context, self.payload)).into(),
        );
        client_data.insert("origin".to_owned(), self.origin.into());
        if let Some(cross_origin) = self.cross_origin {
            client_data.insert("crossOrigin".to_owned(), cross_origin.into());
        }
        if self.extra_client_data {
            client_data.insert(
                "other_keys_can_be_added_here".to_owned(),
                "do not compare clientDataJSON against a template".into(),
            );
        }
        let client_data_json = serde_json::to_vec(&client_data)?;
        let mut authenticator_data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        authenticator_data.push(self.flags);
        authenticator_data.extend_from_slice(&7u32.to_be_bytes());
        if self.truncate_authenticator_data {
            authenticator_data.pop();
        }
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data_json));
        Ok(ApprovalResponse {
            key_id: key_id.to_owned(),
            alg: "webauthn-es256".to_owned(),
            signature: self.signer.sign_der(&signed),
            webauthn: Some(WebauthnAssertion {
                authenticator_data: b64::encode(&authenticator_data),
                client_data_json: b64::encode(&client_data_json),
            }),
        })
    }
}

#[test]
fn webauthn_verify_vectors_match() -> TestResult {
    let keys = Keys::new()?;
    let canonical = payload(&keys)?.to_canonical_bytes()?;
    let enrolled = keys.enrolled()?;
    let passkey_id = keys.passkey.key_id.as_str();
    let base = || Assertion::new(&keys.passkey, &canonical);

    // (name, response, now, expected verify outcome, expected WebAuthn failure step)
    let mut cases: Vec<(&str, ApprovalResponse, i64, &str, Option<&str>)> = vec![
        ("ok", base().response(passkey_id)?, NOW, "ok", None),
        (
            "ok_extra_client_data",
            Assertion {
                extra_client_data: true,
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "ok",
            None,
        ),
        (
            "ok_without_cross_origin",
            Assertion {
                cross_origin: None,
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "ok",
            None,
        ),
        (
            "wrong_type",
            Assertion {
                kind: "webauthn.create",
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("type"),
        ),
        (
            "foreign_context_challenge",
            Assertion {
                context: FOREIGN_CONTEXT,
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("challenge"),
        ),
        (
            "wrong_origin",
            Assertion {
                origin: "https://evil.latch.test",
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("origin"),
        ),
        (
            "origin_on_other_port",
            Assertion {
                origin: "https://approve.latch.test:8443",
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("origin"),
        ),
        (
            "cross_origin",
            Assertion {
                cross_origin: Some(true),
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("cross_origin"),
        ),
        (
            "wrong_rp_id_hash",
            Assertion {
                rp_id: "evil.latch.test",
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("rp_id"),
        ),
        (
            "missing_user_presence",
            Assertion {
                flags: 0x04,
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("user_presence"),
        ),
        (
            "missing_user_verification",
            Assertion {
                flags: 0x01,
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("user_verification"),
        ),
        (
            "backup_eligible",
            Assertion {
                flags: 0x0d,
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("backup_eligible"),
        ),
        (
            "backup_eligible_and_synced",
            Assertion {
                flags: 0x1d,
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("backup_eligible"),
        ),
        (
            "short_authenticator_data",
            Assertion {
                truncate_authenticator_data: true,
                ..base()
            }
            .response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("encoding"),
        ),
        (
            "signed_by_other_key",
            Assertion::new(&keys.other, &canonical).response(passkey_id)?,
            NOW,
            "bad_signature",
            Some("signature"),
        ),
        (
            "expired",
            base().response(passkey_id)?,
            EXPIRES_AT,
            "expired",
            None,
        ),
        (
            "es256_der_from_webauthn_key",
            keys.passkey.es256(LATCH_CAPABILITY_CONTEXT, &canonical),
            NOW,
            "bad_signature",
            None,
        ),
        (
            "webauthn_from_es256_key",
            Assertion::new(&keys.device, &canonical).response(&keys.device.key_id)?,
            NOW,
            "bad_signature",
            None,
        ),
    ];
    let mut without_assertion = base().response(passkey_id)?;
    without_assertion.webauthn = None;
    cases.push((
        "webauthn_without_assertion",
        without_assertion,
        NOW,
        "bad_signature",
        None,
    ));

    let passkey = enrolled
        .iter()
        .find(|k| k.key_id == passkey_id)
        .ok_or("missing passkey")?;
    let binding = passkey.file.webauthn.as_ref().ok_or("missing binding")?;
    for (name, response, now, expected, failure) in cases {
        let result = verify_capability(&canonical, EXPIRES_AT, &response, &enrolled, now, false);
        assert_eq!(outcome(&result), expected, "webauthn vector `{name}`");

        let Some(expected_failure) = failure else {
            continue;
        };
        let assertion = response.webauthn.as_ref().ok_or("missing assertion")?;
        let signature = b64::decode(&response.signature).ok_or("bad signature")?;
        let step = check_webauthn_with_context(
            LATCH_CAPABILITY_CONTEXT,
            &passkey.verifying_key,
            binding,
            &canonical,
            assertion,
            &signature,
            false,
        );
        assert_eq!(
            step.err().map(|e| e.as_str()),
            Some(expected_failure),
            "webauthn failure step for `{name}`"
        );
        if expected_failure == "backup_eligible" {
            let allowed =
                verify_capability(&canonical, EXPIRES_AT, &response, &enrolled, now, true);
            assert_eq!(
                allowed.as_deref(),
                Ok(passkey_id),
                "`{name}` passes when synced passkeys are allowed"
            );
        }
    }
    Ok(())
}

#[test]
fn capability_approval_canonical_roundtrip_and_domain_separation() -> TestResult {
    let keys = Keys::new()?;
    let payload = payload(&keys)?;
    let canonical = payload.to_canonical_bytes()?;
    assert_eq!(
        CapabilityApprovalPayload::from_canonical_bytes(&canonical)?,
        payload
    );
    // Non-canonical whitespace must be rejected.
    let pretty = serde_json::to_vec_pretty(&payload)?;
    assert!(CapabilityApprovalPayload::from_canonical_bytes(&pretty).is_err());

    let enrolled = vec![keys.device.enrolled(None)?];
    let cap_resp = keys.device.es256(LATCH_CAPABILITY_CONTEXT, &canonical);
    assert_eq!(
        verify_capability(
            &canonical,
            payload.expires_at,
            &cap_resp,
            &enrolled,
            NOW,
            false
        ),
        Ok(keys.device.key_id.clone())
    );

    // A `latch-capability-v1\0` signature MUST fail under a foreign context.
    assert_eq!(
        verify_with_context(
            FOREIGN_CONTEXT,
            &canonical,
            payload.expires_at,
            &cap_resp,
            &enrolled,
            NOW,
            false,
        )
        .err()
        .map(|e| e.as_str()),
        Some("bad_signature")
    );

    // A foreign-context signature MUST fail under `latch-capability-v1\0`, even though it
    // verifies under its own context.
    let foreign_resp = keys.device.es256(FOREIGN_CONTEXT, &canonical);
    assert_eq!(
        verify_with_context(
            FOREIGN_CONTEXT,
            &canonical,
            payload.expires_at,
            &foreign_resp,
            &enrolled,
            NOW,
            false,
        ),
        Ok(keys.device.key_id.clone())
    );
    assert_eq!(
        verify_capability(
            &canonical,
            payload.expires_at,
            &foreign_resp,
            &enrolled,
            NOW,
            false
        )
        .err()
        .map(|e| e.as_str()),
        Some("bad_signature")
    );
    Ok(())
}

#[test]
fn key_files_parse_and_reject_inconsistent_bindings() -> TestResult {
    let keys = Keys::new()?;
    assert!(keys.passkey.enrolled(Some(Keys::binding())).is_ok());
    let file_name = format!("{}.json", keys.passkey.key_id);

    // An origin outside the RP ID, or an es256 key carrying a WebAuthn binding, is rejected.
    let outside = WebauthnBinding {
        origin: "https://approve.other.test".to_owned(),
        ..Keys::binding()
    };
    let bad_site = serde_json::to_vec(&keys.passkey.key_file(Some(outside)))?;
    assert!(parse_key_file(&file_name, &bad_site).is_none());
    let mut mixed = keys.passkey.key_file(Some(Keys::binding()));
    mixed.alg = "es256".to_owned();
    assert!(parse_key_file(&file_name, &serde_json::to_vec(&mixed)?).is_none());

    // A key file whose keyId does not match its public key is rejected.
    let mut swapped = keys.device.key_file(None);
    swapped.public_key = keys.other.spki_b64.clone();
    let swapped_name = format!("{}.json", keys.device.key_id);
    assert!(parse_key_file(&swapped_name, &serde_json::to_vec(&swapped)?).is_none());
    Ok(())
}

#[test]
fn load_keys_dir_parses_valid_and_skips_mismatched_files() -> TestResult {
    let keys = Keys::new()?;
    let tmp = tempfile::tempdir()?;
    let key_file = keys.device.key_file(None);
    let valid_path = tmp.path().join(format!("{}.json", key_file.key_id));
    std::fs::write(&valid_path, serde_json::to_vec(&key_file)?)?;

    // Wrong filename must be skipped
    let mismatched_path = tmp.path().join(format!("{}.json", keys.other.key_id));
    std::fs::write(&mismatched_path, serde_json::to_vec(&key_file)?)?;

    // Hidden file must be skipped
    std::fs::write(tmp.path().join(".hidden.json"), b"{}")?;

    let loaded = load_keys_dir(tmp.path())?;
    assert_eq!(loaded.len(), 1);
    assert_eq!(
        loaded.first().map(|k| k.key_id.as_str()),
        Some(key_file.key_id.as_str())
    );
    Ok(())
}

#[test]
fn alias_provider_onboard_round_trip_redacts_otp_and_inputs() -> TestResult {
    use latch_protocol::{AdminEnvelope, AdminRequest, AliasProviderOnboardRequest};

    for otp in [None, Some("synthetic passphrase")] {
        let request = AdminEnvelope {
            v: 1,
            id: "ddg".to_owned(),
            request: AdminRequest::AliasProviderOnboard(AliasProviderOnboardRequest {
                provider_kind: "duckduckgo".to_owned(),
                inputs: BTreeMap::from([("token".to_owned(), "synthetic input value".to_owned())]),
                username: Some("test_user".to_owned()),
                otp: otp.map(str::to_owned),
                item_name: otp.map(|_| "Forwarding".to_owned()),
                field_name: otp.map(|_| "key".to_owned()),
            }),
        };
        let line = encode_ndjson_line(&request)?;
        let json: serde_json::Value = serde_json::from_str(&line)?;
        assert_eq!(json["op"], "alias_provider_onboard");
        assert_eq!(json["provider_kind"], "duckduckgo");
        assert_eq!(json.get("otp").is_some(), otp.is_some());
        assert_eq!(json.get("item_name").is_some(), otp.is_some());
        assert_eq!(json.get("field_name").is_some(), otp.is_some());
        let decoded: AdminEnvelope = decode_ndjson_line(&line)?;
        assert_eq!(decoded, request);
        let debug = format!("{decoded:?}");
        assert!(debug.contains(&format!("has_otp: {}", otp.is_some())));
        assert!(debug.contains("input_keys: [\"token\"]"));
        assert!(!debug.contains("synthetic passphrase"));
        assert!(!debug.contains("synthetic input value"));
    }

    // The retired `onboard_duckduckgo` op is rejected, and `provider_kind` has no default.
    for rejected in [
        r#"{"v":1,"id":"ddg","op":"onboard_duckduckgo","username":"test_user","otp":"synthetic passphrase"}"#,
        r#"{"v":1,"id":"ddg","op":"alias_provider_onboard","username":"test_user","otp":"synthetic passphrase"}"#,
    ] {
        assert!(
            decode_ndjson_line::<AdminEnvelope>(rejected).is_err(),
            "{rejected}"
        );
    }
    Ok(())
}

#[test]
fn vault_delete_actions_bind_approval_methods_and_daemon_targets() -> TestResult {
    use latch_protocol::DestructiveAction;

    for (action, name, cap_id, method) in [
        (
            DestructiveAction::TrashVaultItem,
            "trash_vault_item",
            "latch.admin.vault_trash",
            "trash",
        ),
        (
            DestructiveAction::PurgeVaultItem,
            "purge_vault_item",
            "latch.admin.vault_purge",
            "permanent_delete",
        ),
    ] {
        assert_eq!(action.as_str(), name);
        assert_eq!(action.cap_id_str(), cap_id);
        assert!(action.requires_daemon_target());
        assert_eq!(action.approval_methods(), [method]);
        let json = serde_json::to_value(action)?;
        assert_eq!(json, name);
        assert_eq!(serde_json::from_value::<DestructiveAction>(json)?, action);
    }

    for action in [
        DestructiveAction::DestroyProfile,
        DestructiveAction::PurgeBackups,
        DestructiveAction::PruneBackups,
        DestructiveAction::HandoverExport,
    ] {
        assert!(!action.requires_daemon_target());
        assert!(action.approval_methods().is_empty());
    }
    Ok(())
}

#[test]
fn vault_delete_request_round_trips_and_defaults_to_trash() -> TestResult {
    use latch_protocol::{AdminEnvelope, AdminRequest};

    let request = AdminEnvelope {
        v: 1,
        id: "delete-1".to_owned(),
        request: AdminRequest::VaultDelete {
            vault_id: Some("work".to_owned()),
            item_id: "item-gh".to_owned(),
            permanent: true,
            dry_run: false,
            retire_denied: true,
            approval_token: Some("token-1".to_owned()),
            wait_timeout_secs: Some(90),
        },
    };
    assert_wire_eq(
        &request,
        r#"{
            "v":1,"id":"delete-1","op":"vault_delete","vault_id":"work","item_id":"item-gh",
            "permanent":true,"dry_run":false,"retire_denied":true,
            "approval_token":"token-1","wait_timeout_secs":90
        }"#,
    )?;
    let line = encode_ndjson_line(&request)?;
    assert_eq!(decode_ndjson_line::<AdminEnvelope>(&line)?, request);

    let minimal: AdminRequest = decode_ndjson_line(r#"{"op":"vault_delete","item_id":"item-gh"}"#)?;
    assert_eq!(
        minimal,
        AdminRequest::VaultDelete {
            vault_id: None,
            item_id: "item-gh".to_owned(),
            permanent: false,
            dry_run: false,
            retire_denied: false,
            approval_token: None,
            wait_timeout_secs: None,
        }
    );
    assert_wire_eq(
        &minimal,
        r#"{"op":"vault_delete","item_id":"item-gh","permanent":false,"dry_run":false,"retire_denied":false}"#,
    )
}

#[test]
fn vault_delete_debug_redacts_approval_token() -> TestResult {
    use latch_protocol::AdminRequest;

    let token = "approval_test_6a763b2c18ae40ef";
    let req: AdminRequest = serde_json::from_value(serde_json::json!({
        "op": "vault_delete",
        "item_id": "item-gh",
        "approval_token": token,
    }))?;
    let debug = format!("{req:?}");
    assert!(debug.contains("has_approval_token: true"));
    assert!(!debug.contains(token));
    Ok(())
}

#[test]
fn vault_delete_outcomes_round_trip() -> TestResult {
    use latch_protocol::VaultDeleteOutcome;

    for (outcome, name) in [
        (VaultDeleteOutcome::Trashed, "trashed"),
        (
            VaultDeleteOutcome::PermanentlyDeleted,
            "permanently_deleted",
        ),
        (VaultDeleteOutcome::AlreadyTrashed, "already_trashed"),
        (
            VaultDeleteOutcome::AlreadyDeletedRemotely,
            "already_deleted_remotely",
        ),
        (VaultDeleteOutcome::Reconciled, "reconciled"),
    ] {
        let json = serde_json::to_value(outcome)?;
        assert_eq!(json, name);
        assert_eq!(serde_json::from_value::<VaultDeleteOutcome>(json)?, outcome);
    }
    Ok(())
}

#[test]
fn vault_delete_plan_round_trips() -> TestResult {
    use latch_protocol::{AdminResponsePayload, VaultDeletePlan};

    let payload = AdminResponsePayload::VaultDeletePlan(VaultDeletePlan {
        item_id: "item-gh".to_owned(),
        vault_id: "work".to_owned(),
        name: "GitHub".to_owned(),
        kind: VaultItemKind::Login,
        cipher_type: 1,
        folder_id: "folder-dev".to_owned(),
        folder_name: Some("Development".to_owned()),
        revision_date: "2026-12-01T00:00:00Z".to_owned(),
        already_trashed: false,
        attachment_count: 2,
        has_oauth_overlay: true,
        permanent: false,
        denied_bindings: vec!["github.read".to_owned()],
        projected_item_count: 4,
        backup_min_items: 5,
        approval_cap_id: "latch.admin.vault_trash".to_owned(),
        approval_target: "target-1".to_owned(),
        warnings: vec!["Below backup minimum".to_owned()],
    });
    let line = encode_ndjson_line(&payload)?;
    assert_eq!(decode_ndjson_line::<AdminResponsePayload>(&line)?, payload);
    assert_wire_eq(
        &payload,
        r#"{
            "kind":"vault_delete_plan","item_id":"item-gh","vault_id":"work",
            "name":"GitHub","item_kind":"login","cipher_type":1,
            "folder_id":"folder-dev","folder_name":"Development",
            "revision_date":"2026-12-01T00:00:00Z","already_trashed":false,
            "attachment_count":2,"has_oauth_overlay":true,"permanent":false,
            "denied_bindings":["github.read"],"projected_item_count":4,"backup_min_items":5,
            "approval_cap_id":"latch.admin.vault_trash","approval_target":"target-1",
            "warnings":["Below backup minimum"]
        }"#,
    )
}

#[test]
fn vault_deleted_round_trips() -> TestResult {
    use latch_protocol::{AdminResponsePayload, VaultDeleteOutcome, VaultDeleteResult};

    let payload = AdminResponsePayload::VaultDeleted(VaultDeleteResult {
        item_id: "item-note".to_owned(),
        vault_id: "work".to_owned(),
        name: "Deploy key".to_owned(),
        kind: VaultItemKind::SecureNote,
        folder_id: "folder-dev".to_owned(),
        folder_name: None,
        permanent: true,
        outcome: VaultDeleteOutcome::PermanentlyDeleted,
        mutated: true,
        local_mirror_evicted: true,
        oauth_overlay_evicted: false,
        denied_bindings: Vec::new(),
        approving_key_id: Some("key-1".to_owned()),
        warnings: Vec::new(),
    });
    let line = encode_ndjson_line(&payload)?;
    assert_eq!(decode_ndjson_line::<AdminResponsePayload>(&line)?, payload);
    assert_wire_eq(
        &payload,
        r#"{
            "kind":"vault_deleted","item_id":"item-note","vault_id":"work",
            "name":"Deploy key","item_kind":"secure_note","folder_id":"folder-dev",
            "permanent":true,"outcome":"permanently_deleted","mutated":true,
            "local_mirror_evicted":true,"oauth_overlay_evicted":false,"approving_key_id":"key-1"
        }"#,
    )
}

#[test]
fn redaction_and_ndjson_envelopes() -> TestResult {
    let fill = ResolveFillSuccess {
        v: 1,
        id: "req-2".to_owned(),
        ok: true,
        item_id: "bw-1".to_owned(),
        origin: "https://example.com".to_owned(),
        values: ResolvedFillValues {
            username: Some("alice@example.com".to_owned()),
            password: Some("super-secret-password-999".to_owned()),
            totp: Some("123456".to_owned()),
            custom: BTreeMap::from([("pin".to_owned(), "9876".to_owned())]),
        },
        scrub_values: vec!["super-secret-password-999".to_owned()],
    };
    let debug_str = format!("{fill:?}");
    assert!(!debug_str.contains("super-secret-password-999"));
    assert!(!debug_str.contains("alice@example.com"));
    assert!(!debug_str.contains("123456"));
    assert!(!debug_str.contains("9876"));

    let err_line = format_latch_error(
        DecisionCode::NeedsApproval,
        "cloudflare.dns.write",
        Some("r_123"),
        None,
    );
    assert!(err_line.starts_with("latch: needs_approval"));
    assert!(err_line.contains("r_123"));

    assert_eq!(FillFailureCode::OriginMismatch.as_str(), "origin_mismatch");
    let _assertion = WebauthnAssertion {
        authenticator_data: String::new(),
        client_data_json: String::new(),
    };
    Ok(())
}

#[test]
fn standard_wire_examples_roundtrip_exactly() -> TestResult {
    use latch_protocol::{
        AdminEnvelope, AdminRequest, CookieReadResponse, ResolveFillResponse, SignPasskeyResponse,
    };

    // `origin.list` request & response
    let list_req_json = r#"{"v":1,"id":"req-1","op":"origin.list","origin":"https://example.com","frame_origin":"https://example.com","session_id":"sess-1"}"#;
    let parsed_list: BrowserRequest = decode_ndjson_line(list_req_json)?;
    assert!(matches!(parsed_list, BrowserRequest::ListForOrigin(_)));
    assert_wire_eq(&parsed_list, list_req_json)?;

    let list_resp_json = r#"{"v":1,"id":"req-1","ok":true,"items":[{"item_id":"bw-uuid","name":"Example","origin":"https://example.com","fields":["username","password","totp"],"has_passkey":false,"requires_approval":true}]}"#;
    let parsed_list_resp: ListForOriginResponse = decode_ndjson_line(list_resp_json)?;
    assert_eq!(parsed_list_resp.items.len(), 1);

    // `fill.resolve` request, success, and failure
    let fill_req_json = r#"{"v":1,"id":"req-2","op":"fill.resolve","origin":"https://example.com","frame_origin":"https://example.com","form_action_origin":"https://example.com","item_id":"bw-uuid","fields":["username","password","totp"],"purpose":"sign in to download invoice","session_id":"agent-session-id","tab_id":"tab-1","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;
    let parsed_fill_req: BrowserRequest = decode_ndjson_line(fill_req_json)?;
    assert!(matches!(parsed_fill_req, BrowserRequest::ResolveFill(_)));
    assert_wire_eq(&parsed_fill_req, fill_req_json)?;

    let fill_ok_json = r#"{"v":1,"id":"req-2","ok":true,"item_id":"bw-uuid","origin":"https://example.com","values":{"username":"u","password":"p","totp":"123456","custom":{"account_number":"42"}},"scrub_values":["p"]}"#;
    let parsed_fill_ok: ResolveFillResponse = decode_ndjson_line(fill_ok_json)?;
    assert!(matches!(parsed_fill_ok, ResolveFillResponse::Ok(_)));

    let fill_err_json = r#"{"v":1,"id":"req-2","ok":false,"code":"needs_approval","request_id":"r_1","message":"approve on phone","candidates":[{"item_id":"bw-1","name":"Example"}]}"#;
    let parsed_fill_err: ResolveFillResponse = decode_ndjson_line(fill_err_json)?;
    assert!(matches!(parsed_fill_err, ResolveFillResponse::Err(_)));

    // passkey.sign request & response (the broker signs; no private key crosses the socket)
    let pk_req_json = r#"{"v":1,"id":"req-3","op":"passkey.sign","origin":"https://example.com","frame_origin":"https://example.com","rp_id":"example.com","item_id":"bw-uuid","challenge_b64url":"Y2hhbGxlbmdl","purpose":"sign in","session_id":"s","nonce":"n"}"#;
    let parsed_pk_req: BrowserRequest = decode_ndjson_line(pk_req_json)?;
    assert!(matches!(parsed_pk_req, BrowserRequest::SignPasskey(_)));

    let pk_ok_json = r#"{"v":1,"id":"req-3","ok":true,"credential_id_b64url":"AAEC","rp_id":"example.com","client_data_json_b64url":"eyJ9","authenticator_data_b64url":"AQID","signature_der_b64url":"MEUC","user_handle_b64url":"BAUG","sign_count":0}"#;
    let parsed_pk_ok: SignPasskeyResponse = decode_ndjson_line(pk_ok_json)?;
    assert!(matches!(parsed_pk_ok, SignPasskeyResponse::Ok(_)));
    assert!(!format!("{parsed_pk_ok:?}").contains("BAUG"));

    // Cookie read request & response
    let cookie_req_json = r#"{"v":1,"id":"req-4","op":"session.read_cookies","domain":"example.com","allowed_cookie_names":["sid"]}"#;
    let parsed_cookie_req: BrowserRequest = decode_ndjson_line(cookie_req_json)?;
    assert!(matches!(
        parsed_cookie_req,
        BrowserRequest::ReadDomainCookies(_)
    ));
    assert_wire_eq(&parsed_cookie_req, cookie_req_json)?;

    let cookie_ok_json = r#"{"v":1,"id":"req-4","ok":true,"domain":"example.com","cookies":[{"name":"sid","value":"cookie-secret-val","domain":"example.com","path":"/","secure":true,"http_only":true,"expires_at":1800000000}],"earliest_expires_at":1800000000}"#;
    let parsed_cookie_ok: CookieReadResponse = decode_ndjson_line(cookie_ok_json)?;
    assert!(matches!(parsed_cookie_ok, CookieReadResponse::Ok(_)));
    assert!(!format!("{parsed_cookie_ok:?}").contains("cookie-secret-val"));

    // Agent & Admin socket envelopes
    let agent_env = AgentEnvelope {
        v: 1,
        id: "a-1".to_owned(),
        session_id: "thread-1".to_owned(),
        request: AgentRequest::Catalog,
    };
    let agent_line = encode_ndjson_line(&agent_env)?;
    let decoded_agent: AgentEnvelope = decode_ndjson_line(&agent_line)?;
    assert_eq!(decoded_agent, agent_env);

    let admin_env = AdminEnvelope {
        v: 1,
        id: "adm-1".to_owned(),
        request: AdminRequest::AuditVerify,
    };
    let admin_line = encode_ndjson_line(&admin_env)?;
    let decoded_admin: AdminEnvelope = decode_ndjson_line(&admin_line)?;
    assert_eq!(decoded_admin, admin_env);
    Ok(())
}

/// Re-encode `value` and compare it to `expected` as JSON values, so key order is irrelevant.
fn assert_wire_eq<T: serde::Serialize>(value: &T, expected: &str) -> TestResult {
    let line = encode_ndjson_line(value)?;
    let actual: serde_json::Value = serde_json::from_str(&line)?;
    let expected: serde_json::Value = serde_json::from_str(expected)?;
    assert_eq!(actual, expected);
    Ok(())
}

/// Released-secret delivery fields of a `run_open` request; every other field takes its default.
#[derive(Default)]
struct RunOpenDelivery {
    cap_ids: Vec<CapId>,
    capture_id: Option<String>,
    item_id: Option<String>,
    field: Option<String>,
    env_var: Option<String>,
    stdin: bool,
    command: Vec<String>,
    lease_token: Option<String>,
    wait_timeout_secs: Option<u64>,
    vault_id: Option<String>,
}

impl RunOpenDelivery {
    fn into_request(self) -> AgentRequest {
        AgentRequest::RunOpen {
            cap_ids: self.cap_ids,
            adhoc_routes: Vec::new(),
            mode: HttpRunMode::default(),
            env_refs: Vec::new(),
            lease_token: self.lease_token,
            wait_timeout_secs: self.wait_timeout_secs,
            capture_id: self.capture_id,
            item_id: self.item_id,
            field: self.field,
            env_var: self.env_var,
            stdin: self.stdin,
            command: self.command,
            vault_id: self.vault_id,
        }
    }
}

/// The retired per-source exec ops must not decode on the agent socket.
fn assert_agent_line_rejected(line: &str) {
    assert!(
        decode_ndjson_line::<AgentEnvelope>(line).is_err(),
        "retired agent line must be rejected: {line}"
    );
}

#[test]
fn browser_v1_extensions_are_backward_compatible() -> TestResult {
    // A minimal origin.list request (no `fields`) parses, and re-encodes without new keys.
    let list_req_json = r#"{"v":1,"id":"req-1","op":"origin.list","origin":"https://example.com","frame_origin":"https://example.com","session_id":"sess-1"}"#;
    let parsed: BrowserRequest = decode_ndjson_line(list_req_json)?;
    let BrowserRequest::ListForOrigin(list_req) = &parsed else {
        return Err("expected origin.list".into());
    };
    assert_eq!(list_req.v, 1);
    assert!(list_req.fields.is_empty());
    assert_eq!(list_req.rp_id, None);
    assert_wire_eq(&parsed, list_req_json)?;

    // Populated `fields` round-trips.
    let list_req_new = ListForOriginRequest {
        fields: vec!["username".to_owned(), "password".to_owned()],
        ..list_req.clone()
    };
    let line = encode_ndjson_line(&BrowserRequest::ListForOrigin(list_req_new.clone()))?;
    assert!(line.contains(r#""fields":["username","password"]"#));
    assert_eq!(
        decode_ndjson_line::<BrowserRequest>(&line)?,
        BrowserRequest::ListForOrigin(list_req_new)
    );

    // A populated passkey `rp_id` filter round-trips.
    let list_req_rp = BrowserRequest::ListForOrigin(ListForOriginRequest {
        rp_id: Some("example.com".to_owned()),
        ..list_req.clone()
    });
    assert_wire_eq(
        &list_req_rp,
        r#"{"v":1,"id":"req-1","op":"origin.list","origin":"https://example.com","frame_origin":"https://example.com","session_id":"sess-1","rp_id":"example.com"}"#,
    )?;
    let line = encode_ndjson_line(&list_req_rp)?;
    assert_eq!(decode_ndjson_line::<BrowserRequest>(&line)?, list_req_rp);

    // Unknown future keys are still tolerated (no deny_unknown_fields).
    let future_json = r#"{"v":1,"id":"req-1","op":"origin.list","origin":"https://example.com","frame_origin":"https://example.com","session_id":"sess-1","future_key":true}"#;
    assert!(matches!(
        decode_ndjson_line::<BrowserRequest>(future_json)?,
        BrowserRequest::ListForOrigin(_)
    ));

    // Legacy item summary parses with all metadata absent and re-encodes identically.
    let legacy_item_json = r#"{"item_id":"bw-uuid","name":"Example","origin":"https://example.com","fields":["username","password","totp"],"has_passkey":false,"requires_approval":true}"#;
    let legacy_item: OriginItemSummary = serde_json::from_str(legacy_item_json)?;
    assert_eq!(legacy_item.match_kind, None);
    assert_eq!(legacy_item.saved_host, None);
    assert_eq!(legacy_item.source, None);
    assert_eq!(legacy_item.revision_date, None);
    assert_eq!(legacy_item.vault_id, None);
    assert!(legacy_item.passkey_credential_ids.is_empty());
    assert!(legacy_item.passkeys.is_empty());
    assert_wire_eq(&legacy_item, legacy_item_json)?;
    let legacy_resp_json =
        format!(r#"{{"v":1,"id":"req-1","ok":true,"items":[{legacy_item_json}]}}"#);
    let legacy_resp: ListForOriginResponse = decode_ndjson_line(&legacy_resp_json)?;
    assert_eq!(legacy_resp.items, vec![legacy_item.clone()]);

    // Populated metadata round-trips.
    let item = OriginItemSummary {
        match_kind: Some("parent".to_owned()),
        saved_host: Some("login.example.com".to_owned()),
        source: Some("dynamic".to_owned()),
        revision_date: Some("2026-12-01T10:00:00Z".to_owned()),
        ..legacy_item.clone()
    };
    assert_wire_eq(
        &item,
        r#"{"item_id":"bw-uuid","name":"Example","origin":"https://example.com","fields":["username","password","totp"],"has_passkey":false,"requires_approval":true,"match_kind":"parent","saved_host":"login.example.com","source":"dynamic","revision_date":"2026-12-01T10:00:00Z"}"#,
    )?;
    let item_line = encode_ndjson_line(&item)?;
    assert_eq!(decode_ndjson_line::<OriginItemSummary>(&item_line)?, item);

    // A vault-qualified item with RP-tagged passkeys round-trips next to the legacy ID list.
    let passkey_item = OriginItemSummary {
        has_passkey: true,
        passkey_credential_ids: vec!["AAEC".to_owned()],
        vault_id: Some("work".to_owned()),
        passkeys: vec![OriginPasskeySummary {
            credential_id: "AAEC".to_owned(),
            rp_id: "example.com".to_owned(),
        }],
        ..legacy_item
    };
    assert_wire_eq(
        &passkey_item,
        r#"{"item_id":"bw-uuid","name":"Example","origin":"https://example.com","fields":["username","password","totp"],"has_passkey":true,"requires_approval":true,"passkey_credential_ids":["AAEC"],"vault_id":"work","passkeys":[{"credential_id":"AAEC","rp_id":"example.com"}]}"#,
    )?;
    let item_line = encode_ndjson_line(&passkey_item)?;
    assert_eq!(
        decode_ndjson_line::<OriginItemSummary>(&item_line)?,
        passkey_item
    );
    // A passkey summary missing its `rp_id` is malformed.
    assert!(serde_json::from_str::<OriginPasskeySummary>(r#"{"credential_id":"AAEC"}"#).is_err());

    // A fill.resolve request without a wait re-encodes identically, and a wait round-trips.
    let fill_req_json = r#"{"v":1,"id":"req-2","op":"fill.resolve","origin":"https://example.com","frame_origin":"https://example.com","form_action_origin":"https://example.com","item_id":"bw-uuid","fields":["username","password"],"purpose":"sign in","session_id":"s","tab_id":"tab-1","nonce":"n"}"#;
    let parsed: BrowserRequest = decode_ndjson_line(fill_req_json)?;
    let BrowserRequest::ResolveFill(fill_req) = &parsed else {
        return Err("expected fill.resolve".into());
    };
    assert_eq!(fill_req.wait_timeout_secs, None);
    assert_eq!(fill_req.vault_id, None);
    assert_wire_eq(&parsed, fill_req_json)?;
    let fill_req_new = ResolveFillRequest {
        wait_timeout_secs: Some(90),
        vault_id: Some("work".to_owned()),
        ..fill_req.clone()
    };
    let line = encode_ndjson_line(&BrowserRequest::ResolveFill(fill_req_new.clone()))?;
    assert!(line.contains(r#""wait_timeout_secs":90"#));
    assert!(line.contains(r#""vault_id":"work""#));
    assert_eq!(
        decode_ndjson_line::<BrowserRequest>(&line)?,
        BrowserRequest::ResolveFill(fill_req_new)
    );

    // passkey.sign: an absent wait re-encodes without the key, a set wait round-trips.
    let pk_req_json = r#"{"v":1,"id":"req-3","op":"passkey.sign","origin":"https://example.com","frame_origin":"https://example.com","rp_id":"example.com","item_id":"bw-uuid","challenge_b64url":"Y2g","user_verification":"preferred","purpose":"sign in","session_id":"s","nonce":"n"}"#;
    let parsed: BrowserRequest = decode_ndjson_line(pk_req_json)?;
    let BrowserRequest::SignPasskey(pk_req) = &parsed else {
        return Err("expected passkey.sign".into());
    };
    assert_eq!(pk_req.wait_timeout_secs, None);
    assert_eq!(pk_req.vault_id, None);
    assert_wire_eq(&parsed, pk_req_json)?;
    let pk_req_new = SignPasskeyRequest {
        wait_timeout_secs: Some(30),
        vault_id: Some("work".to_owned()),
        ..pk_req.clone()
    };
    let line = encode_ndjson_line(&BrowserRequest::SignPasskey(pk_req_new.clone()))?;
    assert!(line.contains(r#""wait_timeout_secs":30"#));
    assert!(line.contains(r#""vault_id":"work""#));
    assert_eq!(
        decode_ndjson_line::<BrowserRequest>(&line)?,
        BrowserRequest::SignPasskey(pk_req_new)
    );
    Ok(())
}

#[test]
fn agent_v1_extensions_are_backward_compatible() -> TestResult {
    // Legacy status payload (no last_sync_unix) parses and re-encodes identically.
    let status_json = r#"{"v":1,"id":"a-1","code":"ok","payload":{"kind":"status","locked":false,"active_leases":2,"reverse_proxy_addr":"127.0.0.1:7777"}}"#;
    let status: AgentResponse = decode_ndjson_line(status_json)?;
    let Some(AgentResponsePayload::Status { last_sync_unix, .. }) = &status.payload else {
        return Err("expected status payload".into());
    };
    assert_eq!(*last_sync_unix, None);
    assert_wire_eq(&status, status_json)?;

    // Populated last_sync_unix round-trips.
    let status_new = AgentResponse {
        payload: Some(AgentResponsePayload::Status {
            locked: false,
            active_leases: 0,
            reverse_proxy_addr: None,
            forward_proxy_addr: None,
            ssh_agent_socket: None,
            ca_cert_pem: None,
            last_sync_unix: Some(1_800_000_000),
        }),
        ..status
    };
    assert_wire_eq(
        &status_new,
        r#"{"v":1,"id":"a-1","code":"ok","payload":{"kind":"status","locked":false,"active_leases":0,"last_sync_unix":1800000000}}"#,
    )?;
    let line = encode_ndjson_line(&status_new)?;
    assert_eq!(decode_ndjson_line::<AgentResponse>(&line)?, status_new);

    // list_origin_logins: minimal request defaults fields/refresh, and empty fields are omitted.
    let minimal_json = r#"{"v":1,"id":"a-2","session_id":"thread-1","op":"list_origin_logins","origin":"https://example.com"}"#;
    let minimal: AgentEnvelope = decode_ndjson_line(minimal_json)?;
    assert_eq!(
        minimal.request,
        AgentRequest::ListOriginLogins {
            origin: "https://example.com".to_owned(),
            fields: Vec::new(),
            refresh: false,
        }
    );
    assert_wire_eq(
        &minimal,
        r#"{"v":1,"id":"a-2","session_id":"thread-1","op":"list_origin_logins","origin":"https://example.com","refresh":false}"#,
    )?;

    let full = AgentEnvelope {
        request: AgentRequest::ListOriginLogins {
            origin: "https://example.com".to_owned(),
            fields: vec!["totp".to_owned()],
            refresh: true,
        },
        ..minimal
    };
    assert_wire_eq(
        &full,
        r#"{"v":1,"id":"a-2","session_id":"thread-1","op":"list_origin_logins","origin":"https://example.com","fields":["totp"],"refresh":true}"#,
    )?;
    let line = encode_ndjson_line(&full)?;
    assert_eq!(decode_ndjson_line::<AgentEnvelope>(&line)?, full);

    // origin_logins response round-trips with value-free item summaries.
    let logins = AgentResponse {
        v: 1,
        id: "a-2".to_owned(),
        code: DecisionCode::Ok,
        request_id: None,
        message: None,
        payload: Some(AgentResponsePayload::OriginLogins {
            origin: "https://example.com".to_owned(),
            items: vec![OriginItemSummary {
                item_id: "bw-uuid".to_owned(),
                name: "Example".to_owned(),
                origin: "https://example.com".to_owned(),
                fields: vec!["username".to_owned(), "password".to_owned()],
                has_passkey: false,
                requires_approval: true,
                match_kind: Some("exact".to_owned()),
                saved_host: Some("example.com".to_owned()),
                source: Some("static".to_owned()),
                revision_date: None,
                passkey_credential_ids: Vec::new(),
                vault_id: None,
                passkeys: Vec::new(),
            }],
        }),
    };
    assert_wire_eq(
        &logins,
        r#"{"v":1,"id":"a-2","code":"ok","payload":{"kind":"origin_logins","origin":"https://example.com","items":[{"item_id":"bw-uuid","name":"Example","origin":"https://example.com","fields":["username","password"],"has_passkey":false,"requires_approval":true,"match_kind":"exact","saved_host":"example.com","source":"static"}]}}"#,
    )?;
    let line = encode_ndjson_line(&logins)?;
    assert_eq!(decode_ndjson_line::<AgentResponse>(&line)?, logins);
    Ok(())
}

#[test]
fn browser_capture_messages_roundtrip_and_redact() -> TestResult {
    // capture.check request and both response shapes.
    let check_json = r#"{"op":"capture.check","v":1,"id":"c-1","origin":"https://example.com","frame_origin":"https://example.com","session_id":"thread-1"}"#;
    let check: BrowserRequest = decode_ndjson_line(check_json)?;
    assert_eq!(
        check,
        BrowserRequest::CaptureCheck(CaptureCheckRequest {
            v: 1,
            id: "c-1".to_owned(),
            origin: "https://example.com".to_owned(),
            frame_origin: "https://example.com".to_owned(),
            session_id: "thread-1".to_owned(),
        })
    );
    assert_wire_eq(&check, check_json)?;

    let check_ok = CaptureCheckResponse::Ok(CaptureCheckSuccess {
        v: 1,
        id: "c-1".to_owned(),
        ok: true,
        max_bytes: 4096,
        min_bytes: 1,
        ttl_secs: 600,
        available_slots: 7,
    });
    let check_ok_json = r#"{"v":1,"id":"c-1","ok":true,"max_bytes":4096,"min_bytes":1,"ttl_secs":600,"available_slots":7}"#;
    assert_wire_eq(&check_ok, check_ok_json)?;
    assert_eq!(
        decode_ndjson_line::<CaptureCheckResponse>(check_ok_json)?,
        check_ok
    );

    let check_err_json = r#"{"v":1,"id":"c-1","ok":false,"code":"origin_mismatch","message":"frame origin differs from top-level origin"}"#;
    let check_err: CaptureCheckResponse = decode_ndjson_line(check_err_json)?;
    let CaptureCheckResponse::Err(FillFailureResponse { code, .. }) = &check_err else {
        return Err("expected capture.check failure".into());
    };
    assert_eq!(*code, FillFailureCode::OriginMismatch);
    assert_wire_eq(&check_err, check_err_json)?;

    // capture.submit request: label is optional, value never appears in Debug.
    let secret_json = r#"{"op":"capture.submit","v":1,"id":"c-2","origin":"https://example.com","frame_origin":"https://example.com","session_id":"thread-1","tab_id":"tab-9","value":"hunter2-capture"}"#;
    let secret: BrowserRequest = decode_ndjson_line(secret_json)?;
    let BrowserRequest::CaptureSecret(secret_req) = &secret else {
        return Err("expected capture.submit".into());
    };
    assert_eq!(secret_req.label, None);
    assert_eq!(secret_req.value, "hunter2-capture");
    assert_wire_eq(&secret, secret_json)?;

    let labelled = BrowserRequest::CaptureSecret(CaptureSecretRequest {
        v: 1,
        id: "c-3".to_owned(),
        origin: "https://example.com".to_owned(),
        frame_origin: "https://example.com".to_owned(),
        session_id: "thread-1".to_owned(),
        tab_id: "tab-9".to_owned(),
        label: Some("api key".to_owned()),
        value: "hunter2-capture".to_owned(),
    });
    let line = encode_ndjson_line(&labelled)?;
    assert!(line.contains(r#""label":"api key""#));
    assert_eq!(decode_ndjson_line::<BrowserRequest>(&line)?, labelled);

    for debug in [format!("{secret_req:?}"), format!("{labelled:?}")] {
        assert!(!debug.contains("hunter2-capture"), "value leaked: {debug}");
        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("tab-9"));
    }

    // capture.submit responses carry metadata only.
    let secret_ok = CaptureSecretResponse::Ok(CaptureSecretSuccess {
        v: 1,
        id: "c-2".to_owned(),
        ok: true,
        capture_id: "cap-1".to_owned(),
        origin: "https://example.com".to_owned(),
        byte_len: 15,
        expires_at: 1_800_000_600,
    });
    let secret_ok_json = r#"{"v":1,"id":"c-2","ok":true,"capture_id":"cap-1","origin":"https://example.com","byte_len":15,"expires_at":1800000600}"#;
    assert_wire_eq(&secret_ok, secret_ok_json)?;
    assert_eq!(
        decode_ndjson_line::<CaptureSecretResponse>(secret_ok_json)?,
        secret_ok
    );

    let secret_err_json =
        r#"{"v":1,"id":"c-2","ok":false,"code":"forbidden","message":"capture slots exhausted"}"#;
    let secret_err: CaptureSecretResponse = decode_ndjson_line(secret_err_json)?;
    assert!(matches!(
        &secret_err,
        CaptureSecretResponse::Err(FillFailureResponse {
            code: FillFailureCode::Forbidden,
            ..
        })
    ));
    assert_wire_eq(&secret_err, secret_err_json)?;
    Ok(())
}

#[test]
fn run_opened_exec_env_stdin_secret_is_optional_and_redacted() -> TestResult {
    let response = |exec_env| AgentResponse {
        v: 1,
        id: "a-1".to_owned(),
        code: DecisionCode::Ok,
        request_id: None,
        message: None,
        payload: Some(AgentResponsePayload::RunOpened(RunOpenedPayload {
            run_id: "run-1".to_owned(),
            mode: HttpRunMode::BaseUrl,
            env: BTreeMap::new(),
            proxy_url: None,
            ca_cert_pem: None,
            exec_env: Some(exec_env),
            lease_ids: Vec::new(),
        })),
    };

    // An exec_env without stdin_secret parses and re-encodes identically.
    let env_only_json = r#"{"v":1,"id":"a-1","code":"ok","payload":{"kind":"run_opened","run_id":"run-1","mode":"base_url","env":{},"exec_env":{"env":{"TOKEN":"tok-env"},"scrub_values":["tok-env"]}}}"#;
    let env_only: AgentResponse = decode_ndjson_line(env_only_json)?;
    let Some(AgentResponsePayload::RunOpened(opened)) = &env_only.payload else {
        return Err("expected run_opened payload".into());
    };
    let env = opened.exec_env.as_ref().ok_or("expected exec_env")?;
    assert_eq!(env.stdin_secret, None);
    assert!(format!("{env:?}").contains("has_stdin_secret: false"));
    assert!(!format!("{env_only:?}").contains("tok-env"));
    assert_wire_eq(&env_only, env_only_json)?;

    let with_stdin = RedactedExecEnv {
        env: BTreeMap::new(),
        scrub_values: vec!["stdin-capture-value".to_owned()],
        stdin_secret: Some("stdin-capture-value".to_owned()),
    };
    let debug = format!("{with_stdin:?}");
    assert!(
        !debug.contains("stdin-capture-value"),
        "value leaked: {debug}"
    );
    assert!(debug.contains("has_stdin_secret: true"));

    let resp = response(with_stdin);
    assert!(!format!("{resp:?}").contains("stdin-capture-value"));
    assert_wire_eq(
        &resp,
        r#"{"v":1,"id":"a-1","code":"ok","payload":{"kind":"run_opened","run_id":"run-1","mode":"base_url","env":{},"exec_env":{"env":{},"scrub_values":["stdin-capture-value"],"stdin_secret":"stdin-capture-value"}}}"#,
    )?;
    let line = encode_ndjson_line(&resp)?;
    assert_eq!(decode_ndjson_line::<AgentResponse>(&line)?, resp);

    // The retired standalone `exec_env` response payload no longer decodes.
    assert!(
        decode_ndjson_line::<AgentResponse>(
            r#"{"v":1,"id":"a-1","code":"ok","payload":{"kind":"exec_env","env":{"TOKEN":"tok-env"},"scrub_values":["tok-env"]}}"#,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn agent_capture_ops_roundtrip() -> TestResult {
    let envelope = |id: &str, request| AgentEnvelope {
        v: 1,
        id: id.to_owned(),
        session_id: "thread-1".to_owned(),
        request,
    };
    let cases = [
        (
            envelope("a-1", AgentRequest::CaptureList),
            r#"{"v":1,"id":"a-1","session_id":"thread-1","op":"capture_list"}"#,
        ),
        (
            envelope(
                "a-2",
                AgentRequest::CaptureDrop {
                    capture_id: "cap-1".to_owned(),
                },
            ),
            r#"{"v":1,"id":"a-2","session_id":"thread-1","op":"capture_drop","capture_id":"cap-1"}"#,
        ),
        (
            envelope(
                "a-3",
                RunOpenDelivery {
                    capture_id: Some("cap-1".to_owned()),
                    command: vec!["gh".to_owned(), "auth".to_owned()],
                    ..RunOpenDelivery::default()
                }
                .into_request(),
            ),
            r#"{"v":1,"id":"a-3","session_id":"thread-1","op":"run_open","cap_ids":[],"mode":"auto","capture_id":"cap-1","command":["gh","auth"]}"#,
        ),
        (
            envelope(
                "a-4",
                RunOpenDelivery {
                    capture_id: Some("cap-1".to_owned()),
                    env_var: Some("GH_TOKEN".to_owned()),
                    stdin: true,
                    command: vec!["gh".to_owned()],
                    lease_token: Some("lt-1".to_owned()),
                    wait_timeout_secs: Some(60),
                    ..RunOpenDelivery::default()
                }
                .into_request(),
            ),
            r#"{"v":1,"id":"a-4","session_id":"thread-1","op":"run_open","cap_ids":[],"mode":"auto","lease_token":"lt-1","wait_timeout_secs":60,"capture_id":"cap-1","env_var":"GH_TOKEN","stdin":true,"command":["gh"]}"#,
        ),
        (
            envelope(
                "a-5",
                AgentRequest::CaptureSave {
                    capture_id: "cap-1".to_owned(),
                    name: "github-token".to_owned(),
                    field_name: None,
                    drop_after: false,
                    lease_token: None,
                    wait_timeout_secs: None,
                },
            ),
            r#"{"v":1,"id":"a-5","session_id":"thread-1","op":"capture_save","capture_id":"cap-1","name":"github-token","drop_after":false}"#,
        ),
        (
            envelope(
                "a-6",
                AgentRequest::CaptureSave {
                    capture_id: "cap-1".to_owned(),
                    name: "github-token".to_owned(),
                    field_name: Some("token".to_owned()),
                    drop_after: true,
                    lease_token: Some("lt-1".to_owned()),
                    wait_timeout_secs: Some(30),
                },
            ),
            r#"{"v":1,"id":"a-6","session_id":"thread-1","op":"capture_save","capture_id":"cap-1","name":"github-token","field_name":"token","drop_after":true,"lease_token":"lt-1","wait_timeout_secs":30}"#,
        ),
    ];
    for (req, wire) in &cases {
        assert_wire_eq(req, wire)?;
        assert_eq!(&decode_ndjson_line::<AgentEnvelope>(wire)?, req);
    }

    // Minimal wire forms default the bool flags.
    let minimal_exec = r#"{"v":1,"id":"a-7","session_id":"thread-1","op":"run_open","cap_ids":[],"capture_id":"cap-1","command":["env"]}"#;
    let parsed: AgentEnvelope = decode_ndjson_line(minimal_exec)?;
    assert_eq!(
        parsed.request,
        RunOpenDelivery {
            capture_id: Some("cap-1".to_owned()),
            command: vec!["env".to_owned()],
            ..RunOpenDelivery::default()
        }
        .into_request()
    );
    assert_agent_line_rejected(
        r#"{"v":1,"id":"a-7","session_id":"thread-1","op":"capture_exec_env","capture_id":"cap-1","command":["env"]}"#,
    );
    let minimal_save = r#"{"v":1,"id":"a-8","session_id":"thread-1","op":"capture_save","capture_id":"cap-1","name":"n"}"#;
    let parsed: AgentEnvelope = decode_ndjson_line(minimal_save)?;
    assert!(matches!(
        parsed.request,
        AgentRequest::CaptureSave {
            drop_after: false,
            field_name: None,
            ..
        }
    ));

    let response = |payload| AgentResponse {
        v: 1,
        id: "a-9".to_owned(),
        code: DecisionCode::Ok,
        request_id: None,
        message: None,
        payload: Some(payload),
    };
    let payload_cases = [
        (
            response(AgentResponsePayload::Captures {
                captures: vec![
                    CaptureSummary {
                        capture_id: "cap-1".to_owned(),
                        origin: "https://example.com".to_owned(),
                        label: Some("api key".to_owned()),
                        byte_len: 40,
                        expires_at: 1_800_000_600,
                        remaining_ttl_secs: 540,
                        remaining_uses: 3,
                    },
                    CaptureSummary {
                        capture_id: "cap-2".to_owned(),
                        origin: "https://example.org".to_owned(),
                        label: None,
                        byte_len: 8,
                        expires_at: 1_800_000_900,
                        remaining_ttl_secs: 840,
                        remaining_uses: 1,
                    },
                ],
            }),
            r#"{"v":1,"id":"a-9","code":"ok","payload":{"kind":"captures","captures":[{"capture_id":"cap-1","origin":"https://example.com","label":"api key","byte_len":40,"expires_at":1800000600,"remaining_ttl_secs":540,"remaining_uses":3},{"capture_id":"cap-2","origin":"https://example.org","byte_len":8,"expires_at":1800000900,"remaining_ttl_secs":840,"remaining_uses":1}]}}"#,
        ),
        (
            response(AgentResponsePayload::CaptureDropped {
                capture_id: "cap-1".to_owned(),
                dropped: true,
            }),
            r#"{"v":1,"id":"a-9","code":"ok","payload":{"kind":"capture_dropped","capture_id":"cap-1","dropped":true}}"#,
        ),
        (
            response(AgentResponsePayload::CaptureSaved {
                item: VaultItemSummary {
                    id: "bw-uuid".to_owned(),
                    name: "github-token".to_owned(),
                    kind: VaultItemKind::Secret,
                    uris: vec!["https://example.com".to_owned()],
                    field_names: vec!["token".to_owned()],
                    browser_fillable: false,
                },
                field_name: "token".to_owned(),
                backend: "bitwarden".to_owned(),
                dropped: true,
            }),
            r#"{"v":1,"id":"a-9","code":"ok","payload":{"kind":"capture_saved","item":{"id":"bw-uuid","name":"github-token","kind":"secret","uris":["https://example.com"],"field_names":["token"],"browser_fillable":false},"field_name":"token","backend":"bitwarden","dropped":true}}"#,
        ),
    ];
    for (resp, wire) in &payload_cases {
        assert_wire_eq(resp, wire)?;
        assert_eq!(&decode_ndjson_line::<AgentResponse>(wire)?, resp);
    }
    Ok(())
}

#[test]
fn agent_generate_ops_roundtrip() -> TestResult {
    let envelope = |id: &str, request| AgentEnvelope {
        v: 1,
        id: id.to_owned(),
        session_id: "thread-1".to_owned(),
        request,
    };
    let cases = [
        (
            envelope(
                "g-1",
                AgentRequest::GenerateLogin {
                    origin: "https://example.com".to_owned(),
                    name: "example".to_owned(),
                    username: None,
                    email: None,
                    login_with: LoginIdentifierSlot::Username,
                    password: None,
                    capture: false,
                    resume: None,
                    wait_timeout_secs: None,
                    lease_token: None,
                },
            ),
            r#"{"v":1,"id":"g-1","session_id":"thread-1","op":"generate_login","origin":"https://example.com","name":"example","login_with":"username","capture":false}"#,
        ),
        (
            envelope(
                "g-2",
                AgentRequest::GenerateLogin {
                    origin: "https://example.com".to_owned(),
                    name: "example".to_owned(),
                    username: Some(UsernameSpec::Words {
                        words: Some(2),
                        digits: Some(3),
                        separator: Some("-".to_owned()),
                        max_len: Some(24),
                    }),
                    email: Some(EmailSpec::Provider {
                        provider: Some("addy".to_owned()),
                    }),
                    login_with: LoginIdentifierSlot::Email,
                    password: Some(PasswordSpec::Random(RandomPasswordSpec {
                        length: Some(24),
                        symbols: Some(true),
                        symbol_set: Some("!@#".to_owned()),
                        exclude: Some("0O".to_owned()),
                        avoid_ambiguous: Some(true),
                        min_digits: Some(2),
                        min_symbols: Some(1),
                        ..RandomPasswordSpec::default()
                    })),
                    capture: true,
                    resume: Some("gen-1".to_owned()),
                    wait_timeout_secs: Some(60),
                    lease_token: Some("lt-1".to_owned()),
                },
            ),
            r#"{"v":1,"id":"g-2","session_id":"thread-1","op":"generate_login","origin":"https://example.com","name":"example","username":{"mode":"words","words":2,"digits":3,"separator":"-","max_len":24},"email":{"mode":"provider","provider":"addy"},"login_with":"email","password":{"mode":"random","length":24,"symbols":true,"symbol_set":"!@#","exclude":"0O","avoid_ambiguous":true,"min_digits":2,"min_symbols":1},"capture":true,"resume":"gen-1","wait_timeout_secs":60,"lease_token":"lt-1"}"#,
        ),
        (
            envelope(
                "g-3",
                AgentRequest::GenerateLogin {
                    origin: "https://example.com".to_owned(),
                    name: "example".to_owned(),
                    username: Some(UsernameSpec::Literal {
                        value: "otter".to_owned(),
                    }),
                    email: Some(EmailSpec::Literal {
                        value: "otter@example.net".to_owned(),
                    }),
                    login_with: LoginIdentifierSlot::Username,
                    password: Some(PasswordSpec::Passphrase(PassphraseSpec {
                        words: Some(6),
                        separator: Some(".".to_owned()),
                        capitalize: Some(PassphraseCapitalize::None),
                        include_number: Some(true),
                    })),
                    capture: false,
                    resume: None,
                    wait_timeout_secs: None,
                    lease_token: None,
                },
            ),
            r#"{"v":1,"id":"g-3","session_id":"thread-1","op":"generate_login","origin":"https://example.com","name":"example","username":{"mode":"literal","value":"otter"},"email":{"mode":"literal","value":"otter@example.net"},"login_with":"username","password":{"mode":"passphrase","words":6,"separator":".","capitalize":"none","include_number":true},"capture":false}"#,
        ),
        (
            envelope(
                "g-4",
                AgentRequest::GenerateLogin {
                    origin: "https://example.com".to_owned(),
                    name: "example".to_owned(),
                    username: Some(UsernameSpec::Handle { length: None }),
                    email: None,
                    login_with: LoginIdentifierSlot::Username,
                    password: Some(PasswordSpec::Preset {
                        preset: PasswordPreset::Legacy16,
                    }),
                    capture: false,
                    resume: None,
                    wait_timeout_secs: None,
                    lease_token: None,
                },
            ),
            r#"{"v":1,"id":"g-4","session_id":"thread-1","op":"generate_login","origin":"https://example.com","name":"example","username":{"mode":"handle"},"login_with":"username","password":{"mode":"preset","preset":"legacy16"},"capture":false}"#,
        ),
        (
            envelope(
                "g-5",
                AgentRequest::GenerateSecret {
                    label: None,
                    origin: None,
                    spec: None,
                    wait_timeout_secs: None,
                    lease_token: None,
                },
            ),
            r#"{"v":1,"id":"g-5","session_id":"thread-1","op":"generate_secret"}"#,
        ),
        (
            envelope(
                "g-6",
                AgentRequest::GenerateSecret {
                    label: Some("webhook secret".to_owned()),
                    origin: Some("https://api.example.com".to_owned()),
                    spec: Some(SecretSpec::Bytes {
                        bytes: Some(32),
                        encoding: ByteEncoding::Base64url,
                    }),
                    wait_timeout_secs: Some(30),
                    lease_token: Some("lt-2".to_owned()),
                },
            ),
            r#"{"v":1,"id":"g-6","session_id":"thread-1","op":"generate_secret","label":"webhook secret","origin":"https://api.example.com","spec":{"mode":"bytes","bytes":32,"encoding":"base64url"},"wait_timeout_secs":30,"lease_token":"lt-2"}"#,
        ),
        (
            envelope(
                "g-7",
                AgentRequest::GenerateSecret {
                    label: None,
                    origin: None,
                    spec: Some(SecretSpec::Bytes {
                        bytes: None,
                        encoding: ByteEncoding::Hex,
                    }),
                    wait_timeout_secs: None,
                    lease_token: None,
                },
            ),
            r#"{"v":1,"id":"g-7","session_id":"thread-1","op":"generate_secret","spec":{"mode":"bytes","encoding":"hex"}}"#,
        ),
        (
            envelope(
                "g-8",
                AgentRequest::GenerateSecret {
                    label: None,
                    origin: None,
                    spec: Some(SecretSpec::Preset {
                        preset: SecretPreset::Token,
                    }),
                    wait_timeout_secs: None,
                    lease_token: None,
                },
            ),
            r#"{"v":1,"id":"g-8","session_id":"thread-1","op":"generate_secret","spec":{"mode":"preset","preset":"token"}}"#,
        ),
        (
            envelope(
                "g-9",
                AgentRequest::GenerateSecret {
                    label: None,
                    origin: None,
                    spec: Some(SecretSpec::Random(RandomPasswordSpec::default())),
                    wait_timeout_secs: None,
                    lease_token: None,
                },
            ),
            r#"{"v":1,"id":"g-9","session_id":"thread-1","op":"generate_secret","spec":{"mode":"random"}}"#,
        ),
        (
            envelope(
                "g-10",
                AgentRequest::GenerateSecret {
                    label: None,
                    origin: None,
                    spec: Some(SecretSpec::Passphrase(PassphraseSpec::default())),
                    wait_timeout_secs: None,
                    lease_token: None,
                },
            ),
            r#"{"v":1,"id":"g-10","session_id":"thread-1","op":"generate_secret","spec":{"mode":"passphrase"}}"#,
        ),
        (
            envelope(
                "g-11",
                AgentRequest::GenerateAlias {
                    provider: None,
                    origin: None,
                    name: None,
                    wait_timeout_secs: None,
                    lease_token: None,
                },
            ),
            r#"{"v":1,"id":"g-11","session_id":"thread-1","op":"generate_alias"}"#,
        ),
        (
            envelope(
                "g-12",
                AgentRequest::GenerateAlias {
                    provider: Some("simplelogin".to_owned()),
                    origin: Some("https://example.com".to_owned()),
                    name: Some("example".to_owned()),
                    wait_timeout_secs: Some(45),
                    lease_token: Some("lt-3".to_owned()),
                },
            ),
            r#"{"v":1,"id":"g-12","session_id":"thread-1","op":"generate_alias","provider":"simplelogin","origin":"https://example.com","name":"example","wait_timeout_secs":45,"lease_token":"lt-3"}"#,
        ),
        (
            envelope("g-13", AgentRequest::ListGenerateProviders),
            r#"{"v":1,"id":"g-13","session_id":"thread-1","op":"list_generate_providers"}"#,
        ),
    ];
    for (req, wire) in &cases {
        assert_wire_eq(req, wire)?;
        assert_eq!(&decode_ndjson_line::<AgentEnvelope>(wire)?, req);
        // The envelope owns the session id; it appears exactly once on the wire.
        assert_eq!(
            encode_ndjson_line(req)?.matches("\"session_id\"").count(),
            1
        );
    }

    // Minimal generate_login defaults the identifier slot and capture flag.
    let minimal = r#"{"v":1,"id":"g-14","session_id":"thread-1","op":"generate_login","origin":"https://example.com","name":"n"}"#;
    let parsed: AgentEnvelope = decode_ndjson_line(minimal)?;
    assert!(matches!(
        parsed.request,
        AgentRequest::GenerateLogin {
            login_with: LoginIdentifierSlot::Username,
            capture: false,
            password: None,
            ..
        }
    ));
    assert_eq!(PassphraseCapitalize::default(), PassphraseCapitalize::Title);

    let response = |payload| AgentResponse {
        v: 1,
        id: "g-15".to_owned(),
        code: DecisionCode::Ok,
        request_id: None,
        message: None,
        payload: Some(payload),
    };
    let capture = CaptureSummary {
        capture_id: "cap-1".to_owned(),
        origin: "https://example.com".to_owned(),
        label: Some("password".to_owned()),
        byte_len: 24,
        expires_at: 1_800_000_600,
        remaining_ttl_secs: 600,
        remaining_uses: 5,
    };
    let capture_wire = r#"{"capture_id":"cap-1","origin":"https://example.com","label":"password","byte_len":24,"expires_at":1800000600,"remaining_ttl_secs":600,"remaining_uses":5}"#;
    let item = VaultItemSummary {
        id: "bw-uuid".to_owned(),
        name: "example".to_owned(),
        kind: VaultItemKind::Login,
        uris: vec!["https://example.com".to_owned()],
        field_names: vec!["email".to_owned()],
        browser_fillable: true,
    };
    let item_wire = r#"{"id":"bw-uuid","name":"example","kind":"login","uris":["https://example.com"],"field_names":["email"],"browser_fillable":true}"#;
    let payload_cases = [
        (
            response(AgentResponsePayload::LoginGenerated {
                item: item.clone(),
                origin: "https://example.com".to_owned(),
                username: "quiet-otter-42".to_owned(),
                email: None,
                fill_fields: vec!["username".to_owned(), "password".to_owned()],
                backend: "bitwarden".to_owned(),
                browser_fill_enabled: true,
                password_mode: "random".to_owned(),
                password_bits: 128,
                generation_id: "gen-1".to_owned(),
                capture: None,
                resumed: false,
            }),
            format!(
                r#"{{"v":1,"id":"g-15","code":"ok","payload":{{"kind":"login_generated","item":{item_wire},"origin":"https://example.com","username":"quiet-otter-42","fill_fields":["username","password"],"backend":"bitwarden","browser_fill_enabled":true,"password_mode":"random","password_bits":128,"generation_id":"gen-1","resumed":false}}}}"#
            ),
        ),
        (
            response(AgentResponsePayload::LoginGenerated {
                item,
                origin: "https://example.com".to_owned(),
                username: "quiet-otter-42".to_owned(),
                email: Some("otter@alias.example.net".to_owned()),
                fill_fields: vec!["email".to_owned(), "password".to_owned()],
                backend: "local".to_owned(),
                browser_fill_enabled: false,
                password_mode: "passphrase".to_owned(),
                password_bits: 77,
                generation_id: "gen-2".to_owned(),
                capture: Some(capture.clone()),
                resumed: true,
            }),
            format!(
                r#"{{"v":1,"id":"g-15","code":"ok","payload":{{"kind":"login_generated","item":{item_wire},"origin":"https://example.com","username":"quiet-otter-42","email":"otter@alias.example.net","fill_fields":["email","password"],"backend":"local","browser_fill_enabled":false,"password_mode":"passphrase","password_bits":77,"generation_id":"gen-2","capture":{capture_wire},"resumed":true}}}}"#
            ),
        ),
        (
            response(AgentResponsePayload::SecretGenerated {
                capture,
                mode: "bytes".to_owned(),
                entropy_bits: 256,
            }),
            format!(
                r#"{{"v":1,"id":"g-15","code":"ok","payload":{{"kind":"secret_generated","capture":{capture_wire},"mode":"bytes","entropy_bits":256}}}}"#
            ),
        ),
        (
            response(AgentResponsePayload::AliasGenerated {
                address: "otter@alias.example.net".to_owned(),
                provider: "addy".to_owned(),
                external: true,
            }),
            r#"{"v":1,"id":"g-15","code":"ok","payload":{"kind":"alias_generated","address":"otter@alias.example.net","provider":"addy","external":true}}"#.to_owned(),
        ),
        (
            response(AgentResponsePayload::GenerateProviders {
                providers: vec![
                    AliasProviderSummary {
                        id: "addy".to_owned(),
                        kind: "addy".to_owned(),
                        external: true,
                        default: true,
                        approval_tier: ApprovalTier::Auto,
                        allowed_domains: vec!["alias.example.net".to_owned()],
                        ready: true,
                        status_detail: None,
                    },
                    AliasProviderSummary {
                        id: "sl".to_owned(),
                        kind: "simplelogin".to_owned(),
                        external: true,
                        default: false,
                        approval_tier: ApprovalTier::SignedApproval,
                        allowed_domains: Vec::new(),
                        ready: false,
                        status_detail: Some("missing_vault_secret".to_owned()),
                    },
                ],
                min_password_bits: 80,
                min_password_length: 12,
                min_passphrase_words: 5,
                min_secret_bytes: 16,
                presets: vec!["default".to_owned(), "token".to_owned()],
            }),
            r#"{"v":1,"id":"g-15","code":"ok","payload":{"kind":"generate_providers","providers":[{"id":"addy","kind":"addy","external":true,"default":true,"approval_tier":"auto","allowed_domains":["alias.example.net"],"ready":true},{"id":"sl","kind":"simplelogin","external":true,"default":false,"approval_tier":"signed_approval","allowed_domains":[],"ready":false,"status_detail":"missing_vault_secret"}],"min_password_bits":80,"min_password_length":12,"min_passphrase_words":5,"min_secret_bytes":16,"presets":["default","token"]}}"#.to_owned(),
        ),
    ];
    for (resp, wire) in &payload_cases {
        assert_wire_eq(resp, wire)?;
        assert_eq!(&decode_ndjson_line::<AgentResponse>(wire)?, resp);
    }
    Ok(())
}

#[test]
fn generate_specs_reject_unknown_and_misspelled_fields() -> TestResult {
    let prefix = r#"{"v":1,"id":"g-1","session_id":"thread-1","op":"generate_login","origin":"https://example.com","name":"n","#;
    let rejected = [
        // Typo inside a newtype-tagged variant's struct.
        r#""password":{"mode":"random","lenght":30}}"#,
        r#""password":{"mode":"passphrase","word":6}}"#,
        // Unknown field on struct variants.
        r#""password":{"mode":"preset","preset":"strong","length":30}}"#,
        r#""username":{"mode":"literal","value":"otter","extra":1}}"#,
        r#""username":{"mode":"words","maxlen":10}}"#,
        r#""username":{"mode":"handle","len":8}}"#,
        r#""email":{"mode":"provider","provder":"addy"}}"#,
        r#""email":{"mode":"literal","value":"a@b.c","domain":"b.c"}}"#,
        // Unknown modes and enum values.
        r#""password":{"mode":"bytes","encoding":"hex"}}"#,
        r#""password":{"mode":"preset","preset":"token"}}"#,
        r#""password":{"mode":"passphrase","capitalize":"upper"}}"#,
        r#""login_with":"phone"}"#,
        // Missing mode tag.
        r#""password":{"length":30}}"#,
    ];
    for tail in rejected {
        let line = format!("{prefix}{tail}");
        assert!(
            decode_ndjson_line::<AgentEnvelope>(&line).is_err(),
            "accepted: {line}"
        );
    }

    let secret_prefix =
        r#"{"v":1,"id":"g-2","session_id":"thread-1","op":"generate_secret","spec":"#;
    for spec in [
        r#"{"mode":"bytes","bytes":32,"encoding":"hex","url_safe":true}}"#,
        r#"{"mode":"bytes","bytes":32}}"#,
        r#"{"mode":"bytes","encoding":"base32"}}"#,
        r#"{"mode":"random","min_symbol":1}}"#,
        r#"{"mode":"preset","preset":"token","bytes":32}}"#,
    ] {
        let line = format!("{secret_prefix}{spec}");
        assert!(
            decode_ndjson_line::<AgentEnvelope>(&line).is_err(),
            "accepted: {line}"
        );
    }

    // The same specs without the typos are accepted.
    let ok = format!(r#"{prefix}"password":{{"mode":"random","length":30}}}}"#);
    let parsed: AgentEnvelope = decode_ndjson_line(&ok)?;
    assert!(matches!(
        parsed.request,
        AgentRequest::GenerateLogin {
            password: Some(PasswordSpec::Random(RandomPasswordSpec {
                length: Some(30),
                ..
            })),
            ..
        }
    ));

    // Provider summaries never serialize an absent status detail.
    let summary: AliasProviderSummary = serde_json::from_str(
        r#"{"id":"a","kind":"addy","external":true,"default":false,"approval_tier":"deny","ready":true}"#,
    )?;
    assert!(summary.allowed_domains.is_empty());
    assert!(!serde_json::to_string(&summary)?.contains("status_detail"));
    Ok(())
}

#[test]
fn run_open_exec_stdin_flag_is_optional_on_the_wire() -> TestResult {
    // A run_open without "stdin" decodes as stdin=false and re-encodes without the key.
    let env_json = r#"{"v":1,"id":"a-1","session_id":"thread-1","op":"run_open","cap_ids":["github.token"],"mode":"auto","lease_token":"lt-1","command":["gh","api","user"]}"#;
    let env_req: AgentEnvelope = decode_ndjson_line(env_json)?;
    assert_eq!(
        env_req.request,
        RunOpenDelivery {
            cap_ids: vec![CapId::new("github.token")?],
            command: vec!["gh".to_owned(), "api".to_owned(), "user".to_owned()],
            lease_token: Some("lt-1".to_owned()),
            ..RunOpenDelivery::default()
        }
        .into_request()
    );
    assert_wire_eq(&env_req, env_json)?;

    // An explicit "stdin":false is accepted and then omitted on re-encode.
    let explicit_false: AgentEnvelope = decode_ndjson_line(
        r#"{"v":1,"id":"a-1","session_id":"thread-1","op":"run_open","cap_ids":["github.token"],"mode":"auto","lease_token":"lt-1","stdin":false,"command":["gh","api","user"]}"#,
    )?;
    assert_eq!(explicit_false, env_req);

    // stdin=true is carried on the wire and round-trips.
    let with_stdin = AgentEnvelope {
        request: RunOpenDelivery {
            cap_ids: vec![CapId::new("github.token")?],
            command: vec!["gh".to_owned(), "auth".to_owned(), "login".to_owned()],
            stdin: true,
            ..RunOpenDelivery::default()
        }
        .into_request(),
        ..env_req
    };
    assert_wire_eq(
        &with_stdin,
        r#"{"v":1,"id":"a-1","session_id":"thread-1","op":"run_open","cap_ids":["github.token"],"mode":"auto","stdin":true,"command":["gh","auth","login"]}"#,
    )?;
    let line = encode_ndjson_line(&with_stdin)?;
    assert_eq!(decode_ndjson_line::<AgentEnvelope>(&line)?, with_stdin);

    // The retired `exec_env` op no longer decodes, with or without stdin.
    assert_agent_line_rejected(
        r#"{"v":1,"id":"a-1","session_id":"thread-1","op":"exec_env","cap_ids":["github.token"],"command":["gh","api","user"],"lease_token":"lt-1"}"#,
    );
    assert_agent_line_rejected(
        r#"{"v":1,"id":"a-1","session_id":"thread-1","op":"exec_env","cap_ids":["github.token"],"command":["gh","auth","login"],"stdin":true}"#,
    );
    Ok(())
}

#[test]
fn agent_vault_exec_and_list_ops_roundtrip() -> TestResult {
    let envelope = |id: &str, request| AgentEnvelope {
        v: 1,
        id: id.to_owned(),
        session_id: "thread-1".to_owned(),
        request,
    };
    let cases = [
        (
            envelope(
                "a-1",
                RunOpenDelivery {
                    item_id: Some("item-gh".to_owned()),
                    env_var: Some("GH_TOKEN".to_owned()),
                    command: vec!["gh".to_owned(), "api".to_owned()],
                    ..RunOpenDelivery::default()
                }
                .into_request(),
            ),
            r#"{"v":1,"id":"a-1","session_id":"thread-1","op":"run_open","cap_ids":[],"mode":"auto","item_id":"item-gh","env_var":"GH_TOKEN","command":["gh","api"]}"#,
        ),
        (
            envelope(
                "a-1b",
                RunOpenDelivery {
                    item_id: Some("item-gh".to_owned()),
                    env_var: Some("GH_TOKEN".to_owned()),
                    command: vec!["gh".to_owned(), "api".to_owned()],
                    vault_id: Some("work".to_owned()),
                    ..RunOpenDelivery::default()
                }
                .into_request(),
            ),
            r#"{"v":1,"id":"a-1b","session_id":"thread-1","op":"run_open","cap_ids":[],"mode":"auto","item_id":"item-gh","env_var":"GH_TOKEN","command":["gh","api"],"vault_id":"work"}"#,
        ),
        (
            envelope(
                "a-2",
                RunOpenDelivery {
                    item_id: Some("item-db".to_owned()),
                    field: Some("field:api_key".to_owned()),
                    stdin: true,
                    command: vec!["psql".to_owned()],
                    wait_timeout_secs: Some(90),
                    lease_token: Some("lt-9".to_owned()),
                    ..RunOpenDelivery::default()
                }
                .into_request(),
            ),
            r#"{"v":1,"id":"a-2","session_id":"thread-1","op":"run_open","cap_ids":[],"mode":"auto","lease_token":"lt-9","wait_timeout_secs":90,"item_id":"item-db","field":"field:api_key","stdin":true,"command":["psql"]}"#,
        ),
        (
            envelope(
                "a-3",
                AgentRequest::ListVaultItems {
                    query: None,
                    refresh: false,
                },
            ),
            r#"{"v":1,"id":"a-3","session_id":"thread-1","op":"list_vault_items","refresh":false}"#,
        ),
        (
            envelope(
                "a-4",
                AgentRequest::ListVaultItems {
                    query: Some("github".to_owned()),
                    refresh: true,
                },
            ),
            r#"{"v":1,"id":"a-4","session_id":"thread-1","op":"list_vault_items","query":"github","refresh":true}"#,
        ),
    ];
    for (request, wire) in &cases {
        assert_wire_eq(request, wire)?;
        let line = encode_ndjson_line(request)?;
        assert_eq!(&decode_ndjson_line::<AgentEnvelope>(&line)?, request);
    }

    // Minimal requests default every optional field; the session lives only on the envelope.
    let minimal_exec: AgentEnvelope = decode_ndjson_line(
        r#"{"v":1,"id":"a-5","session_id":"thread-1","op":"run_open","cap_ids":[],"item_id":"item-gh","command":["env"]}"#,
    )?;
    assert_eq!(minimal_exec.session_id, "thread-1");
    assert_eq!(
        minimal_exec.request,
        RunOpenDelivery {
            item_id: Some("item-gh".to_owned()),
            command: vec!["env".to_owned()],
            ..RunOpenDelivery::default()
        }
        .into_request()
    );
    let minimal_list: AgentEnvelope = decode_ndjson_line(
        r#"{"v":1,"id":"a-6","session_id":"thread-1","op":"list_vault_items"}"#,
    )?;
    assert_eq!(
        minimal_list.request,
        AgentRequest::ListVaultItems {
            query: None,
            refresh: false,
        }
    );

    // The retired `vault_exec_env` op no longer decodes.
    assert_agent_line_rejected(
        r#"{"v":1,"id":"a-5","session_id":"thread-1","op":"vault_exec_env","item_id":"item-gh","command":["env"]}"#,
    );
    assert_agent_line_rejected(
        r#"{"v":1,"id":"a-7","session_id":"thread-1","op":"vault_exec_env","command":["env"]}"#,
    );
    Ok(())
}

#[test]
fn vault_items_payload_roundtrips_value_free() -> TestResult {
    let response = AgentResponse {
        v: 1,
        id: "a-1".to_owned(),
        code: DecisionCode::Ok,
        request_id: None,
        message: None,
        payload: Some(AgentResponsePayload::VaultItems {
            items: vec![
                VaultItemListEntry {
                    item_id: "item-gh".to_owned(),
                    name: "GitHub".to_owned(),
                    kind: VaultItemKind::Login,
                    fields: vec![
                        "username".to_owned(),
                        "password".to_owned(),
                        "totp".to_owned(),
                        "field:recovery".to_owned(),
                    ],
                    hosts: vec!["github.com".to_owned()],
                    approval_tier: ApprovalTier::SignedApproval,
                    revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
                    vault_id: None,
                },
                VaultItemListEntry {
                    item_id: "item-note".to_owned(),
                    name: "Deploy key".to_owned(),
                    kind: VaultItemKind::SecureNote,
                    fields: Vec::new(),
                    hosts: Vec::new(),
                    approval_tier: ApprovalTier::Auto,
                    revision_date: None,
                    vault_id: None,
                },
            ],
        }),
    };
    assert_wire_eq(
        &response,
        r#"{"v":1,"id":"a-1","code":"ok","payload":{"kind":"vault_items","items":[{"item_id":"item-gh","name":"GitHub","kind":"login","fields":["username","password","totp","field:recovery"],"hosts":["github.com"],"approval_tier":"signed_approval","revision_date":"2026-12-01T00:00:00Z"},{"item_id":"item-note","name":"Deploy key","kind":"secure_note","approval_tier":"auto"}]}}"#,
    )?;
    let line = encode_ndjson_line(&response)?;
    assert_eq!(decode_ndjson_line::<AgentResponse>(&line)?, response);

    // Empty fields/hosts and absent revision_date decode to their defaults.
    let minimal: VaultItemListEntry = serde_json::from_str(
        r#"{"item_id":"i","name":"n","kind":"secure_note","approval_tier":"deny"}"#,
    )?;
    assert!(minimal.fields.is_empty() && minimal.hosts.is_empty());
    assert_eq!(minimal.revision_date, None);
    assert_eq!(minimal.vault_id, None);
    assert_eq!(minimal.approval_tier, ApprovalTier::Deny);

    // A vault-qualified entry round-trips its `vault_id`.
    let qualified = VaultItemListEntry {
        vault_id: Some("work".to_owned()),
        ..minimal
    };
    assert_wire_eq(
        &qualified,
        r#"{"item_id":"i","name":"n","kind":"secure_note","approval_tier":"deny","vault_id":"work"}"#,
    )?;
    let line = encode_ndjson_line(&qualified)?;
    assert_eq!(decode_ndjson_line::<VaultItemListEntry>(&line)?, qualified);

    // An unknown kind is rejected rather than silently mapped.
    assert!(
        serde_json::from_str::<VaultItemListEntry>(
            r#"{"item_id":"i","name":"n","kind":"card","approval_tier":"auto"}"#,
        )
        .is_err()
    );
    Ok(())
}
