use latch_protocol::approval::{
    ApprovalResponse, CapabilityApprovalPayload, CapabilityApprovalSpec, EnrolledKey, HostInfo,
    KeyFile, LATCH_CAPABILITY_CONTEXT, T3_ELEVATION_CONTEXT, WebauthnAssertion, WebauthnBinding,
    check_webauthn_with_context, comparison_code, key_id, load_keys_dir, parse_p256_spki,
    signed_message, verify_capability, verify_elevation,
};
use latch_protocol::b64;
use latch_protocol::betake::{
    BlindFillStatus, FillFailureCode, ResolveFillSuccess, ResolvedFillValues,
};
use latch_protocol::capability::{CapId, CapVerb};
use latch_protocol::rpc::{
    DecisionCode, decode_ndjson_line, encode_ndjson_line, format_latch_error,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::DecodePrivateKey as _;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureRoot {
    keys: FixtureKeys,
    payloads: Vec<FixturePayload>,
    verify: Vec<FixtureVerify>,
    comparison_codes: Vec<FixtureComparisonCode>,
    webauthn_verify: Vec<FixtureWebauthnVerify>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureKeys {
    enrolled: FixtureKey,
    other: FixtureKey,
    new_device: FixtureKey,
    webauthn_device: FixtureWebauthnKey,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureKey {
    key_id: String,
    spki_der: String,
    pkcs8_der: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureWebauthnKey {
    key_id: String,
    spki_der: String,
    webauthn: WebauthnBinding,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixturePayload {
    name: String,
    payload: String,
    signature: ApprovalResponse,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureVerify {
    name: String,
    now: i64,
    payload: String,
    enrolled_key_ids: Vec<String>,
    response: ApprovalResponse,
    expected: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureComparisonCode {
    spki_der: String,
    key_id: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureWebauthnVerify {
    name: String,
    now: i64,
    payload: String,
    enrolled_key_ids: Vec<String>,
    response: ApprovalResponse,
    expected: String,
    failure: Option<String>,
}

fn load_fixture() -> Result<FixtureRoot, Box<dyn std::error::Error>> {
    let raw = include_str!("fixtures/device-approval.json");
    Ok(serde_json::from_str(raw)?)
}

fn build_enrolled_map(
    fixture: &FixtureRoot,
) -> Result<HashMap<String, EnrolledKey>, Box<dyn std::error::Error>> {
    let mut map = HashMap::new();
    for k in [
        &fixture.keys.enrolled,
        &fixture.keys.other,
        &fixture.keys.new_device,
    ] {
        let spki = b64::decode(&k.spki_der).ok_or("invalid spki")?;
        assert_eq!(key_id(&spki), k.key_id);
        let vk = parse_p256_spki(&spki).ok_or("invalid p256 spki")?;
        let file = KeyFile {
            version: 1,
            key_id: k.key_id.clone(),
            alg: "es256".to_owned(),
            public_key: k.spki_der.clone(),
            label: "Fixture".to_owned(),
            security_level: "strongbox".to_owned(),
            enrolled_at: "2026-01-01T00:00:00Z".to_owned(),
            attestation_summary: None,
            webauthn: None,
            synced: false,
            aaguid: None,
        };
        map.insert(
            k.key_id.clone(),
            EnrolledKey {
                key_id: k.key_id.clone(),
                verifying_key: vk,
                file,
            },
        );
    }

    let wk = &fixture.keys.webauthn_device;
    let spki = b64::decode(&wk.spki_der).ok_or("invalid webauthn spki")?;
    assert_eq!(key_id(&spki), wk.key_id);
    let vk = parse_p256_spki(&spki).ok_or("invalid webauthn p256 spki")?;
    let file = KeyFile {
        version: 1,
        key_id: wk.key_id.clone(),
        alg: "webauthn-es256".to_owned(),
        public_key: wk.spki_der.clone(),
        label: "Chrome on Mac".to_owned(),
        security_level: "unattested".to_owned(),
        enrolled_at: "2026-01-01T00:00:00Z".to_owned(),
        attestation_summary: None,
        webauthn: Some(wk.webauthn.clone()),
        synced: false,
        aaguid: None,
    };
    map.insert(
        wk.key_id.clone(),
        EnrolledKey {
            key_id: wk.key_id.clone(),
            verifying_key: vk,
            file,
        },
    );
    Ok(map)
}

fn extract_expires_at(payload_bytes: &[u8]) -> Result<i64, Box<dyn std::error::Error>> {
    let val: serde_json::Value = serde_json::from_slice(payload_bytes)?;
    val.get("expiresAt")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| "missing expiresAt".into())
}

#[test]
fn comparison_codes_match_t3_elevation_vectors() -> TestResult {
    let fixture = load_fixture()?;
    for case in &fixture.comparison_codes {
        let spki = b64::decode(&case.spki_der).ok_or("bad spki")?;
        assert_eq!(key_id(&spki), case.key_id);
        assert_eq!(comparison_code(&spki), case.code);
    }
    Ok(())
}

#[test]
fn all_t3_elevation_payload_signatures_verify() -> TestResult {
    let fixture = load_fixture()?;
    let map = build_enrolled_map(&fixture)?;
    let enrolled = map
        .get(&fixture.keys.enrolled.key_id)
        .ok_or("missing enrolled")?
        .clone();
    for case in &fixture.payloads {
        let payload_bytes = b64::decode(&case.payload).ok_or("bad payload b64")?;
        let expires_at = extract_expires_at(&payload_bytes)?;
        let res = verify_elevation(
            &payload_bytes,
            expires_at,
            &case.signature,
            std::slice::from_ref(&enrolled),
            expires_at - 10,
            false,
        );
        assert_eq!(
            res.as_deref(),
            Ok(fixture.keys.enrolled.key_id.as_str()),
            "payload vector `{}` failed",
            case.name
        );
    }
    Ok(())
}

#[test]
fn all_t3_elevation_verify_vectors_match() -> TestResult {
    let fixture = load_fixture()?;
    let map = build_enrolled_map(&fixture)?;
    for case in &fixture.verify {
        let payload_bytes = b64::decode(&case.payload).ok_or("bad payload b64")?;
        let expires_at = extract_expires_at(&payload_bytes)?;
        let keys: Vec<EnrolledKey> = case
            .enrolled_key_ids
            .iter()
            .filter_map(|id| map.get(id).cloned())
            .collect();
        let res = verify_elevation(
            &payload_bytes,
            expires_at,
            &case.response,
            &keys,
            case.now,
            false,
        );
        let actual = match &res {
            Ok(_) => "ok",
            Err(e) => e.as_str(),
        };
        assert_eq!(
            actual, case.expected,
            "verify vector `{}` mismatch",
            case.name
        );
    }
    Ok(())
}

#[test]
fn all_t3_elevation_webauthn_vectors_match() -> TestResult {
    let fixture = load_fixture()?;
    let map = build_enrolled_map(&fixture)?;
    for case in &fixture.webauthn_verify {
        let payload_bytes = b64::decode(&case.payload).ok_or("bad payload b64")?;
        let expires_at = extract_expires_at(&payload_bytes)?;
        let keys: Vec<EnrolledKey> = case
            .enrolled_key_ids
            .iter()
            .filter_map(|id| map.get(id).cloned())
            .collect();

        let res = verify_elevation(
            &payload_bytes,
            expires_at,
            &case.response,
            &keys,
            case.now,
            false,
        );
        let actual = match &res {
            Ok(_) => "ok",
            Err(e) => e.as_str(),
        };
        assert_eq!(
            actual, case.expected,
            "webauthn vector `{}` mismatch",
            case.name
        );

        if let Some(expected_failure) = &case.failure
            && let Some(assertion) = &case.response.webauthn
            && let Some(key) = keys.first()
            && let Some(binding) = &key.file.webauthn
            && let Some(sig) = b64::decode(&case.response.signature)
        {
            let step = check_webauthn_with_context(
                T3_ELEVATION_CONTEXT,
                &key.verifying_key,
                binding,
                &payload_bytes,
                assertion,
                &sig,
                false,
            );
            let actual_failure = step.err().map(|e| e.as_str());
            assert_eq!(
                actual_failure,
                Some(expected_failure.as_str()),
                "webauthn failure step for `{}` mismatch",
                case.name
            );
            if expected_failure == "backup_eligible" {
                let allowed = verify_elevation(
                    &payload_bytes,
                    expires_at,
                    &case.response,
                    &keys,
                    case.now,
                    true,
                );
                assert!(
                    allowed.is_ok(),
                    "vector `{}` should pass when allow_synced_passkeys=true",
                    case.name
                );
            }
        }
    }
    Ok(())
}

#[test]
fn capability_approval_canonical_roundtrip_and_domain_separation() -> TestResult {
    let fixture = load_fixture()?;
    let map = build_enrolled_map(&fixture)?;
    let enrolled = map
        .get(&fixture.keys.enrolled.key_id)
        .ok_or("missing enrolled")?
        .clone();
    let pkcs8 = b64::decode(&fixture.keys.enrolled.pkcs8_der).ok_or("bad pkcs8")?;
    let signing_key = SigningKey::from_pkcs8_der(&pkcs8)?;

    let payload = CapabilityApprovalPayload {
        v: 1,
        kind: "capability".to_owned(),
        nonce: b64::encode(&[0x42u8; 32]),
        issued_at: 1_765_410_000,
        expires_at: 1_765_410_300,
        host: HostInfo {
            name: "macbook-pro".to_owned(),
            machine_id: b64::encode(&[0x11u8; 32]),
        },
        broker_key_id: fixture.keys.other.key_id.clone(),
        user: "kgriset".to_owned(),
        caller_uid: 502,
        session_id: "thread-abc".to_owned(),
        capability: CapabilityApprovalSpec {
            id: CapId::new("cloudflare.dns.write")?,
            verb: CapVerb::HttpProxy.as_str().to_owned(),
            target: "https://api.cloudflare.com/client/v4/zones/*/dns_records*".to_owned(),
            methods: vec!["POST".to_owned(), "PUT".to_owned(), "PATCH".to_owned()],
            lease_ttl_secs: 900,
            max_uses: 20,
        },
        key_ids: vec![enrolled.key_id.clone()],
    };

    let canonical = payload.to_canonical_bytes()?;
    let decoded = CapabilityApprovalPayload::from_canonical_bytes(&canonical)?;
    assert_eq!(decoded, payload);

    // Non-canonical whitespace must be rejected
    let pretty = serde_json::to_vec_pretty(&payload)?;
    assert!(CapabilityApprovalPayload::from_canonical_bytes(&pretty).is_err());

    // Sign with `latch-capability-v1\0`
    let cap_sig: DerSignature =
        signing_key.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &canonical));
    let cap_resp = ApprovalResponse {
        key_id: enrolled.key_id.clone(),
        alg: "es256-der".to_owned(),
        signature: b64::encode(cap_sig.as_bytes()),
        webauthn: None,
    };

    assert_eq!(
        verify_capability(
            &canonical,
            payload.expires_at,
            &cap_resp,
            std::slice::from_ref(&enrolled),
            1_765_410_010,
            false,
        ),
        Ok(enrolled.key_id.clone())
    );

    // Domain separation: `latch-capability-v1\0` signature MUST fail under `t3-elevation-v1\0`
    assert!(
        verify_elevation(
            &canonical,
            payload.expires_at,
            &cap_resp,
            std::slice::from_ref(&enrolled),
            1_765_410_010,
            false,
        )
        .is_err()
    );

    // And a `t3-elevation-v1\0` signature MUST fail under `latch-capability-v1\0`
    let sudo_sig: DerSignature =
        signing_key.sign(&signed_message(T3_ELEVATION_CONTEXT, &canonical));
    let sudo_resp = ApprovalResponse {
        key_id: enrolled.key_id.clone(),
        alg: "es256-der".to_owned(),
        signature: b64::encode(sudo_sig.as_bytes()),
        webauthn: None,
    };
    assert!(
        verify_capability(
            &canonical,
            payload.expires_at,
            &sudo_resp,
            std::slice::from_ref(&enrolled),
            1_765_410_010,
            false,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn load_keys_dir_parses_valid_and_skips_mismatched_files() -> TestResult {
    let fixture = load_fixture()?;
    let tmp = tempfile::tempdir()?;
    let key_file = KeyFile {
        version: 1,
        key_id: fixture.keys.enrolled.key_id.clone(),
        alg: "es256".to_owned(),
        public_key: fixture.keys.enrolled.spki_der.clone(),
        label: "Phone".to_owned(),
        security_level: "strongbox".to_owned(),
        enrolled_at: "2026-01-01T00:00:00Z".to_owned(),
        attestation_summary: None,
        webauthn: None,
        synced: false,
        aaguid: None,
    };
    let valid_path = tmp.path().join(format!("{}.json", key_file.key_id));
    std::fs::write(&valid_path, serde_json::to_vec(&key_file)?)?;

    // Wrong filename must be skipped
    let mismatched_path = tmp
        .path()
        .join(format!("{}.json", fixture.keys.other.key_id));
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

    let line = encode_ndjson_line(&BlindFillStatus::Needs2faDeliveredCode)?;
    assert_eq!(line, "\"needs_2fa/delivered_code\"\n");
    let parsed: BlindFillStatus = decode_ndjson_line(&line)?;
    assert_eq!(parsed, BlindFillStatus::Needs2faDeliveredCode);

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
fn protocol_md_wire_examples_roundtrip_exactly() -> TestResult {
    use latch_protocol::{
        AdminEnvelope, AdminRequest, AgentEnvelope, AgentRequest, BetakeRequest,
        CookieReadResponse, ListForOriginResponse, ResolveFillResponse, ResolvePasskeyResponse,
    };

    // Exact PROTOCOL.md §2.1 request & response
    let list_req_json = r#"{"v":1,"id":"req-1","op":"list_for_origin","origin":"https://example.com","frame_origin":"https://example.com","session_id":"sess-1"}"#;
    let parsed_list: BetakeRequest = decode_ndjson_line(list_req_json)?;
    assert!(matches!(parsed_list, BetakeRequest::ListForOrigin(_)));

    let list_resp_json = r#"{"v":1,"id":"req-1","ok":true,"items":[{"item_id":"bw-uuid","name":"Example","origin":"https://example.com","fields":["username","password","totp"],"has_passkey":false,"requires_approval":true}]}"#;
    let parsed_list_resp: ListForOriginResponse = decode_ndjson_line(list_resp_json)?;
    assert_eq!(parsed_list_resp.items.len(), 1);

    // Exact PROTOCOL.md §2.2 resolve_fill request, success, and failure
    let fill_req_json = r#"{"v":1,"id":"req-2","op":"resolve_fill","origin":"https://example.com","frame_origin":"https://example.com","form_action_origin":"https://example.com","item_id":"bw-uuid","fields":["username","password","totp"],"purpose":"sign in to download invoice","session_id":"agent-session-id","tab_id":"tab-1","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;
    let parsed_fill_req: BetakeRequest = decode_ndjson_line(fill_req_json)?;
    assert!(matches!(parsed_fill_req, BetakeRequest::ResolveFill(_)));

    let fill_ok_json = r#"{"v":1,"id":"req-2","ok":true,"item_id":"bw-uuid","origin":"https://example.com","values":{"username":"u","password":"p","totp":"123456","custom":{"account_number":"42"}},"scrub_values":["p"]}"#;
    let parsed_fill_ok: ResolveFillResponse = decode_ndjson_line(fill_ok_json)?;
    assert!(matches!(parsed_fill_ok, ResolveFillResponse::Ok(_)));

    let fill_err_json = r#"{"v":1,"id":"req-2","ok":false,"code":"needs_approval","request_id":"r_1","message":"approve on phone","candidates":[{"item_id":"bw-1","name":"Example"}]}"#;
    let parsed_fill_err: ResolveFillResponse = decode_ndjson_line(fill_err_json)?;
    assert!(matches!(parsed_fill_err, ResolveFillResponse::Err(_)));

    // Exact PROTOCOL.md §2.3 resolve_passkey request & response
    let pk_req_json = r#"{"v":1,"id":"req-3","op":"resolve_passkey","origin":"https://example.com","rp_id":"example.com","item_id":"bw-uuid","purpose":"sign in","session_id":"s","nonce":"n"}"#;
    let parsed_pk_req: BetakeRequest = decode_ndjson_line(pk_req_json)?;
    assert!(matches!(parsed_pk_req, BetakeRequest::ResolvePasskey(_)));

    let pk_ok_json = r#"{"v":1,"id":"req-3","ok":true,"credential_id_b64url":"AAEC","rp_id":"example.com","user_handle_b64url":"AQID","private_key_pkcs8_b64url":"BAUG","sign_count":0}"#;
    let parsed_pk_ok: ResolvePasskeyResponse = decode_ndjson_line(pk_ok_json)?;
    assert!(matches!(parsed_pk_ok, ResolvePasskeyResponse::Ok(_)));
    assert!(!format!("{parsed_pk_ok:?}").contains("BAUG"));

    // Cookie read request & response
    let cookie_req_json = r#"{"v":1,"id":"req-4","op":"read_domain_cookies","domain":"example.com","allowed_cookie_names":["sid"]}"#;
    let parsed_cookie_req: BetakeRequest = decode_ndjson_line(cookie_req_json)?;
    assert!(matches!(
        parsed_cookie_req,
        BetakeRequest::ReadDomainCookies(_)
    ));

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

#[test]
fn t3code_capability_approval_test_vectors_match() -> TestResult {
    let fixture = load_fixture()?;
    let map = build_enrolled_map(&fixture)?;
    let enrolled_keys = vec![
        map.get("doBaY6aYDBgHVCShPzJ3LQ")
            .ok_or("missing enrolled")?
            .clone(),
        map.get("xSUbKpia35yr1zVk4gdg9Q")
            .ok_or("missing webauthn")?
            .clone(),
    ];

    // Official `basic` and `no_methods_hostile_text` payloads from t3code/capability-approval.json
    let basic_b64 = "eyJ2IjoxLCJraW5kIjoiY2FwYWJpbGl0eSIsIm5vbmNlIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EeEFSRWhNVUZSWVhHQmthR3h3ZEhoOCIsImlzc3VlZEF0IjoxNzkzMzE4NDAwLCJleHBpcmVzQXQiOjE3OTMzMTg1MDAsImhvc3QiOnsibmFtZSI6Im1hY2Jvb2stcHJvIiwibWFjaGluZUlkIjoiUHJHOVE1bEg2M1lwbU9WbXpNTGdtY2VSRVlzdlFGZWN4UGZhSzFCaHRfayJ9LCJicm9rZXJLZXlJZCI6IkVCRVNFeFFWRmhjWUdSb2JIQjBlSHciLCJ1c2VyIjoia2dyaXNldCIsImNhbGxlclVpZCI6NTAyLCJzZXNzaW9uSWQiOiJ0aHJlYWQtN2MxZiIsImNhcGFiaWxpdHkiOnsiaWQiOiJjbG91ZGZsYXJlLmRucy53cml0ZSIsInZlcmIiOiJodHRwX3Byb3h5IiwidGFyZ2V0IjoiaHR0cHM6Ly9hcGkuY2xvdWRmbGFyZS5jb20vY2xpZW50L3Y0L3pvbmVzLyovZG5zX3JlY29yZHMqIiwibWV0aG9kcyI6WyJQT1NUIiwiUFVUIiwiUEFUQ0giXSwibGVhc2VUdGxTZWNzIjo5MDAsIm1heFVzZXMiOjIwfSwia2V5SWRzIjpbImRvQmFZNmFZREJnSFZDU2hQekozTFEiLCJ4U1ViS3BpYTM1eXIxelZrNGdkZzlRIl19";
    let basic_bytes = b64::decode(basic_b64).ok_or("bad basic b64")?;
    let parsed_basic = CapabilityApprovalPayload::from_canonical_bytes(&basic_bytes)?;
    assert_eq!(parsed_basic.capability.id.as_str(), "cloudflare.dns.write");
    assert_eq!(parsed_basic.capability.max_uses, 20);
    assert_eq!(parsed_basic.to_canonical_bytes()?, basic_bytes);

    let hostile_b64 = "eyJ2IjoxLCJraW5kIjoiY2FwYWJpbGl0eSIsIm5vbmNlIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EeEFSRWhNVUZSWVhHQmthR3h3ZEhoOCIsImlzc3VlZEF0IjoxNzkzMzE4NDAwLCJleHBpcmVzQXQiOjE3OTMzMTg1MDAsImhvc3QiOnsibmFtZSI6Im1hY2Jvb2stcHJvIiwibWFjaGluZUlkIjoiUHJHOVE1bEg2M1lwbU9WbXpNTGdtY2VSRVlzdlFGZWN4UGZhSzFCaHRfayJ9LCJicm9rZXJLZXlJZCI6IkVCRVNFeFFWRmhjWUdSb2JIQjBlSHciLCJ1c2VyIjoia2dyaXNldCIsImNhbGxlclVpZCI6NTAyLCJzZXNzaW9uSWQiOiJ0aHJlYWQt4oCuZXZpbCIsImNhcGFiaWxpdHkiOnsiaWQiOiJnaXRodWIuYXBwLnRva2VuIiwidmVyYiI6ImV4ZWNfZW52IiwidGFyZ2V0IjoiZ2hcbnJlcG8iLCJtZXRob2RzIjpbXSwibGVhc2VUdGxTZWNzIjo2MCwibWF4VXNlcyI6MX0sImtleUlkcyI6WyJkb0JhWTZhWURCZ0hWQ1NoUHpKM0xRIiwieFNVYktwaWEzNXlyMXpWazRnZGc5USJdfQ";
    let hostile_bytes = b64::decode(hostile_b64).ok_or("bad hostile b64")?;
    let parsed_hostile = CapabilityApprovalPayload::from_canonical_bytes(&hostile_bytes)?;
    assert_eq!(parsed_hostile.capability.verb, "exec_env");
    assert_eq!(parsed_hostile.capability.max_uses, 1);

    // Invalid parse vectors from t3code/capability-approval.json must all be rejected
    let invalid_vectors = [
        // missing_max_uses
        "eyJ2IjoxLCJraW5kIjoiY2FwYWJpbGl0eSIsIm5vbmNlIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EeEFSRWhNVUZSWVhHQmthR3h3ZEhoOCIsImlzc3VlZEF0IjoxNzkzMzE4NDAwLCJleHBpcmVzQXQiOjE3OTMzMTg1MDAsImhvc3QiOnsibmFtZSI6Im1hY2Jvb2stcHJvIiwibWFjaGluZUlkIjoiUHJHOVE1bEg2M1lwbU9WbXpNTGdtY2VSRVlzdlFGZWN4UGZhSzFCaHRfayJ9LCJicm9rZXJLZXlJZCI6IkVCRVNFeFFWRmhjWUdSb2JIQjBlSHciLCJ1c2VyIjoia2dyaXNldCIsImNhbGxlclVpZCI6NTAyLCJzZXNzaW9uSWQiOiJ0aHJlYWQtN2MxZiIsImNhcGFiaWxpdHkiOnsiaWQiOiJjbG91ZGZsYXJlLmRucy53cml0ZSIsInZlcmIiOiJodHRwX3Byb3h5IiwidGFyZ2V0IjoiaHR0cHM6Ly9hcGkuY2xvdWRmbGFyZS5jb20vY2xpZW50L3Y0L3pvbmVzLyovZG5zX3JlY29yZHMqIiwibWV0aG9kcyI6WyJQT1NUIiwiUFVUIiwiUEFUQ0giXSwibGVhc2VUdGxTZWNzIjo5MDB9LCJrZXlJZHMiOlsiZG9CYVk2YVlEQmdIVkNTaFB6SjNMUSIsInhTVWJLcGlhMzV5cjF6Vms0Z2RnOVEiXX0",
        // window_over_300
        "eyJ2IjoxLCJraW5kIjoiY2FwYWJpbGl0eSIsIm5vbmNlIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EeEFSRWhNVUZSWVhHQmthR3h3ZEhoOCIsImlzc3VlZEF0IjoxNzkzMzE4NDAwLCJleHBpcmVzQXQiOjE3OTMzMTg3MDEsImhvc3QiOnsibmFtZSI6Im1hY2Jvb2stcHJvIiwibWFjaGluZUlkIjoiUHJHOVE1bEg2M1lwbU9WbXpNTGdtY2VSRVlzdlFGZWN4UGZhSzFCaHRfayJ9LCJicm9rZXJLZXlJZCI6IkVCRVNFeFFWRmhjWUdSb2JIQjBlSHciLCJ1c2VyIjoia2dyaXNldCIsImNhbGxlclVpZCI6NTAyLCJzZXNzaW9uSWQiOiJ0aHJlYWQtN2MxZiIsImNhcGFiaWxpdHkiOnsiaWQiOiJjbG91ZGZsYXJlLmRucy53cml0ZSIsInZlcmIiOiJodHRwX3Byb3h5IiwidGFyZ2V0IjoiaHR0cHM6Ly9hcGkuY2xvdWRmbGFyZS5jb20vY2xpZW50L3Y0L3pvbmVzLyovZG5zX3JlY29yZHMqIiwibWV0aG9kcyI6WyJQT1NUIiwiUFVUIiwiUEFUQ0giXSwibGVhc2VUdGxTZWNzIjo5MDAsIm1heFVzZXMiOjIwfSwia2V5SWRzIjpbImRvQmFZNmFZREJnSFZDU2hQekozTFEiLCJ4U1ViS3BpYTM1eXIxelZrNGdkZzlRIl19",
        // key_order
        "eyJ2IjoxLCJraW5kIjoiY2FwYWJpbGl0eSIsIm5vbmNlIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EeEFSRWhNVUZSWVhHQmthR3h3ZEhoOCIsImlzc3VlZEF0IjoxNzkzMzE4NDAwLCJleHBpcmVzQXQiOjE3OTMzMTg1MDAsImJyb2tlcktleUlkIjoiRUJFU0V4UVZGaGNZR1JvYkhCMGVIdyIsImhvc3QiOnsibmFtZSI6Im1hY2Jvb2stcHJvIiwibWFjaGluZUlkIjoiUHJHOVE1bEg2M1lwbU9WbXpNTGdtY2VSRVlzdlFGZWN4UGZhSzFCaHRfayJ9LCJ1c2VyIjoia2dyaXNldCIsImNhbGxlclVpZCI6NTAyLCJzZXNzaW9uSWQiOiJ0aHJlYWQtN2MxZiIsImNhcGFiaWxpdHkiOnsiaWQiOiJjbG91ZGZsYXJlLmRucy53cml0ZSIsInZlcmIiOiJodHRwX3Byb3h5IiwidGFyZ2V0IjoiaHR0cHM6Ly9hcGkuY2xvdWRmbGFyZS5jb20vY2xpZW50L3Y0L3pvbmVzLyovZG5zX3JlY29yZHMqIiwibWV0aG9kcyI6WyJQT1NUIiwiUFVUIiwiUEFUQ0giXSwibGVhc2VUdGxTZWNzIjo5MDAsIm1heFVzZXMiOjIwfSwia2V5SWRzIjpbImRvQmFZNmFZREJnSFZDU2hQekozTFEiLCJ4U1ViS3BpYTM1eXIxelZrNGdkZzlRIl19",
        // bom
        "77u_eyJ2IjoxLCJraW5kIjoiY2FwYWJpbGl0eSIsIm5vbmNlIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EeEFSRWhNVUZSWVhHQmthR3h3ZEhoOCIsImlzc3VlZEF0IjoxNzkzMzE4NDAwLCJleHBpcmVzQXQiOjE3OTMzMTg1MDAsImhvc3QiOnsibmFtZSI6Im1hY2Jvb2stcHJvIiwibWFjaGluZUlkIjoiUHJHOVE1bEg2M1lwbU9WbXpNTGdtY2VSRVlzdlFGZWN4UGZhSzFCaHRfayJ9LCJicm9rZXJLZXlJZCI6IkVCRVNFeFFWRmhjWUdSb2JIQjBlSHciLCJ1c2VyIjoia2dyaXNldCIsImNhbGxlclVpZCI6NTAyLCJzZXNzaW9uSWQiOiJ0aHJlYWQtN2MxZiIsImNhcGFiaWxpdHkiOnsiaWQiOiJjbG91ZGZsYXJlLmRucy53cml0ZSIsInZlcmIiOiJodHRwX3Byb3h5IiwidGFyZ2V0IjoiaHR0cHM6Ly9hcGkuY2xvdWRmbGFyZS5jb20vY2xpZW50L3Y0L3pvbmVzLyovZG5zX3JlY29yZHMqIiwibWV0aG9kcyI6WyJQT1NUIiwiUFVUIiwiUEFUQ0giXSwibGVhc2VUdGxTZWNzIjo5MDAsIm1heFVzZXMiOjIwfSwia2V5SWRzIjpbImRvQmFZNmFZREJnSFZDU2hQekozTFEiLCJ4U1ViS3BpYTM1eXIxelZrNGdkZzlRIl19",
        // empty_method
        "eyJ2IjoxLCJraW5kIjoiY2FwYWJpbGl0eSIsIm5vbmNlIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EeEFSRWhNVUZSWVhHQmthR3h3ZEhoOCIsImlzc3VlZEF0IjoxNzkzMzE4NDAwLCJleHBpcmVzQXQiOjE3OTMzMTg1MDAsImhvc3QiOnsibmFtZSI6Im1hY2Jvb2stcHJvIiwibWFjaGluZUlkIjoiUHJHOVE1bEg2M1lwbU9WbXpNTGdtY2VSRVlzdlFGZWN4UGZhSzFCaHRfayJ9LCJicm9rZXJLZXlJZCI6IkVCRVNFeFFWRmhjWUdSb2JIQjBlSHciLCJ1c2VyIjoia2dyaXNldCIsImNhbGxlclVpZCI6NTAyLCJzZXNzaW9uSWQiOiJ0aHJlYWQtN2MxZiIsImNhcGFiaWxpdHkiOnsiaWQiOiJjbG91ZGZsYXJlLmRucy53cml0ZSIsInZlcmIiOiJodHRwX3Byb3h5IiwidGFyZ2V0IjoiaHR0cHM6Ly9hcGkuY2xvdWRmbGFyZS5jb20vY2xpZW50L3Y0L3pvbmVzLyovZG5zX3JlY29yZHMqIiwibWV0aG9kcyI6WyJHRVQiLCIiXSwibGVhc2VUdGxTZWNzIjo5MDAsIm1heFVzZXMiOjIwfSwia2V5SWRzIjpbImRvQmFZNmFZREJnSFZDU2hQekozTFEiLCJ4U1ViS3BpYTM1eXIxelZrNGdkZzlRIl19",
    ];
    for raw_b64 in invalid_vectors {
        let bytes = b64::decode(raw_b64).ok_or("bad invalid vector b64")?;
        assert!(CapabilityApprovalPayload::from_canonical_bytes(&bytes).is_err());
    }

    // Verify vectors from t3code/capability-approval.json:
    let now = 1_793_318_450;
    let expires_at = 1_793_318_500;
    // 1. es256-der ok
    let ok_resp = ApprovalResponse {
        key_id: "doBaY6aYDBgHVCShPzJ3LQ".to_owned(),
        alg: "es256-der".to_owned(),
        signature: "MEYCIQDYEkljnYALoeGCGpq2WigIHowyMlXmZnybnY8jJBB-XwIhALWolOQy1u8jBHN59SiEHKLxRQ_chBzS4eRuC4PYa7X1".to_owned(),
        webauthn: None,
    };
    assert_eq!(
        verify_capability(
            &basic_bytes,
            expires_at,
            &ok_resp,
            &enrolled_keys,
            now,
            false
        ),
        Ok("doBaY6aYDBgHVCShPzJ3LQ".to_owned())
    );

    // 2. sudo_context rejected
    let sudo_ctx_resp = ApprovalResponse {
        key_id: "doBaY6aYDBgHVCShPzJ3LQ".to_owned(),
        alg: "es256-der".to_owned(),
        signature: "MEUCIQCcr1ALRAe6ME73a4ZMcQ4ep33bqPK5YaQfl7q24e3JxwIgRHcl-iVSVwTeK6kgeS_zNQV-26RT1SHzDnBK6KcZliE".to_owned(),
        webauthn: None,
    };
    assert_eq!(
        verify_capability(
            &basic_bytes,
            expires_at,
            &sudo_ctx_resp,
            &enrolled_keys,
            now,
            false
        )
        .err()
        .map(|e| e.as_str()),
        Some("bad_signature")
    );

    // 3. webauthn_ok passes
    let wa_ok_resp = ApprovalResponse {
        key_id: "xSUbKpia35yr1zVk4gdg9Q".to_owned(),
        alg: "webauthn-es256".to_owned(),
        signature: "MEYCIQDhILKnIRRvmSBJu_8Whfu3dsauPFqBSfEHBWVr_6qSwAIhAJNlA1IgeOxPQhTB9dwZgaNKGInPsXuRpCwhUDEmuUsP".to_owned(),
        webauthn: Some(WebauthnAssertion {
            authenticator_data: "figgsGFRH9p2q8cBXkhMMNWI4Ge2l7aJC1dzEyF0TyEFAAAAAA".to_owned(),
            client_data_json: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiUnhIMmg1eEVSM0JLTWJzc0JKM2syc1YwRHlKWFdWRFhad0loVnp3dWJDSSIsIm9yaWdpbiI6Imh0dHBzOi8vYXBwLnQzLmNvZGVzIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ".to_owned(),
        }),
    };
    assert_eq!(
        verify_capability(
            &basic_bytes,
            expires_at,
            &wa_ok_resp,
            &enrolled_keys,
            now,
            false
        ),
        Ok("xSUbKpia35yr1zVk4gdg9Q".to_owned())
    );

    // 4. webauthn_backup_eligible rejected when allow_synced_passkeys=false, passes when true
    let wa_be_resp = ApprovalResponse {
        key_id: "xSUbKpia35yr1zVk4gdg9Q".to_owned(),
        alg: "webauthn-es256".to_owned(),
        signature: "MEUCIQC84zwwqmIDIjOMWBJMxtGbIHnHr9WIR1JU0p1XN6FPbwIgbdXYiLxK6v1El2I7hVnS6shG4tKcrmpewzJDGDlbBLU".to_owned(),
        webauthn: Some(WebauthnAssertion {
            authenticator_data: "figgsGFRH9p2q8cBXkhMMNWI4Ge2l7aJC1dzEyF0TyENAAAAAA".to_owned(),
            client_data_json: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiUnhIMmg1eEVSM0JLTWJzc0JKM2syc1YwRHlKWFdWRFhad0loVnp3dWJDSSIsIm9yaWdpbiI6Imh0dHBzOi8vYXBwLnQzLmNvZGVzIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ".to_owned(),
        }),
    };
    assert_eq!(
        verify_capability(
            &basic_bytes,
            expires_at,
            &wa_be_resp,
            &enrolled_keys,
            now,
            false
        )
        .err()
        .map(|e| e.as_str()),
        Some("bad_signature")
    );
    assert_eq!(
        verify_capability(
            &basic_bytes,
            expires_at,
            &wa_be_resp,
            &enrolled_keys,
            now,
            true
        ),
        Ok("xSUbKpia35yr1zVk4gdg9Q".to_owned())
    );

    Ok(())
}
