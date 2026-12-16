use super::Helper;
use crate::Result;
use latch_protocol::{
    ApprovalResponse, ApproverTransportMessage as Message, ApproverTransportRequest as Request,
    CapId, CapabilityApprovalPayload as Payload, CapabilityApprovalSpec, HostInfo, b64, key_id,
    load_keys_dir, verify_capability,
};
use std::io::Read as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

async fn reject(helper: &Helper<'_>, request: Request) -> Result {
    let (_, response) = helper.exchange(&request).await?;
    match response {
        Message::Cancel { .. } => Ok(()),
        Message::Response {
            decision,
            key_id: None,
            alg: None,
            signature: None,
            webauthn: None,
        } if decision == "deny" => Ok(()),
        Message::Response { .. } => {
            Err("approver accepted invalid input or returned an invalid rejection".into())
        }
    }
}

pub async fn probe(helper: Helper<'_>, keys_dir: &Path, time: Option<i64>) -> Result {
    let keys = load_keys_dir(keys_dir)?;
    if keys.is_empty() {
        return Err("no valid public test keys".into());
    }
    let now = time.unwrap_or(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?);
    let mut nonce = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let payload = Payload {
        v: 1,
        kind: "capability".into(),
        nonce: b64::encode(&nonce),
        issued_at: now,
        expires_at: now.checked_add(120).ok_or("invalid time")?,
        host: HostInfo {
            name: "workstation.example".into(),
            machine_id: b64::encode(&[0; 32]),
        },
        broker_key_id: key_id(b"TEST_ONLY conformance broker"),
        user: "alice".into(),
        caller_uid: latch_platform::current_uid(),
        session_id: "conformance".into(),
        capability: CapabilityApprovalSpec {
            id: CapId::new("conformance.test")?,
            verb: "discover".into(),
            target: "https://workstation.example".into(),
            methods: vec!["GET".into()],
            lease_ttl_secs: 1,
            max_uses: 1,
        },
        key_ids: keys.iter().map(|k| k.key_id.clone()).collect(),
    };
    let bytes = payload.to_canonical_bytes()?;
    let mut noncanonical = bytes.clone();
    noncanonical.push(b' ');
    reject(&helper, Request::new(b64::encode(&noncanonical))).await?;
    if now > 0 {
        let expired = Payload {
            issued_at: now - 1,
            expires_at: now,
            ..payload.clone()
        };
        reject(
            &helper,
            Request::new(b64::encode(&expired.to_canonical_bytes()?)),
        )
        .await?;
    }
    let (ok, message) = helper.exchange(&Request::new(b64::encode(&bytes))).await?;
    let Message::Response {
        decision,
        key_id: Some(key_id),
        alg: Some(alg),
        signature: Some(signature),
        webauthn,
    } = message
    else {
        return Err("expected a signed approval".into());
    };
    if !ok || decision != "approve" {
        return Err("approver did not approve the test challenge".into());
    }
    let response = ApprovalResponse {
        key_id,
        alg,
        signature,
        webauthn,
    };
    verify_capability(&bytes, payload.expires_at, &response, &keys, now, false)?;
    Ok(())
}
