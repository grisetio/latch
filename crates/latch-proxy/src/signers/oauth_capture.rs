//! OAuth stub/capture/reseal handler: captures `access_token`/`refresh_token` in matched OAuth
//! responses, replaces them with stable placeholders, and fails closed (502) if an unmatched
//! response carries token-like fields while capture mode is active.

use crate::ProxyError;
use latch_crypto::secret::SecretString;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const TOKEN_LIKE_KEYS: &[&str] = &["access_token", "refresh_token", "id_token", "client_secret"];

#[derive(Clone, Debug)]
pub struct CapturedOAuthTokens {
    pub access_token: Option<(String, SecretString)>,
    pub refresh_token: Option<(String, SecretString)>,
    pub id_token: Option<(String, SecretString)>,
}

impl CapturedOAuthTokens {
    pub fn is_empty(&self) -> bool {
        self.access_token.is_none() && self.refresh_token.is_none() && self.id_token.is_none()
    }
}

#[derive(Clone, Debug)]
pub struct OAuthCaptureResult {
    pub rewritten_body: Vec<u8>,
    pub captured: CapturedOAuthTokens,
}

fn stable_placeholder(prefix: &str, scope: &str) -> String {
    let digest = Sha256::digest(format!("{prefix}:{scope}").as_bytes());
    let hex_str = hex::encode(digest);
    let short = hex_str.get(..24).unwrap_or(&hex_str);
    format!("{prefix}_{short}")
}

/// Inspects an upstream response body when OAuth capture mode is enabled.
/// - If `is_matched_capture_route` is true, parses JSON, captures `access_token`/`refresh_token`,
///   and replaces them with deterministic stable placeholders.
/// - If `is_matched_capture_route` is false, fails closed (`BadGateway` / HTTP 502) if any
///   token-like field appears in the response!
pub fn inspect_and_capture(
    scope_id: &str,
    body: &[u8],
    is_matched_capture_route: bool,
) -> Result<OAuthCaptureResult, ProxyError> {
    if !is_matched_capture_route {
        if body_contains_token_like_field(body) {
            return Err(ProxyError::BadGateway(
                "unmatched OAuth response contained token-like fields; failing closed".to_owned(),
            ));
        }
        return Ok(OAuthCaptureResult {
            rewritten_body: body.to_vec(),
            captured: CapturedOAuthTokens {
                access_token: None,
                refresh_token: None,
                id_token: None,
            },
        });
    }

    let mut json: Value = serde_json::from_slice(body).map_err(|_| {
        ProxyError::BadGateway(
            "matched OAuth capture route returned non-JSON body; failing closed".to_owned(),
        )
    })?;

    let Some(obj) = json.as_object_mut() else {
        return Err(ProxyError::BadGateway(
            "matched OAuth capture route did not return JSON object; failing closed".to_owned(),
        ));
    };

    let mut access_token = None;
    let mut refresh_token = None;
    let mut id_token = None;

    if let Some(val) = obj.get("access_token").and_then(Value::as_str)
        && !val.is_empty()
    {
        let placeholder = stable_placeholder("latch_oauth_at", scope_id);
        access_token = Some((placeholder.clone(), SecretString::from(val)));
        obj.insert("access_token".to_owned(), Value::String(placeholder));
    }

    if let Some(val) = obj.get("refresh_token").and_then(Value::as_str)
        && !val.is_empty()
    {
        let placeholder = stable_placeholder("latch_oauth_rt", scope_id);
        refresh_token = Some((placeholder.clone(), SecretString::from(val)));
        obj.insert("refresh_token".to_owned(), Value::String(placeholder));
    }

    if let Some(val) = obj.get("id_token").and_then(Value::as_str)
        && !val.is_empty()
    {
        let placeholder = stable_placeholder("latch_oauth_id", scope_id);
        id_token = Some((placeholder.clone(), SecretString::from(val)));
        obj.insert("id_token".to_owned(), Value::String(placeholder));
    }

    let rewritten_body = serde_json::to_vec(&json)
        .map_err(|e| ProxyError::BadGateway(format!("failed to re-encode OAuth JSON: {e}")))?;

    Ok(OAuthCaptureResult {
        rewritten_body,
        captured: CapturedOAuthTokens {
            access_token,
            refresh_token,
            id_token,
        },
    })
}

fn body_contains_token_like_field(body: &[u8]) -> bool {
    if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) {
        return has_token_key_recursive(&Value::Object(map));
    }
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    TOKEN_LIKE_KEYS
        .iter()
        .any(|key| text.contains(&format!("\"{key}\"")) || text.contains(&format!("{key}=")))
}

fn has_token_key_recursive(val: &Value) -> bool {
    match val {
        Value::Object(map) => map.iter().any(|(k, v)| {
            TOKEN_LIKE_KEYS.contains(&k.to_ascii_lowercase().as_str()) || has_token_key_recursive(v)
        }),
        Value::Array(items) => items.iter().any(has_token_key_recursive),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_matched_oauth_and_fails_closed_on_unmatched()
    -> Result<(), Box<dyn std::error::Error>> {
        let body = br#"{"access_token":"real-at-123","refresh_token":"real-rt-456","id_token":"real-id-789","token_type":"Bearer"}"#;
        let res = inspect_and_capture("github.oauth", body, true)?;
        let out_str = String::from_utf8(res.rewritten_body)?;
        assert!(!out_str.contains("real-at-123"));
        assert!(!out_str.contains("real-rt-456"));
        assert!(!out_str.contains("real-id-789"));
        assert!(out_str.contains("latch_oauth_at_"));
        assert!(out_str.contains("latch_oauth_rt_"));
        assert!(out_str.contains("latch_oauth_id_"));
        assert!(res.captured.access_token.is_some());
        assert!(res.captured.refresh_token.is_some());
        assert!(res.captured.id_token.is_some());

        // Unmatched route containing token-like field MUST fail closed (502)
        let unmatched = inspect_and_capture("other", body, false);
        assert!(matches!(unmatched, Err(ProxyError::BadGateway(_))));

        // Unmatched route without token-like fields passes through
        let benign = inspect_and_capture("other", br#"{"status":"ok"}"#, false)?;
        assert_eq!(benign.rewritten_body, br#"{"status":"ok"}"#);
        Ok(())
    }
}
