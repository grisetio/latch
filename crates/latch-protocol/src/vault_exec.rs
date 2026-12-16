//! `vault-exec-v1` lines exchanged with an administrator-configured `exec` vault helper.
//!
//! The helper reads one JSON request line on stdin and writes one JSON object on stdout:
//!
//! ```text
//! {"v":1,"op":"resolve","item":"<id or title>","field":"password|username|totp|field:<name>"}
//!   -> {"value":"...","item_id":"...","name":"...","value_kind":"secret|totp_seed|totp_code"}
//! {"v":1,"op":"list"}
//!   -> {"items":[{"id":"...","name":"...","kind":"login|secure_note|secret","fields":[...],"uris":[...]}]}
//! any failure
//!   -> {"error":{"code":"not_found|locked|forbidden|ambiguous|...","message":"..."}}
//! ```
//!
//! A list item without `kind` is a `secret`. Response fields are optional on the wire; which ones
//! must be present depends on the request `op` and is checked by the caller.

use crate::rpc::VaultItemKind;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const VAULT_EXEC_PROTOCOL_VERSION: u32 = 1;

/// One `vault-exec-v1` request line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultExecRequest {
    pub v: u32,
    #[serde(flatten)]
    pub op: VaultExecOp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum VaultExecOp {
    List,
    Resolve { item: String, field: String },
}

impl VaultExecRequest {
    pub const fn list() -> Self {
        Self {
            v: VAULT_EXEC_PROTOCOL_VERSION,
            op: VaultExecOp::List,
        }
    }

    pub fn resolve(item: impl Into<String>, field: impl Into<String>) -> Self {
        Self {
            v: VAULT_EXEC_PROTOCOL_VERSION,
            op: VaultExecOp::Resolve {
                item: item.into(),
                field: field.into(),
            },
        }
    }
}

/// How the caller must treat a resolved `value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultExecValueKind {
    /// Release the value as-is.
    Secret,
    /// A TOTP seed: the caller derives the current code and never releases the seed.
    TotpSeed,
    /// An already computed TOTP code.
    TotpCode,
}

/// One `vault-exec-v1` response object. `value` is zeroized on drop and redacted from `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultExecResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub value_kind: Option<VaultExecValueKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub items: Option<Vec<VaultExecListItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub error: Option<VaultExecError>,
}

impl VaultExecResponse {
    /// A `resolve` answer.
    pub fn resolved(
        value: String,
        value_kind: Option<VaultExecValueKind>,
        item_id: Option<String>,
        name: Option<String>,
    ) -> Self {
        Self {
            value: Some(value),
            value_kind,
            item_id,
            name,
            items: None,
            error: None,
        }
    }

    /// A `list` answer.
    pub fn listed(items: Vec<VaultExecListItem>) -> Self {
        Self {
            value: None,
            value_kind: None,
            item_id: None,
            name: None,
            items: Some(items),
            error: None,
        }
    }

    /// A failure answer for any `op`.
    pub fn failed(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            value: None,
            value_kind: None,
            item_id: None,
            name: None,
            items: None,
            error: Some(VaultExecError {
                code: code.into(),
                message: message.into(),
            }),
        }
    }
}

impl fmt::Debug for VaultExecResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultExecResponse")
            .field("value", &self.value.as_ref().map(|_| "[REDACTED]"))
            .field("value_kind", &self.value_kind)
            .field("item_id", &self.item_id)
            .field("name", &self.name)
            .field("items", &self.items)
            .field("error", &self.error)
            .finish()
    }
}

/// Value-free item entry in a `list` answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultExecListItem {
    pub id: String,
    pub name: String,
    #[serde(default = "default_list_item_kind")]
    pub kind: VaultItemKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_date: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub browser_fillable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
}

const fn default_list_item_kind() -> VaultItemKind {
    VaultItemKind::Secret
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultExecError {
    pub code: String,
    #[serde(default)]
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn assert_exact<T>(value: &T, line: &str) -> TestResult
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + fmt::Debug,
    {
        assert_eq!(serde_json::to_string(value)?, line);
        assert_eq!(&serde_json::from_str::<T>(line)?, value);
        Ok(())
    }

    #[test]
    fn requests_are_byte_exact() -> TestResult {
        assert_exact(&VaultExecRequest::list(), r#"{"v":1,"op":"list"}"#)?;
        assert_exact(
            &VaultExecRequest::resolve("GitHub", "field:api token"),
            r#"{"v":1,"op":"resolve","item":"GitHub","field":"field:api token"}"#,
        )?;
        assert!(serde_json::from_str::<VaultExecRequest>(r#"{"v":1,"op":"delete"}"#).is_err());
        assert!(serde_json::from_str::<VaultExecRequest>(r#"{"v":1,"op":"resolve"}"#).is_err());
        assert!(serde_json::from_str::<VaultExecRequest>(r#"{"op":"list"}"#).is_err());
        Ok(())
    }

    #[test]
    fn resolve_responses_roundtrip_and_redact() -> TestResult {
        let full = VaultExecResponse::resolved(
            "hunter2-value".to_owned(),
            Some(VaultExecValueKind::Secret),
            Some("i-1".to_owned()),
            Some("GitHub".to_owned()),
        );
        assert_exact(
            &full,
            r#"{"value":"hunter2-value","value_kind":"secret","item_id":"i-1","name":"GitHub"}"#,
        )?;
        assert!(!format!("{full:?}").contains("hunter2-value"));

        for (kind, name) in [
            (VaultExecValueKind::Secret, "secret"),
            (VaultExecValueKind::TotpSeed, "totp_seed"),
            (VaultExecValueKind::TotpCode, "totp_code"),
        ] {
            let response = VaultExecResponse::resolved("v".to_owned(), Some(kind), None, None);
            assert_exact(
                &response,
                &format!(r#"{{"value":"v","value_kind":"{name}"}}"#),
            )?;
        }
        let bare = VaultExecResponse::resolved("v".to_owned(), None, None, None);
        assert_exact(&bare, r#"{"value":"v"}"#)?;
        assert!(
            serde_json::from_str::<VaultExecResponse>(r#"{"value":"v","value_kind":"hotp"}"#)
                .is_err()
        );

        let mut zeroized = full.clone();
        zeroized.zeroize();
        assert_eq!(zeroized.value.as_deref(), None);
        Ok(())
    }

    #[test]
    fn list_and_error_responses_roundtrip() -> TestResult {
        let line = r#"{"items":[{"id":"i-1","name":"GitHub","kind":"login","fields":["username","password","totp"],"uris":["https://github.com"]},{"id":"i-2","name":"Deploy"}]}"#;
        let parsed: VaultExecResponse = serde_json::from_str(line)?;
        let items = parsed.items.as_deref().ok_or("missing items")?;
        assert_eq!(items.len(), 2);
        assert_eq!(items.first().map(|i| i.kind), Some(VaultItemKind::Login));
        // A missing `kind` is a plain secret.
        assert_eq!(items.get(1).map(|i| i.kind), Some(VaultItemKind::Secret));
        assert_eq!(
            serde_json::to_string(&parsed)?,
            r#"{"items":[{"id":"i-1","name":"GitHub","kind":"login","fields":["username","password","totp"],"uris":["https://github.com"]},{"id":"i-2","name":"Deploy","kind":"secret"}]}"#
        );

        let full_item = VaultExecListItem {
            id: "i-3".to_owned(),
            name: "Notes".to_owned(),
            kind: VaultItemKind::SecureNote,
            revision_date: Some("2026-01-01T00:00:00Z".to_owned()),
            browser_fillable: true,
            fields: vec!["field:token".to_owned()],
            uris: Vec::new(),
        };
        assert_exact(
            &VaultExecResponse::listed(vec![full_item]),
            r#"{"items":[{"id":"i-3","name":"Notes","kind":"secure_note","revision_date":"2026-01-01T00:00:00Z","browser_fillable":true,"fields":["field:token"]}]}"#,
        )?;

        assert_exact(
            &VaultExecResponse::failed("not_found", "no such item"),
            r#"{"error":{"code":"not_found","message":"no such item"}}"#,
        )?;
        let terse: VaultExecResponse = serde_json::from_str(r#"{"error":{"code":"locked"}}"#)?;
        assert_eq!(terse, VaultExecResponse::failed("locked", ""));
        Ok(())
    }
}
