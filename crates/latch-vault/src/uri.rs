//! Canonical secret references: `latch://[<vault>/]<item>/<field>` and the Deadbolt-compatible
//! `deadbolt://[<vault>/]<item>/<field>`.
//!
//! Each segment is percent-decoded the way Deadbolt does it (`%2F` is `/`, `%25` is `%`), must be
//! non-empty, and must be free of control characters. Fields are `username`, `password`, `totp`,
//! or `field:<name>`; `deadbolt://` also accepts a bare custom field name (and `otp` for the
//! one-time code). Reserved `latch.*` metadata fields are never addressable.

use crate::error::VaultError;
use crate::model::{ItemCandidate, is_latch_metadata_field};
use std::fmt;

pub const LATCH_SCHEME: &str = "latch://";
pub const DEADBOLT_SCHEME: &str = "deadbolt://";

/// Longest reference accepted, well beyond any real vault/item/field triple.
const MAX_REFERENCE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UriScheme {
    Latch,
    Deadbolt,
}

impl UriScheme {
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Latch => LATCH_SCHEME,
            Self::Deadbolt => DEADBOLT_SCHEME,
        }
    }
}

/// Which value of an item a reference names.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FieldSelector {
    Username,
    Password,
    /// The current TOTP code (never the seed).
    Totp,
    /// A custom field, by exact name.
    Custom(String),
}

impl FieldSelector {
    /// Parses the canonical grammar: `username`, `password`, `totp`, or `field:<name>`.
    pub fn parse(spec: &str) -> Result<Self, VaultError> {
        Self::parse_for(UriScheme::Latch, spec)
    }

    /// `deadbolt://` names fields the way Deadbolt does: a bare custom field name, with `otp`
    /// for the one-time code.
    pub fn parse_for(scheme: UriScheme, spec: &str) -> Result<Self, VaultError> {
        let selector = match spec {
            "username" => Self::Username,
            "password" => Self::Password,
            "totp" => Self::Totp,
            other => match (other.strip_prefix("field:"), scheme) {
                (Some(name), UriScheme::Latch | UriScheme::Deadbolt) => {
                    Self::Custom(name.to_owned())
                }
                (None, UriScheme::Deadbolt) if other == "otp" => Self::Totp,
                (None, UriScheme::Deadbolt) => Self::Custom(other.to_owned()),
                (None, UriScheme::Latch) => {
                    return Err(VaultError::InvalidReference(format!(
                        "unknown field `{other}`; use username, password, totp, or field:<name>"
                    )));
                }
            },
        };
        if let Self::Custom(name) = &selector {
            check_custom_field_name(name)?;
        }
        Ok(selector)
    }

    /// The canonical spec: `username`, `password`, `totp`, or `field:<name>`.
    pub fn spec(&self) -> String {
        match self {
            Self::Username => "username".to_owned(),
            Self::Password => "password".to_owned(),
            Self::Totp => "totp".to_owned(),
            Self::Custom(name) => format!("field:{name}"),
        }
    }
}

impl fmt::Display for FieldSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.spec())
    }
}

fn check_custom_field_name(name: &str) -> Result<(), VaultError> {
    if name.trim().is_empty() {
        return Err(VaultError::InvalidReference(
            "custom field name must not be empty".to_owned(),
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(VaultError::InvalidReference(
            "custom field name must not contain control characters".to_owned(),
        ));
    }
    if is_latch_metadata_field(name) {
        return Err(VaultError::InvalidReference(format!(
            "field `{name}` is reserved Latch metadata and cannot be referenced"
        )));
    }
    Ok(())
}

/// A parsed secret reference. `field` is the canonical field spec.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SecretUriRef {
    pub scheme: UriScheme,
    pub vault: Option<String>,
    pub item: String,
    pub field: String,
}

impl SecretUriRef {
    pub fn parse(text: &str) -> Result<Self, VaultError> {
        let text = text.trim();
        if text.len() > MAX_REFERENCE_BYTES {
            return Err(VaultError::InvalidReference(format!(
                "reference is longer than {MAX_REFERENCE_BYTES} bytes"
            )));
        }
        if text.chars().any(char::is_control) {
            return Err(VaultError::InvalidReference(
                "reference contains control characters".to_owned(),
            ));
        }
        let (scheme, rest) = if let Some(rest) = text.strip_prefix(LATCH_SCHEME) {
            (UriScheme::Latch, rest)
        } else if let Some(rest) = text.strip_prefix(DEADBOLT_SCHEME) {
            (UriScheme::Deadbolt, rest)
        } else {
            return Err(VaultError::InvalidReference(
                "a reference starts with latch:// or deadbolt://".to_owned(),
            ));
        };
        let parts = rest
            .split('/')
            .map(percent_decode)
            .collect::<Result<Vec<String>, VaultError>>()?;
        if parts.iter().any(|part| part.trim().is_empty()) {
            return Err(VaultError::InvalidReference(format!(
                "empty segment; a reference is {}[<vault>/]<item>/<field>",
                scheme.prefix()
            )));
        }
        let mut parts = parts.into_iter();
        let (vault, item, field) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(item), Some(field), None, None) => (None, item, field),
            (Some(vault), Some(item), Some(field), None) => (Some(vault), item, field),
            _ => {
                return Err(VaultError::InvalidReference(format!(
                    "expected {}[<vault>/]<item>/<field> (write a / inside a name as %2F)",
                    scheme.prefix()
                )));
            }
        };
        let field = FieldSelector::parse_for(scheme, &field)?.spec();
        Ok(Self {
            scheme,
            vault,
            item,
            field,
        })
    }

    pub fn selector(&self) -> Result<FieldSelector, VaultError> {
        FieldSelector::parse(&self.field)
    }
}

impl fmt::Display for SecretUriRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.scheme.prefix())?;
        if let Some(vault) = &self.vault {
            write!(f, "{}/", percent_encode(vault))?;
        }
        write!(
            f,
            "{}/{}",
            percent_encode(&self.item),
            percent_encode(&self.field)
        )
    }
}

/// Encodes a segment the way Deadbolt does: only `%` and `/` are escaped.
pub fn percent_encode(segment: &str) -> String {
    segment.replace('%', "%25").replace('/', "%2F")
}

fn percent_decode(segment: &str) -> Result<String, VaultError> {
    let mut out = Vec::with_capacity(segment.len());
    let mut bytes = segment.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let hex = |b: Option<u8>| b.and_then(|b| char::from(b).to_digit(16));
        match (hex(bytes.next()), hex(bytes.next())) {
            (Some(hi), Some(lo)) => {
                out.push(u8::try_from(hi * 16 + lo).map_err(|_| {
                    VaultError::InvalidReference("invalid percent escape".to_owned())
                })?)
            }
            _ => {
                return Err(VaultError::InvalidReference(
                    "a % that is not followed by two hex digits".to_owned(),
                ));
            }
        }
    }
    let decoded = String::from_utf8(out).map_err(|_| {
        VaultError::InvalidReference("a percent-encoded segment is not UTF-8".to_owned())
    })?;
    if decoded.chars().any(char::is_control) {
        return Err(VaultError::InvalidReference(
            "a decoded segment contains control characters".to_owned(),
        ));
    }
    Ok(decoded)
}

/// Finds the one item `query` names.
///
/// An exact item ID wins outright. Otherwise every item whose ID starts with `query` (when
/// `query` has at least 8 characters, or at least 4 hex digits as Deadbolt short IDs do) and
/// every item whose name equals `query` case-insensitively are candidates together. Exactly one
/// candidate resolves; two or more fail closed with `AmbiguousItem`, so a short ID can never
/// silently shadow a title or the other way round.
pub fn resolve_item_in_list<'a, T: ItemCandidate>(
    items: &'a [T],
    query: &str,
) -> Result<&'a T, VaultError> {
    let query = query.trim();
    if query.is_empty() {
        return Err(VaultError::InvalidReference(
            "item reference must not be empty".to_owned(),
        ));
    }
    let exact: Vec<&T> = items
        .iter()
        .filter(|item| item.candidate_id() == query)
        .collect();
    match exact.as_slice() {
        [one] => return Ok(one),
        [] => {}
        [_, _, ..] => return Err(ambiguous(&exact)),
    }

    let query_chars = query.chars().count();
    let prefix_ok =
        query_chars >= 8 || (query_chars >= 4 && query.bytes().all(|b| b.is_ascii_hexdigit()));
    let query_lower = query.to_lowercase();
    let query_ascii_lower = query.to_ascii_lowercase();
    let found: Vec<&T> = items
        .iter()
        .filter(|item| {
            (prefix_ok
                && item
                    .candidate_id()
                    .to_ascii_lowercase()
                    .starts_with(&query_ascii_lower))
                || item.candidate_name().trim().to_lowercase() == query_lower
        })
        .collect();
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err(VaultError::NotFound(format!(
            "no item with ID, ID prefix, or name `{query}`"
        ))),
        [_, _, ..] => Err(ambiguous(&found)),
    }
}

fn ambiguous<T: ItemCandidate>(items: &[&T]) -> VaultError {
    let mut candidates: Vec<String> = items
        .iter()
        .map(|item| item.candidate_id().to_owned())
        .collect();
    candidates.sort();
    candidates.dedup();
    VaultError::AmbiguousItem { candidates }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn r(scheme: UriScheme, vault: Option<&str>, item: &str, field: &str) -> SecretUriRef {
        SecretUriRef {
            scheme,
            vault: vault.map(str::to_owned),
            item: item.to_owned(),
            field: field.to_owned(),
        }
    }

    #[test]
    fn parses_latch_references_with_and_without_vault() -> TestResult {
        assert_eq!(
            SecretUriRef::parse("latch://personal/OpenAI/password")?,
            r(UriScheme::Latch, Some("personal"), "OpenAI", "password")
        );
        assert_eq!(
            SecretUriRef::parse("  latch://OpenAI/field:api key ")?,
            r(UriScheme::Latch, None, "OpenAI", "field:api key")
        );
        assert_eq!(
            SecretUriRef::parse("latch://GitHub/totp")?,
            r(UriScheme::Latch, None, "GitHub", "totp")
        );
        assert_eq!(
            SecretUriRef::parse("latch://v/GitHub/username")?.selector()?,
            FieldSelector::Username
        );
        Ok(())
    }

    #[test]
    fn parses_deadbolt_references_with_bare_field_names() -> TestResult {
        assert_eq!(
            SecretUriRef::parse("deadbolt://personal/GitHub/token")?,
            r(
                UriScheme::Deadbolt,
                Some("personal"),
                "GitHub",
                "field:token"
            )
        );
        assert_eq!(
            SecretUriRef::parse("deadbolt://a1b2/password")?,
            r(UriScheme::Deadbolt, None, "a1b2", "password")
        );
        assert_eq!(
            SecretUriRef::parse("deadbolt://GitHub/otp")?.selector()?,
            FieldSelector::Totp
        );
        assert_eq!(
            SecretUriRef::parse("deadbolt://GitHub/field:token")?.field,
            "field:token"
        );
        Ok(())
    }

    #[test]
    fn percent_decoding_matches_deadbolt_and_round_trips() -> TestResult {
        let odd = SecretUriRef::parse("deadbolt://work/CI%2FCD key/api token")?;
        assert_eq!(
            odd,
            r(
                UriScheme::Deadbolt,
                Some("work"),
                "CI/CD key",
                "field:api token"
            )
        );
        let pct = SecretUriRef::parse("latch://100%25/field:a%2fb")?;
        assert_eq!(pct, r(UriScheme::Latch, None, "100%", "field:a/b"));
        assert_eq!(pct.to_string(), "latch://100%25/field:a%2Fb");
        assert_eq!(SecretUriRef::parse(&pct.to_string())?, pct);
        Ok(())
    }

    #[test]
    fn rejects_malformed_references() {
        for bad in [
            "",
            "GitHub/token",
            "op://vault/item/field",
            "latch:/GitHub/password",
            "LATCH://GitHub/password",
            "latch://GitHub",
            "latch://a/b/c/d",
            "latch://personal//password",
            "latch:///GitHub/password",
            "latch://GitHub/",
            "latch://  /password",
            "latch://Git%zzHub/password",
            "latch://Git%FFHub/password",
            "latch://Git%2/password",
            "latch://Git%00Hub/password",
            "latch://Git%0aHub/password",
            "latch://Git\tHub/password",
            "latch://GitHub/token",
            "latch://GitHub/field:",
            "latch://GitHub/field:%20",
            "deadbolt://GitHub",
            "deadbolt://a/b/c/d",
        ] {
            assert!(
                SecretUriRef::parse(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
        let long = format!("latch://{}/password", "a".repeat(MAX_REFERENCE_BYTES));
        assert!(SecretUriRef::parse(&long).is_err());
    }

    #[test]
    fn refuses_latch_metadata_fields() {
        for bad in [
            "latch://GitHub/field:latch.browser_fillable",
            "latch://GitHub/field:LATCH.anything",
            "latch://GitHub/field: latch.padded",
            "deadbolt://GitHub/latch.browser_fillable",
            "deadbolt://GitHub/Latch.x",
            "latch://GitHub/field:latch%2Ex",
        ] {
            let err = SecretUriRef::parse(bad);
            assert!(
                matches!(err, Err(VaultError::InvalidReference(ref m)) if m.contains("reserved")),
                "{bad:?}: {err:?}"
            );
        }
        // Only the exact `latch.` prefix is reserved.
        assert!(SecretUriRef::parse("latch://GitHub/field:latchkey").is_ok());
    }

    struct Item(&'static str, &'static str);

    impl ItemCandidate for Item {
        fn candidate_id(&self) -> &str {
            self.0
        }

        fn candidate_name(&self) -> &str {
            self.1
        }
    }

    const ITEMS: &[Item] = &[
        Item("3f2a9c01-aaaa-4bbb-8ccc-000000000001", "GitHub"),
        Item("3f2a9c02-aaaa-4bbb-8ccc-000000000002", "OpenAI"),
        Item("local-0123456789abcdef", "Notes"),
        Item("beef0000-0000-0000-0000-000000000003", "Stripe"),
        Item("c0ffee00-0000-0000-0000-000000000004", "beef"),
        Item("dup-1", "Twin"),
        Item("dup-2", "twin"),
    ];

    fn resolve(query: &str) -> Result<&'static str, VaultError> {
        resolve_item_in_list(ITEMS, query).map(|item| item.0)
    }

    #[test]
    fn resolves_by_exact_id_prefix_and_title() -> TestResult {
        assert_eq!(
            resolve("3f2a9c02-aaaa-4bbb-8ccc-000000000002")?,
            "3f2a9c02-aaaa-4bbb-8ccc-000000000002"
        );
        assert_eq!(resolve("3f2a9c02")?, "3f2a9c02-aaaa-4bbb-8ccc-000000000002");
        assert_eq!(resolve("3F2A9C01")?, "3f2a9c01-aaaa-4bbb-8ccc-000000000001");
        assert_eq!(resolve("local-01234")?, "local-0123456789abcdef");
        assert_eq!(resolve("c0ff")?, "c0ffee00-0000-0000-0000-000000000004");
        assert_eq!(resolve("github")?, "3f2a9c01-aaaa-4bbb-8ccc-000000000001");
        assert_eq!(resolve(" OpenAI ")?, "3f2a9c02-aaaa-4bbb-8ccc-000000000002");
        Ok(())
    }

    #[test]
    fn ambiguity_and_absence_fail_closed() {
        // A shared prefix names two items.
        assert!(matches!(
            resolve("3f2a9c0"),
            Err(VaultError::AmbiguousItem { ref candidates }) if candidates.len() == 2
        ));
        // Two titles differing only in case.
        assert!(matches!(
            resolve("TWIN"),
            Err(VaultError::AmbiguousItem { ref candidates })
                if candidates == &["dup-1".to_owned(), "dup-2".to_owned()]
        ));
        // A hex short ID of one item and the title of another never pick one silently.
        assert!(matches!(
            resolve("beef"),
            Err(VaultError::AmbiguousItem { ref candidates }) if candidates.len() == 2
        ));
        // Non-hex prefixes shorter than 8 characters are not prefixes.
        assert!(matches!(resolve("local-0"), Err(VaultError::NotFound(_))));
        assert!(matches!(resolve("3f2"), Err(VaultError::NotFound(_))));
        assert!(matches!(resolve("Nope"), Err(VaultError::NotFound(_))));
        assert!(matches!(
            resolve("  "),
            Err(VaultError::InvalidReference(_))
        ));
    }
}
