//! Locate credentials before selecting a route or spending its lease.

use bytes::Bytes;
use http::{
    HeaderMap, HeaderValue,
    header::{CONTENT_LENGTH, CONTENT_TYPE},
};
use latch_policy::InjectionSlot;
use percent_encoding::percent_decode;
use serde_json::Value;

#[derive(Clone, Copy)]
pub(super) struct Placeholder<'a> {
    pub slot: &'a InjectionSlot,
    pub raw: &'a str,
}

#[derive(Debug)]
pub(super) struct Misplaced;

/// A validated occurrence. Reuse its exact byte range for injection, so the
/// credential is never searched for again with a variable-time string matcher.
#[derive(Clone, Copy)]
pub(super) struct Located<'a> {
    pub slot: &'a InjectionSlot,
    start: usize,
    end: usize,
}

impl Located<'_> {
    pub fn replace(&self, value: &str, secret: &str) -> Result<String, Misplaced> {
        let before = value.get(..self.start).ok_or(Misplaced)?;
        let after = value.get(self.end..).ok_or(Misplaced)?;
        Ok(format!("{before}{secret}{after}"))
    }

    pub fn replace_body(
        &self,
        headers: &mut HeaderMap,
        body: &[u8],
        secret: &str,
    ) -> Result<Bytes, Misplaced> {
        let InjectionSlot::BodyField(field) = self.slot else {
            return Err(Misplaced);
        };
        let media = media_type(headers);
        let bytes = if media == "application/json" || media.ends_with("+json") {
            let mut json: Value = serde_json::from_slice(body).map_err(|_| Misplaced)?;
            let Some(Value::String(value)) = json.get_mut(field) else {
                return Err(Misplaced);
            };
            *value = self.replace(value, secret)?;
            serde_json::to_vec(&json).map_err(|_| Misplaced)?
        } else if media == "application/x-www-form-urlencoded" {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (key, value) in url::form_urlencoded::parse(body) {
                if key == *field {
                    serializer.append_pair(&key, &self.replace(&value, secret)?);
                } else {
                    serializer.append_pair(&key, &value);
                }
            }
            serializer.finish().into_bytes()
        } else {
            return Err(Misplaced);
        };
        headers.insert(CONTENT_LENGTH, HeaderValue::from(bytes.len()));
        Ok(Bytes::from(bytes))
    }
}

#[derive(Default)]
struct Matches {
    count: usize,
    // Used only when the count is exactly one.
    offset: usize,
}

// Scan every candidate and every byte, including after a match. The placeholder
// can be embedded in a Bearer value or in a synthetic SigV4 Credential scope.
fn scan(input: &[u8], needle: &[u8]) -> Matches {
    let mut matches = Matches::default();
    if needle.is_empty() || input.len() < needle.len() {
        return matches;
    }
    // Shift-And tracks all partial matches in one word for typical run keys.
    // Build the table in byte order so only public input indexes it.
    if input.len() >= 4096 && needle.len() <= 64 {
        let mut masks = [0u64; 256];
        for (byte, mask) in (0u8..=255).zip(&mut masks) {
            for (i, &expected) in needle.iter().enumerate() {
                *mask |= u64::from(byte == expected) << i;
            }
        }
        let mut active = 0u64;
        for (i, &byte) in input.iter().enumerate() {
            active = ((active << 1) | 1) & masks[usize::from(byte)];
            let hit = (active >> (needle.len() - 1)) as usize;
            matches.count += hit;
            matches.offset |= hit * (i + 1).saturating_sub(needle.len());
        }
    } else {
        for (i, window) in input.windows(needle.len()).enumerate() {
            let diff = window
                .iter()
                .zip(needle)
                .fold(0u8, |diff, (a, b)| diff | (a ^ b));
            let hit = usize::from(std::hint::black_box(diff) == 0);
            matches.count += hit;
            matches.offset |= hit * i;
        }
    }
    matches
}

fn occurrences(input: &[u8], needle: &[u8]) -> usize {
    scan(input, needle).count
}

fn contains_encoded(input: &[u8], needle: &[u8]) -> bool {
    let literal = occurrences(input, needle) != 0;
    if input.contains(&b'%') {
        let decoded: Vec<_> = percent_decode(input).collect();
        return literal | (occurrences(&decoded, needle) != 0);
    }
    literal
}

fn json_contains(value: &Value, needle: &[u8]) -> bool {
    match value {
        Value::String(s) => contains_encoded(s.as_bytes(), needle),
        Value::Array(values) => values.iter().any(|v| json_contains(v, needle)),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| contains_encoded(k.as_bytes(), needle) || json_contains(v, needle)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn media_type(headers: &HeaderMap) -> String {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

impl<'a> Placeholder<'a> {
    fn locate(&self, value: &[u8]) -> Result<Option<Located<'a>>, Misplaced> {
        let matches = scan(value, self.raw.as_bytes());
        match matches.count {
            0 => Ok(None),
            1 => Ok(Some(Located {
                slot: self.slot,
                start: matches.offset,
                end: matches.offset + self.raw.len(),
            })),
            _ => Err(Misplaced),
        }
    }

    /// Only one occurrence in the specified slot is valid. Absence is distinct
    /// from misplacement so that routes can share an upstream.
    pub fn check(
        &self,
        headers: &HeaderMap,
        path: &str,
        body: &[u8],
    ) -> Result<Option<Located<'a>>, Misplaced> {
        let needle = self.raw.as_bytes();
        if needle.is_empty() || contains_encoded(path.as_bytes(), needle) {
            return Err(Misplaced);
        }
        let mut found = None;
        for (name, value) in headers {
            if occurrences(name.as_str().as_bytes(), needle) != 0 {
                return Err(Misplaced);
            }
            if matches!(self.slot, InjectionSlot::Header(h) if name.as_str().eq_ignore_ascii_case(h))
            {
                if headers.get_all(name).iter().count() != 1 {
                    return Err(Misplaced);
                }
                found = self.locate(value.as_bytes())?;
            } else if contains_encoded(value.as_bytes(), needle) {
                return Err(Misplaced);
            }
        }
        if body.is_empty() {
            return Ok(found);
        }
        let field = match self.slot {
            InjectionSlot::Header(_) => None,
            InjectionSlot::BodyField(field) => Some(field.as_str()),
        };
        let media = media_type(headers);
        if field.is_none() && contains_encoded(body, needle) {
            return Err(Misplaced);
        }
        if media == "application/json" || media.ends_with("+json") {
            if field.is_none() && !body.contains(&b'\\') {
                return Ok(found);
            }
            let mut value: Value = serde_json::from_slice(body).map_err(|_| Misplaced)?;
            if let Some(field) = field
                && let Some(Value::String(target)) = value.get_mut(field)
            {
                found = self.locate(target.as_bytes())?;
                target.clear();
            }
            if json_contains(&value, needle)
                || occurrences(body, needle) > usize::from(found.is_some())
            {
                return Err(Misplaced);
            }
        } else if let Some(field) = field
            && media == "application/x-www-form-urlencoded"
        {
            let mut seen = false;
            for (key, value) in url::form_urlencoded::parse(body) {
                if occurrences(key.as_bytes(), needle) != 0 {
                    return Err(Misplaced);
                }
                if key == field {
                    if seen {
                        return Err(Misplaced);
                    }
                    seen = true;
                    found = self.locate(value.as_bytes())?;
                } else if occurrences(value.as_bytes(), needle) != 0 {
                    return Err(Misplaced);
                }
            }
        } else if field.is_some() && contains_encoded(body, needle) {
            return Err(Misplaced);
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_overlapping_and_boundary_matches_in_binary_bodies() {
        for size in [4095, 4096, 4097] {
            for length in [1, 2, 45, 64, 65] {
                let mut input = vec![0u8; size - 2 * length];
                let needle = vec![255; length];
                input.extend_from_slice(&needle);
                assert_eq!(scan(&input, &needle).offset, size - 2 * length);
                input.extend_from_slice(&needle);
                assert_eq!(occurrences(&input, &needle), length + 1);
                input.reverse();
                assert_eq!(occurrences(&input, &needle), length + 1);
            }
        }
    }

    #[test]
    fn validates_decoded_body_fields_and_rejects_misplacement() {
        let mut headers = HeaderMap::new();
        let slot = InjectionSlot::BodyField("key".into());
        let marker = Placeholder {
            slot: &slot,
            raw: "ph-key",
        };
        for (media, valid, invalid) in [
            (
                "application/json",
                r#"{"key":"ph-\u006bey"}"#,
                r#"{"key":"ph-key","outer":[{"k":"ph-\u006bey"}]}"#,
            ),
            (
                "application/x-www-form-urlencoded",
                "key=ph%2Dkey",
                "key=ph-key&outer=ph%2Dkey",
            ),
        ] {
            headers.insert(CONTENT_TYPE, http::HeaderValue::from_static(media));
            assert!(matches!(
                marker.check(&headers, "/", valid.as_bytes()),
                Ok(Some(_))
            ));
            assert!(marker.check(&headers, "/", invalid.as_bytes()).is_err());
            headers.insert("other", http::HeaderValue::from_static("ph-key"));
            assert!(marker.check(&headers, "/", valid.as_bytes()).is_err());
            headers.remove("other");
        }
    }
}
