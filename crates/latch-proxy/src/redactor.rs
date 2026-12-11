//! Secret value registry, outbound real-value leak scanner, and chunk-safe streaming response redactor.

use crate::ProxyError;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use latch_crypto::secret::SecretString;
use latch_policy::InjectionSlot;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::collections::HashSet;
use zeroize::Zeroize as _;

const MIN_SECRET_SCAN_LEN: usize = 6;

#[derive(Clone)]
struct RegisteredSecret {
    id: String,
    raw: SecretString,
    variants: Vec<Vec<u8>>,
    runtime: bool,
}

/// Holds all known real secret values currently in memory along with their encoded variants
/// (raw, URL-encoded, padded/unpadded base64, base64url, JSON-escaped) for outbound leak
/// blocking and streaming response redaction.
#[derive(Clone, Default)]
pub struct SecretRegistry {
    secrets: Vec<RegisteredSecret>,
}

impl std::fmt::Debug for SecretRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretRegistry")
            .field("registered_count", &self.secrets.len())
            .finish()
    }
}

impl SecretRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        for entry in &mut self.secrets {
            for v in &mut entry.variants {
                v.zeroize();
            }
        }
        self.secrets.clear();
    }

    pub fn register(&mut self, id: impl Into<String>, value: &SecretString) {
        self.register_inner(id, value, false);
    }

    /// Registers a runtime-minted or captured secret (GitHub App token, Tailscale token,
    /// captured OAuth token, or brokered cookie) that persists across static binding rebuilds
    /// until `clear()` is called on vault lock.
    pub fn register_runtime(&mut self, id: impl Into<String>, value: &SecretString) {
        self.register_inner(id, value, true);
    }

    fn register_inner(&mut self, id: impl Into<String>, value: &SecretString, runtime: bool) {
        if value.len() < MIN_SECRET_SCAN_LEN {
            return;
        }
        let id = id.into();
        if let Some(existing) = self
            .secrets
            .iter_mut()
            .find(|s| s.id == id && s.raw == *value)
        {
            existing.runtime |= runtime;
            return;
        }
        let variants = compute_secret_variants(value.as_str());
        self.secrets.push(RegisteredSecret {
            id,
            raw: value.clone(),
            variants,
            runtime,
        });
    }

    /// Replaces static vault-bound secrets while preserving all runtime-minted/captured secrets.
    pub fn replace_static_from(&mut self, mut static_registry: SecretRegistry) {
        let mut preserved: Vec<RegisteredSecret> = Vec::new();
        for entry in self.secrets.drain(..) {
            if entry.runtime {
                preserved.push(entry);
            } else {
                let mut e = entry;
                for v in &mut e.variants {
                    v.zeroize();
                }
            }
        }
        self.secrets = std::mem::take(&mut static_registry.secrets);
        for rt in preserved {
            if !self
                .secrets
                .iter()
                .any(|s| s.id == rt.id && s.raw == rt.raw)
            {
                self.secrets.push(rt);
            }
        }
    }

    pub fn register_str(&mut self, id: impl Into<String>, value: &str) {
        self.register(id, &SecretString::from(value));
    }

    pub fn all_needles(&self) -> Vec<Vec<u8>> {
        let mut needles: Vec<Vec<u8>> = Vec::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        for s in &self.secrets {
            for v in &s.variants {
                if v.len() >= MIN_SECRET_SCAN_LEN && seen.insert(v.clone()) {
                    needles.push(v.clone());
                }
            }
        }
        // Longest needles first so overlapping encoded/raw forms mask completely.
        needles.sort_by_key(|a| std::cmp::Reverse(a.len()));
        needles
    }

    pub fn streaming_redactor(&self) -> StreamingRedactor {
        StreamingRedactor::new(self.all_needles())
    }
}

/// Computes all detectable encodings of a secret:
/// raw, URL-encoded (upper & lower hex), unpadded & padded standard base64,
/// unpadded base64url, and JSON-escaped string body.
pub fn compute_secret_variants(raw: &str) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut push_unique = |bytes: Vec<u8>| {
        if bytes.len() >= MIN_SECRET_SCAN_LEN && !out.contains(&bytes) {
            out.push(bytes);
        }
    };

    let raw_bytes = raw.as_bytes();
    push_unique(raw_bytes.to_vec());

    // URL-encoded (RFC 3986 uppercase hex and lowercase hex)
    let pct_upper = utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string();
    let pct_lower = lowercase_percent_escapes(&pct_upper);
    push_unique(pct_upper.into_bytes());
    push_unique(pct_lower.into_bytes());

    // Unpadded base64, padded base64, and base64url
    push_unique(STANDARD_NO_PAD.encode(raw_bytes).into_bytes());
    push_unique(STANDARD.encode(raw_bytes).into_bytes());
    push_unique(URL_SAFE_NO_PAD.encode(raw_bytes).into_bytes());

    // JSON-escaped form (strip outer quotes from serde_json::to_string)
    if let Ok(json_quoted) = serde_json::to_string(raw)
        && let Some(inner) = json_quoted
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
    {
        push_unique(inner.as_bytes().to_vec());
    }

    out
}

fn lowercase_percent_escapes(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out = String::with_capacity(encoded.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(hex_slice) = bytes.get(i + 1..i + 3)
        {
            out.push('%');
            out.push((hex_slice[0] as char).to_ascii_lowercase());
            out.push((hex_slice[1] as char).to_ascii_lowercase());
            i += 3;
            continue;
        }
        if let Some(&b) = bytes.get(i) {
            out.push(b as char);
        }
        i += 1;
    }
    out
}

/// Scans an outbound HTTP request (URI, headers, body) BEFORE injection to block any attempt
/// by an agent to exfiltrate a known real secret to a disallowed host or non-bound header slot.
pub fn scan_outbound_for_leaks(
    registry: &SecretRegistry,
    dest_host: &str,
    uri: &str,
    headers: &[(String, String)],
    body: &[u8],
    allowed_secret_ids: &HashSet<String>,
    allowed_slot: Option<&InjectionSlot>,
) -> Result<(), ProxyError> {
    let uri_bytes = uri.as_bytes();
    for secret in &registry.secrets {
        let secret_permitted_here = allowed_secret_ids.contains(&secret.id);

        // URI/query is never an allowed injection slot
        for variant in &secret.variants {
            if contains_subslice(uri_bytes, variant) {
                return Err(ProxyError::SecretLeakBlocked(format!(
                    "real secret `{}` detected in outbound URI to `{dest_host}`",
                    secret.id
                )));
            }
        }

        // Headers
        for (name, val) in headers {
            let slot_allowed = secret_permitted_here
                && matches!(allowed_slot, Some(InjectionSlot::Header(h)) if h.eq_ignore_ascii_case(name));
            if slot_allowed {
                continue;
            }
            let val_bytes = val.as_bytes();
            for variant in &secret.variants {
                if contains_subslice(val_bytes, variant) {
                    return Err(ProxyError::SecretLeakBlocked(format!(
                        "real secret `{}` detected in disallowed header `{name}` targeting `{dest_host}`",
                        secret.id
                    )));
                }
            }
        }

        // Body
        let body_allowed =
            secret_permitted_here && matches!(allowed_slot, Some(InjectionSlot::BodyField(_)));
        if !body_allowed && !body.is_empty() {
            for variant in &secret.variants {
                if contains_subslice(body, variant) {
                    return Err(ProxyError::SecretLeakBlocked(format!(
                        "real secret `{}` detected in outbound request body targeting `{dest_host}`",
                        secret.id
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Chunk-safe streaming response redactor.
/// Replaces every registered secret variant with an equal-length run of `*` bytes,
/// holding back `max_needle_len - 1` trailing bytes across chunks so secrets split across
/// chunk boundaries never leak.
pub struct StreamingRedactor {
    needles: Vec<Vec<u8>>,
    max_needle_len: usize,
    pending: Vec<u8>,
}

impl StreamingRedactor {
    pub fn new(mut needles: Vec<Vec<u8>>) -> Self {
        needles.retain(|n| !n.is_empty());
        needles.sort_by_key(|a| std::cmp::Reverse(a.len()));
        needles.dedup();
        let max_needle_len = needles.iter().map(Vec::len).max().unwrap_or(0);
        Self {
            needles,
            max_needle_len,
            pending: Vec::new(),
        }
    }

    pub fn from_raw_secrets(secrets: &[String]) -> Self {
        let mut reg = SecretRegistry::new();
        for (idx, s) in secrets.iter().enumerate() {
            reg.register_str(format!("s{idx}"), s);
        }
        reg.streaming_redactor()
    }

    /// Processes an incoming chunk and returns the safe redacted prefix ready to flush.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.needles.is_empty() {
            return chunk.to_vec();
        }
        self.pending.extend_from_slice(chunk);
        mask_in_place(&mut self.pending, &self.needles);

        let keep = self.max_needle_len.saturating_sub(1);
        if self.pending.len() <= keep {
            return Vec::new();
        }
        let emit_len = self.pending.len() - keep;
        self.pending.drain(..emit_len).collect()
    }

    /// Flushes any buffered bytes when an idle timeout fires (for interactive CLI tail hold)
    /// without zeroizing the redactor, masking any completed matches first.
    pub fn flush_idle(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        mask_in_place(&mut self.pending, &self.needles);
        std::mem::take(&mut self.pending)
    }

    /// Finalizes the stream at EOF, masking and returning all remaining buffered bytes.
    pub fn finish(&mut self) -> Vec<u8> {
        let out = self.flush_idle();
        self.pending.zeroize();
        out
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }
}

impl Drop for StreamingRedactor {
    fn drop(&mut self) {
        self.pending.zeroize();
        for needle in &mut self.needles {
            needle.zeroize();
        }
    }
}

fn mask_in_place(buf: &mut [u8], needles: &[Vec<u8>]) {
    for needle in needles {
        let nlen = needle.len();
        if nlen == 0 || buf.len() < nlen {
            continue;
        }
        let mut i = 0usize;
        while i + nlen <= buf.len() {
            if let Some(window) = buf.get(i..i + nlen)
                && window == needle.as_slice()
            {
                if let Some(target) = buf.get_mut(i..i + nlen) {
                    target.fill(b'*');
                }
                i += nlen;
                continue;
            }
            i += 1;
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_redactor_masks_raw_url_base64_and_json_across_tiny_chunks() {
        let secret = "sk-live/abc+123\"xyz";
        let mut reg = SecretRegistry::new();
        reg.register_str("api", secret);

        let url_enc = utf8_percent_encode(secret, NON_ALPHANUMERIC).to_string();
        let b64_nopad = STANDARD_NO_PAD.encode(secret.as_bytes());
        let json_esc = serde_json::to_string(secret)
            .unwrap_or_default()
            .trim_matches('"')
            .to_owned();

        let payload = format!("raw={secret} url={url_enc} b64={b64_nopad} json={json_esc} tail");
        let mut redactor = reg.streaming_redactor();
        let mut output = Vec::new();
        // Feed 2 bytes at a time to stress chunk boundaries
        for chunk in payload.as_bytes().chunks(2) {
            output.extend_from_slice(&redactor.push_chunk(chunk));
        }
        output.extend_from_slice(&redactor.finish());

        let redacted = String::from_utf8(output).unwrap_or_default();
        assert_eq!(redacted.len(), payload.len());
        assert!(!redacted.contains("sk-live"));
        assert!(!redacted.contains(&url_enc));
        assert!(!redacted.contains(&b64_nopad));
        assert!(!redacted.contains(&json_esc));
        assert!(redacted.contains(&"*".repeat(secret.len())));
        assert!(redacted.ends_with(" tail"));
    }

    #[test]
    fn outbound_leak_scanner_blocks_secret_to_wrong_host_or_slot() {
        let mut reg = SecretRegistry::new();
        reg.register_str("cf", "cf-super-secret-token-999");

        // Blocked on attacker host in header
        let res = scan_outbound_for_leaks(
            &reg,
            "evil.example.com",
            "https://evil.example.com/steal",
            &[("X-Leak".to_owned(), "cf-super-secret-token-999".to_owned())],
            b"",
            &HashSet::new(),
            None,
        );
        assert!(matches!(res, Err(ProxyError::SecretLeakBlocked(_))));

        // Blocked in query string even if secret is permitted in Authorization header
        let allowed = HashSet::from(["cf".to_owned()]);
        let res2 = scan_outbound_for_leaks(
            &reg,
            "api.cloudflare.com",
            "https://api.cloudflare.com/zones?tok=cf-super-secret-token-999",
            &[],
            b"",
            &allowed,
            Some(&InjectionSlot::Header("Authorization".to_owned())),
        );
        assert!(matches!(res2, Err(ProxyError::SecretLeakBlocked(_))));

        // Allowed ONLY in bound header slot for permitted secret
        let res3 = scan_outbound_for_leaks(
            &reg,
            "api.cloudflare.com",
            "https://api.cloudflare.com/zones",
            &[(
                "Authorization".to_owned(),
                "Bearer cf-super-secret-token-999".to_owned(),
            )],
            b"",
            &allowed,
            Some(&InjectionSlot::Header("Authorization".to_owned())),
        );
        assert!(res3.is_ok());
    }
}
