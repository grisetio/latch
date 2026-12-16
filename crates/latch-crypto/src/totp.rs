//! RFC 6238 TOTP generator and `otpauth://` URI parser.

use crate::CryptoError;
use crate::secret::SecretBytes;
use hmac::{Hmac, Mac as _};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::fmt;
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone)]
pub struct TotpConfig {
    secret: SecretBytes,
    algorithm: TotpAlgorithm,
    digits: u32,
    period: u64,
    issuer: Option<String>,
    account: Option<String>,
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &self.secret)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .finish()
    }
}

impl TotpConfig {
    pub fn new(
        secret: SecretBytes,
        algorithm: TotpAlgorithm,
        digits: u32,
        period: u64,
    ) -> Result<Self, CryptoError> {
        if secret.is_empty() {
            return Err(CryptoError::Totp(
                "TOTP secret must not be empty".to_owned(),
            ));
        }
        if !matches!(digits, 6 | 8) {
            return Err(CryptoError::Totp(format!(
                "unsupported TOTP digit count {digits} (expected 6 or 8)"
            )));
        }
        if period == 0 {
            return Err(CryptoError::Totp("TOTP period must be > 0".to_owned()));
        }
        Ok(Self {
            secret,
            algorithm,
            digits,
            period,
            issuer: None,
            account: None,
        })
    }

    /// Parses either an `otpauth://totp/...` URI or a raw Base32 secret (as Bitwarden stores).
    pub fn parse(input: &str) -> Result<Self, CryptoError> {
        let trimmed = input.trim();
        if trimmed.starts_with("otpauth://") {
            Self::from_otpauth_uri(trimmed)
        } else {
            let secret = decode_base32(trimmed)?;
            Self::new(secret, TotpAlgorithm::Sha1, 6, 30)
        }
    }

    pub fn from_otpauth_uri(uri: &str) -> Result<Self, CryptoError> {
        let parsed =
            Url::parse(uri).map_err(|e| CryptoError::Totp(format!("invalid otpauth URI: {e}")))?;
        if parsed.scheme() != "otpauth" {
            return Err(CryptoError::Totp("URI scheme must be otpauth".to_owned()));
        }
        if parsed.host_str() != Some("totp") {
            return Err(CryptoError::Totp(
                "only otpauth://totp URIs are supported".to_owned(),
            ));
        }

        let label = parsed.path().trim_start_matches('/');
        let (label_issuer, account) = match label.split_once(':') {
            Some((iss, acct)) => (Some(iss.to_owned()), Some(acct.to_owned())),
            None if !label.is_empty() => (None, Some(label.to_owned())),
            None => (None, None),
        };

        let mut secret_b32: Option<String> = None;
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut digits: u32 = 6;
        let mut period: u64 = 30;
        let mut query_issuer: Option<String> = None;

        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "secret" => secret_b32 = Some(v.into_owned()),
                "algorithm" => {
                    algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => TotpAlgorithm::Sha1,
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        other => {
                            return Err(CryptoError::Totp(format!(
                                "unsupported TOTP algorithm: {other}"
                            )));
                        }
                    };
                }
                "digits" => {
                    digits = v
                        .parse::<u32>()
                        .map_err(|_| CryptoError::Totp("invalid digits parameter".to_owned()))?;
                }
                "period" => {
                    period = v
                        .parse::<u64>()
                        .map_err(|_| CryptoError::Totp("invalid period parameter".to_owned()))?;
                }
                "issuer" => query_issuer = Some(v.into_owned()),
                _ => {}
            }
        }

        let secret_str = secret_b32
            .ok_or_else(|| CryptoError::Totp("otpauth URI missing secret parameter".to_owned()))?;
        let secret = decode_base32(&secret_str)?;
        let mut cfg = Self::new(secret, algorithm, digits, period)?;
        cfg.issuer = query_issuer.or(label_issuer);
        cfg.account = account;
        Ok(cfg)
    }

    pub fn algorithm(&self) -> TotpAlgorithm {
        self.algorithm
    }

    pub fn digits(&self) -> u32 {
        self.digits
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    pub fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    /// Seconds remaining in the current TOTP time step (always in `1..=period`).
    pub fn remaining_secs(&self, unix_secs: u64) -> u64 {
        self.period - (unix_secs % self.period)
    }

    /// Returns `Some(wait_secs)` if fewer than `min_remaining_secs` remain in the current window.
    pub fn wait_secs_if_near_expiry(&self, unix_secs: u64, min_remaining_secs: u64) -> Option<u64> {
        let rem = self.remaining_secs(unix_secs);
        (rem < min_remaining_secs).then_some(rem)
    }

    /// Generates the zero-padded TOTP code for the given Unix timestamp (seconds).
    pub fn generate_at(&self, unix_secs: u64) -> Result<String, CryptoError> {
        let counter = (unix_secs / self.period).to_be_bytes();
        let digest = match self.algorithm {
            TotpAlgorithm::Sha1 => {
                let mut mac = Hmac::<Sha1>::new_from_slice(self.secret.as_slice())
                    .map_err(|e| CryptoError::Totp(e.to_string()))?;
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }
            TotpAlgorithm::Sha256 => {
                let mut mac = Hmac::<Sha256>::new_from_slice(self.secret.as_slice())
                    .map_err(|e| CryptoError::Totp(e.to_string()))?;
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }
            TotpAlgorithm::Sha512 => {
                let mut mac = Hmac::<Sha512>::new_from_slice(self.secret.as_slice())
                    .map_err(|e| CryptoError::Totp(e.to_string()))?;
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }
        };

        let last_byte = *digest
            .last()
            .ok_or_else(|| CryptoError::Totp("empty HMAC digest".to_owned()))?;
        let offset = usize::from(last_byte & 0x0f);
        let Some(slice) = digest.get(offset..offset + 4) else {
            return Err(CryptoError::Totp("HMAC digest too short".to_owned()));
        };
        let binary = (u32::from(slice[0] & 0x7f) << 24)
            | (u32::from(slice[1]) << 16)
            | (u32::from(slice[2]) << 8)
            | u32::from(slice[3]);
        let modulus = 10u32.pow(self.digits);
        let code = binary % modulus;
        let width = usize::try_from(self.digits)
            .map_err(|_| CryptoError::Totp("digits overflow".to_owned()))?;
        Ok(format!("{code:0width$}"))
    }
}

/// Decodes RFC 4648 Base32 (case-insensitive, ignoring whitespace, dashes, and `=` padding).
fn decode_base32(input: &str) -> Result<SecretBytes, CryptoError> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for ch in input.bytes() {
        if ch.is_ascii_whitespace() || ch == b'-' || ch == b'=' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            b'A'..=b'Z' => u32::from(ch.to_ascii_uppercase() - b'A'),
            b'2'..=b'7' => u32::from(ch - b'2' + 26),
            _ => {
                return Err(CryptoError::Totp(format!(
                    "invalid Base32 character: 0x{ch:02x}"
                )));
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }

    if out.is_empty() {
        return Err(CryptoError::Totp("empty Base32 secret".to_owned()));
    }
    Ok(SecretBytes::new(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn rfc6238_test_vectors_sha1_sha256_sha512() -> TestResult {
        let sha1_secret = SecretBytes::from_slice(b"12345678901234567890");
        let sha256_secret = SecretBytes::from_slice(b"12345678901234567890123456789012");
        let sha512_secret = SecretBytes::from_slice(
            b"1234567890123456789012345678901234567890123456789012345678901234",
        );

        let totp1 = TotpConfig::new(sha1_secret, TotpAlgorithm::Sha1, 8, 30)?;
        let totp256 = TotpConfig::new(sha256_secret, TotpAlgorithm::Sha256, 8, 30)?;
        let totp512 = TotpConfig::new(sha512_secret, TotpAlgorithm::Sha512, 8, 30)?;

        // RFC 6238 Appendix B test vectors
        assert_eq!(totp1.generate_at(59)?, "94287082");
        assert_eq!(totp256.generate_at(59)?, "46119246");
        assert_eq!(totp512.generate_at(59)?, "90693936");

        assert_eq!(totp1.generate_at(1_111_111_109)?, "07081804");
        assert_eq!(totp256.generate_at(1_111_111_109)?, "68084774");
        assert_eq!(totp512.generate_at(1_111_111_109)?, "25091201");

        assert_eq!(totp1.generate_at(1_234_567_890)?, "89005924");
        assert_eq!(totp256.generate_at(1_234_567_890)?, "91819424");
        assert_eq!(totp512.generate_at(1_234_567_890)?, "93441116");
        Ok(())
    }

    #[test]
    fn otpauth_uri_parsing_and_remaining_secs() -> TestResult {
        let uri = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=6&period=30";
        let cfg = TotpConfig::parse(uri)?;
        assert_eq!(cfg.algorithm(), TotpAlgorithm::Sha256);
        assert_eq!(cfg.digits(), 6);
        assert_eq!(cfg.period(), 30);
        assert_eq!(cfg.issuer(), Some("Example"));
        assert_eq!(cfg.account(), Some("alice@example.com"));
        assert!(!format!("{cfg:?}").contains("JBSWY3DPEHPK3PXP"));

        assert_eq!(cfg.remaining_secs(0), 30);
        assert_eq!(cfg.remaining_secs(26), 4);
        assert_eq!(cfg.wait_secs_if_near_expiry(26, 5), Some(4));
        assert_eq!(cfg.wait_secs_if_near_expiry(25, 5), None);
        Ok(())
    }
}
