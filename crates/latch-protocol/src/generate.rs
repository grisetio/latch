//! Value-free specs for blind credential and identity generation on `agent.sock`.
//!
//! These types only describe how latchd should generate a value; none of them ever carries a
//! generated password or secret. Every struct and tagged enum rejects unknown fields, because
//! `AgentEnvelope` flattens its request and would otherwise silently drop a misspelled option.

use crate::capability::ApprovalTier;
use serde::{Deserialize, Serialize};

/// Named password policies for `generate_login`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordPreset {
    Default,
    Strong,
    Alnum,
    Legacy16,
    Passphrase,
}

/// Named secret policies for `generate_secret`; `Token` is random bytes in a text encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPreset {
    Default,
    Strong,
    Alnum,
    Legacy16,
    Passphrase,
    Token,
}

/// Text encoding for a random byte secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteEncoding {
    Hex,
    Base64url,
}

/// How passphrase words are capitalized.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassphraseCapitalize {
    None,
    #[default]
    Title,
    Random,
}

/// Character-class password policy. Every absent field takes the broker default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RandomPasswordSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowercase: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uppercase: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digits: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbols: Option<bool>,
    /// Replaces the default symbol alphabet when `symbols` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_set: Option<String>,
    /// Characters removed from every enabled class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avoid_ambiguous: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_lowercase: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_uppercase: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_digits: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_symbols: Option<u8>,
}

/// Word-list passphrase policy. Every absent field takes the broker default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassphraseSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub words: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capitalize: Option<PassphraseCapitalize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_number: Option<bool>,
}

/// Password policy for `generate_login`, selected by `mode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum PasswordSpec {
    Random(RandomPasswordSpec),
    Passphrase(PassphraseSpec),
    Preset { preset: PasswordPreset },
}

/// Secret policy for `generate_secret`, selected by `mode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretSpec {
    Random(RandomPasswordSpec),
    Passphrase(PassphraseSpec),
    Bytes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bytes: Option<u16>,
        encoding: ByteEncoding,
    },
    Preset {
        preset: SecretPreset,
    },
}

/// How the login username is chosen, selected by `mode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum UsernameSpec {
    Literal {
        value: String,
    },
    Words {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        words: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        digits: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        separator: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_len: Option<u8>,
    },
    Handle {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length: Option<u8>,
    },
}

/// How the login email is chosen, selected by `mode`. `Provider` mints a forwarding alias.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum EmailSpec {
    Literal {
        value: String,
    },
    Provider {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
    },
}

/// Which generated identifier the site's login form takes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginIdentifierSlot {
    #[default]
    Username,
    Email,
}

/// Value-free description of a configured email alias provider (NEVER contains its API token).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasProviderSummary {
    pub id: String,
    pub kind: String,
    pub external: bool,
    pub default: bool,
    pub approval_tier: ApprovalTier,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    pub ready: bool,
    /// Value-free reason the provider is not ready, such as `missing_vault_secret`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
}
