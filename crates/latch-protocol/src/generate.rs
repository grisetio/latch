use crate::capability::ApprovalTier;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordPreset {
    Default,
    Strong,
    Alnum,
    Legacy16,
    Passphrase,
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteEncoding {
    Hex,
    Base64url,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassphraseCapitalize {
    None,
    #[default]
    Title,
    Random,
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_set: Option<String>,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum PasswordSpec {
    Random(RandomPasswordSpec),
    Passphrase(PassphraseSpec),
    Preset { preset: PasswordPreset },
}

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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginIdentifierSlot {
    #[default]
    Username,
    Email,
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
}
