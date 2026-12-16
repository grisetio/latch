//! Vault provider plane: a neutral item model, `latch://` / `deadbolt://` secret references,
//! and closed, enum-dispatched providers (`local`, `bitwarden`, `deadbolt`, `exec`).
//!
//! Mirrored providers (`local`, `bitwarden`) keep items in Latch's encrypted `VaultStore`. Live
//! providers (`deadbolt`, `exec`) are queried on demand and never write a value to Latch's disk.

pub mod bitwarden;
pub mod deadbolt;
pub mod error;
pub mod exec;
pub mod local;
mod mirror;
pub mod model;
pub mod provider;
pub mod uri;

pub use bitwarden::{BitwardenItemMeta, BitwardenProviderConfig, BitwardenVaultProvider};
pub use deadbolt::{
    DEADBOLT_PROTOCOL_VERSION, DeadboltProviderConfig, DeadboltStatus, DeadboltVaultProvider,
    default_socket_path,
};
pub use error::VaultError;
pub use exec::{ExecProviderConfig, ExecVaultProvider};
pub use local::LocalVaultProvider;
pub use mirror::{LOCAL_PROVIDER_META, SharedVaultStore, decode_row, write_local_row};
pub use model::{
    BROWSER_FILLABLE_FIELD, CreateItemRequest, ItemCandidate, LATCH_METADATA_FIELD_PREFIX,
    NeutralField, NeutralItem, NeutralItemMeta, NeutralLogin, NeutralPasskey, PasskeySignRequest,
    PasskeySignature, ResolvePurpose, ResolvedField, VaultCapabilities, VaultStorageMode,
    is_latch_metadata_field,
};
pub use provider::{ServiceCredentialCheck, VaultProvider, VaultRegistry};
pub use uri::{FieldSelector, SecretUriRef, UriScheme, resolve_item_in_list};
