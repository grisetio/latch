//! Shared wire protocol, capability metadata, and hardware approval verifier for `latch`.

pub mod approval;
pub mod b64;
pub mod betake;
pub mod capability;
pub mod rpc;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_NDJSON_LINE_BYTES: usize = 65_536;
pub const MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub use approval::{
    ApprovalResponse, AttestationSummary, CapabilityApprovalPayload, CapabilityApprovalSpec,
    EnrolledKey, HostInfo, KeyFile, LATCH_CAPABILITY_CONTEXT, MAX_APPROVAL_PAYLOAD_BYTES,
    T3_ELEVATION_CONTEXT, VerifyError, WebauthnAssertion, WebauthnBinding, WebauthnFailure,
    check_webauthn_with_context, comparison_code, is_key_id, key_id, load_keys_dir, parse_key_file,
    signed_message, verify_capability, verify_elevation, verify_with_context, webauthn_challenge,
    webauthn_site,
};
pub use betake::{
    BetakeRequest, BlindFillStatus, CookieReadRequest, CookieReadResponse, CookieReadSuccess,
    DomainCookie, FillFailureCode, FillFailureResponse, ItemCandidate, ListForOriginRequest,
    ListForOriginResponse, OriginItemSummary, ResolveFillRequest, ResolveFillResponse,
    ResolveFillSuccess, ResolvePasskeyRequest, ResolvePasskeyResponse, ResolvePasskeySuccess,
    ResolvedFillValues,
};
pub use capability::{ApprovalTier, CapId, CapVerb, CatalogEntry, LeaseSummary, PendingState};
pub use rpc::{
    AdminEnvelope, AdminRequest, AdminResponse, AdminResponsePayload, AgentEnvelope, AgentRequest,
    AgentResponse, AgentResponsePayload, BackupMaterial, BitwardenSyncCredentials, DecisionCode,
    DestructiveAction, HandoverBackupTargetSummary, HandoverManifest, MigratedCipherSummary,
    ProtocolError, RedactedExecEnv, UnlockMaterial, VaultItemKind, VaultItemSummary,
    decode_ndjson_line, decode_ndjson_line_with_limit, encode_ndjson_line,
    encode_ndjson_line_with_limit, format_latch_error,
};
