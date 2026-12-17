//! Wire protocol, capability model, and hardware approval verification for the Latch agent
//! authentication standard. The normative description lives in `docs/STANDARD.md`.

pub mod approval;
pub mod b64;
pub mod browser;
pub mod capability;
pub mod generate;
pub mod rpc;
pub mod vault_exec;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_NDJSON_LINE_BYTES: usize = 65_536;
pub const MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Default comma-separated list of environment variables that carry an agent session ID, in
/// priority order. Clients read it when `LATCH_SESSION_ENV_VARS` is unset.
pub const DEFAULT_SESSION_ENV_VARS: &str = "SESSION_ID";

pub use approval::{
    ApprovalResponse, ApproverTransportMessage, ApproverTransportRequest, ApproverTransportResult,
    AttestationSummary, CapabilityApprovalPayload, CapabilityApprovalSpec, EnrolledKey, HostInfo,
    KeyFile, LATCH_CAPABILITY_CONTEXT, MAX_APPROVAL_PAYLOAD_BYTES, VerifyError, WebauthnAssertion,
    WebauthnBinding, WebauthnFailure, check_webauthn_with_context, comparison_code, is_key_id,
    key_id, load_keys_dir, parse_key_file, signed_message, verify_capability, verify_with_context,
    webauthn_challenge, webauthn_site,
};
pub use browser::{
    BrowserAckResponse, BrowserAckSuccess, BrowserFillState, BrowserHostHelloRequest,
    BrowserHostHelloResponse, BrowserHostHelloSuccess, BrowserLoginReportRequest, BrowserRequest,
    BrowserServerMessage, BrowserTabCandidate, CaptureCheckRequest, CaptureCheckResponse,
    CaptureCheckSuccess, CaptureSecretRequest, CaptureSecretResponse, CaptureSecretSuccess,
    CookieReadRequest, CookieReadResponse, CookieReadSuccess, DomainCookie, FillFailureCode,
    FillFailureResponse, ItemCandidate, ListForOriginRequest, ListForOriginResponse,
    OriginItemSummary, OriginPasskeySummary, ResolveFillRequest, ResolveFillResponse,
    ResolveFillSuccess, ResolvedFillValues, SignPasskeyRequest, SignPasskeyResponse,
    SignPasskeySuccess, deserialize_ok_response,
};
pub use capability::{
    ApprovalTier, AuthScheme, AuthSchemeError, CapId, CapVerb, CatalogEntry, LeaseSummary,
    PendingState,
};
pub use generate::{
    AliasProviderSummary, ByteEncoding, EmailSpec, LoginIdentifierSlot, PassphraseCapitalize,
    PassphraseSpec, PasswordPreset, PasswordSpec, RandomPasswordSpec, SecretPreset, SecretSpec,
    UsernameSpec,
};
pub use rpc::{
    AdhocRouteSpec, AdminEnvelope, AdminRequest, AdminResponse, AdminResponsePayload,
    AgentEnvelope, AgentRequest, AgentResponse, AgentResponsePayload, AliasProviderOnboardRequest,
    BackupMaterial, BitwardenSyncCredentials, CaptureSummary, DecisionCode, DestructiveAction,
    EnvRefSpec, HandoverBackupTargetSummary, HandoverManifest, HttpRunMode, InjectTarget,
    InjectTargetError, MigratedCipherSummary, ProtocolError, RedactedCredential, RedactedExecEnv,
    RedactedInjectValues, RunOpenedPayload, UnlockMaterial, VaultDeleteOutcome, VaultDeletePlan,
    VaultDeleteResult, VaultItemKind, VaultItemListEntry, VaultItemSummary, decode_ndjson_line,
    decode_ndjson_line_with_limit, encode_ndjson_line, encode_ndjson_line_with_limit,
    format_latch_error,
};
pub use vault_exec::{
    VAULT_EXEC_PROTOCOL_VERSION, VaultExecError, VaultExecListItem, VaultExecOp, VaultExecRequest,
    VaultExecResponse, VaultExecValueKind,
};
