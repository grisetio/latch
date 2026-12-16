//! Capability lease management, strict HTTP/origin policy matchers, and hash-chained audit logging.

pub mod audit;
pub mod cap_table;
pub mod error;
pub mod matcher;

pub use audit::{AuditEvent, AuditLedger, AuditRecord, AuditVerifyError, AuditVerifySummary};
pub use cap_table::{
    ApprovalPromptCheck, AuthorizedLease, BrowserFillBinding, CapTable, CaptureBinding,
    CatalogRule, FakeMonotonicClock, GenerateBinding, HttpRouteBinding, LeaseGrant, LeaseRequest,
    LeaseToken, MonotonicClock, PasskeySignBinding, PolicyPromotionSuggestion, RevealBinding,
    SystemMonotonicClock, VaultExecBinding, are_methods_attenuation, is_scope_attenuation,
    target_matches_scope,
};
pub use error::PolicyError;
pub use matcher::{
    HttpPolicyRule, HttpRequestTarget, InjectionSlot, MatchError, OriginMatch, OriginMatchKind,
    OriginMatcher, OriginPolicy, ParsedOrigin, match_http_request,
};
