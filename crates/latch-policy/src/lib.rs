//! Capability lease management, strict HTTP/origin policy matchers, and hash-chained audit logging.

pub mod audit;
pub mod cap_table;
pub mod error;
pub mod matcher;

pub use audit::{AuditEvent, AuditLedger, AuditRecord, AuditVerifyError, AuditVerifySummary};
pub use cap_table::{
    ApprovalPromptCheck, CapTable, CatalogRule, FakeMonotonicClock, LeaseGrant, LeaseRequest,
    LeaseToken, MonotonicClock, PolicyPromotionSuggestion, SystemMonotonicClock,
};
pub use error::PolicyError;
pub use matcher::{
    HttpPolicyRule, HttpRequestTarget, InjectionSlot, MatchError, OriginMatcher, OriginPolicy,
    match_http_request,
};
