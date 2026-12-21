use latch_protocol::{CapId, CapVerb, DecisionCode};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("random number generation failed")]
    Rng,
    #[error("capability `{0}` is not registered in policy catalog")]
    UnknownCapability(CapId),
    #[error("capability `{0}` is pending secret onboarding and not yet active")]
    PendingOnboarding(CapId),
    #[error("capability token is invalid or unknown")]
    InvalidToken,
    #[error("capability lease `{0}` was revoked")]
    LeaseRevoked(String),
    #[error("capability lease `{0}` has expired")]
    LeaseExpired(String),
    #[error("capability lease `{0}` has exhausted its max use count")]
    UsesExhausted(String),
    #[error("verb mismatch: lease grants `{granted}`, request requires `{requested}`")]
    VerbMismatch {
        granted: CapVerb,
        requested: CapVerb,
    },
    #[error("capability mismatch: lease grants `{granted}`, request requires `{requested}`")]
    CapabilityMismatch { granted: CapId, requested: CapId },
    #[error("HTTP method `{0}` is not allowed by the approved lease")]
    MethodNotAllowed(String),
    #[error("target `{actual}` is outside approved lease scope `{expected}`")]
    ScopeMismatch { expected: String, actual: String },
    #[error("attenuation error: {0}")]
    InvalidAttenuation(String),
    #[error("capability `{0}` requires hardware approval before lease minting")]
    NeedsApproval(CapId),
    #[error("capability `{0}` is denied by policy")]
    Denied(CapId),
    #[error("lease belongs to a different listener scope")]
    ListenerScopeMismatch,
}

impl PolicyError {
    pub const fn decision_code(&self) -> DecisionCode {
        match self {
            Self::Rng => DecisionCode::BrokerDown,
            Self::UnknownCapability(_)
            | Self::PendingOnboarding(_)
            | Self::VerbMismatch { .. }
            | Self::CapabilityMismatch { .. } => DecisionCode::NoCapability,
            Self::MethodNotAllowed(_) | Self::ScopeMismatch { .. } => DecisionCode::PathDenied,
            Self::InvalidToken | Self::LeaseRevoked(_) => DecisionCode::LeaseRevoked,
            Self::LeaseExpired(_) | Self::UsesExhausted(_) => DecisionCode::Expired,
            Self::InvalidAttenuation(_) | Self::Denied(_) => DecisionCode::Denied,
            Self::NeedsApproval(_) => DecisionCode::NeedsApproval,
            Self::ListenerScopeMismatch => DecisionCode::Forbidden,
        }
    }
}
