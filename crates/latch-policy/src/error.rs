//! Error types for policy evaluation, capability leases, and matchers.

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
    #[error("attenuation error: {0}")]
    InvalidAttenuation(String),
    #[error("capability `{0}` requires hardware approval before lease minting")]
    NeedsApproval(CapId),
    #[error("capability `{0}` is denied by policy")]
    Denied(CapId),
}

impl PolicyError {
    pub const fn decision_code(&self) -> DecisionCode {
        match self {
            Self::Rng => DecisionCode::BrokerDown,
            Self::UnknownCapability(_) | Self::PendingOnboarding(_) | Self::VerbMismatch { .. } => {
                DecisionCode::NoCapability
            }
            Self::InvalidToken | Self::LeaseRevoked(_) => DecisionCode::LeaseRevoked,
            Self::LeaseExpired(_) | Self::UsesExhausted(_) => DecisionCode::Expired,
            Self::InvalidAttenuation(_) | Self::Denied(_) => DecisionCode::Denied,
            Self::NeedsApproval(_) => DecisionCode::NeedsApproval,
        }
    }
}
