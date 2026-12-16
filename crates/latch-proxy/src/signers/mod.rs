//! Protocol-native signers and OAuth capture/reseal handlers.
//! Signers always sign and forward directly — they never return raw signatures to agents.

pub mod aws;
pub mod github_app;
pub mod oauth2;
pub mod oauth_capture;
pub mod oci;
pub mod tailscale;
