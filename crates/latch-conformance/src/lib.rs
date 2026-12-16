//! Conformance checks for Latch v1.
pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
mod pattern;
pub mod schema_gen;
pub mod schema_validate;
pub mod targets;
pub mod vectors;
