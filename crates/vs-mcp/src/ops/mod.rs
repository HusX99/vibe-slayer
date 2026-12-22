//! Shared, `#![forbid(unsafe_code)]` operations layer reused by both `vs-cli`
//! and `vs-mcp` with zero duplicated security/crypto/parsing logic.

#![forbid(unsafe_code)]

pub mod scan;

#[cfg(feature = "ops")]
pub mod advisor;
#[cfg(feature = "ops")]
pub mod doctor;
#[cfg(feature = "ops")]
pub mod fs;
#[cfg(feature = "ops")]
pub mod sarif;
#[cfg(feature = "ops")]
pub mod web;
