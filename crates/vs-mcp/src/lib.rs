//! `vs-mcp` — High-performance, zero-new-dependency, `#![forbid(unsafe_code)]`
//! Model Context Protocol (MCP) server and shared security operations for VibeSlayer.

#![forbid(unsafe_code)]

pub mod ops;
pub mod sanitize;

#[cfg(feature = "server")]
pub mod protocol;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub mod tools;
#[cfg(feature = "server")]
pub mod transport;

#[cfg(feature = "server")]
pub use server::{serve_stdio, McpConfig, ProtocolEngine};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
