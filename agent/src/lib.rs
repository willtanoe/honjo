//! Outbound-only mTLS agent for telemetry, heartbeat, and read-only scoped diagnostics.
//! Opens no inbound sockets and runs no shell or write remediation actions.

pub mod collector;
pub mod config;
pub mod contracts;
pub mod crypto;
pub mod diagnostics;
pub mod execution;
pub mod self_update;
pub mod time;
pub mod transport;
