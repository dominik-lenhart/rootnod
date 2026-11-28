//! rootnod-approver: the root-only approval daemon (P1-05, ADR-0004, ADR-0005, ADR-0011).
#![forbid(unsafe_code)]

pub mod auto;
pub mod history;
pub mod hub;
pub mod journal;
pub mod peer;
pub mod proxy;
pub mod recovery;
pub mod secret_log;
pub mod server;
pub mod state;
pub mod sudo_log;
pub mod trust;
