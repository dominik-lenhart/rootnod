//! The rootnod hub (P2-01): an unprivileged web process that serves the PWA and relays owner assertions to the
//! approver over `hub.sock`. It is untrusted for authorization (THREAT_MODEL B2): every approval is verified by the
//! approver against its own D and pinned keys, so this crate only shows, relays and denies.

pub mod app;
pub mod assets;
pub mod client;
pub mod config;
pub mod ece;
pub mod explain;
pub mod push;
pub mod session;
pub mod view;
