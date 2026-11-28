//! The rootnod CLI's library: the admin-socket client and root's enrolment page server and its terminal check (P2-05).
#![forbid(unsafe_code)]

pub mod admin;
pub mod auto;
pub mod doctor;
pub mod enroll_web;
pub mod files;
pub mod hook;
pub mod import;
pub mod profile;
pub mod proxy_admin;
pub mod recovery;
pub mod scrub;
pub mod secret;
pub mod tailscale;
pub mod tokens;
pub mod tty;
