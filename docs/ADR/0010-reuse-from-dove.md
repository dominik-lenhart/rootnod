# ADR-0010: Reuse proven components from Dove

- Status: proposed
- Date: 2026-11-15

## Context
[Dove](https://github.com/dominik-lenhart/dove) is a Rust service by the same author (Apache-2.0, edition 2024, toolchain 1.100) that already solves several of rootnod's sub-problems in reviewed, tested code. The overlap:
- passkey enrolment, sign-in, sessions and **step-up approval of one exact canonical request**,
- a peer-uid-checked Unix admin socket,
- a hash-chained audit log,
- an agent-request state machine with a never-retried `send_unknown` outcome,
- Tailscale Serve setup and a `doctor` check,
- hardened systemd, sysusers and tmpfiles units, a `.deb` package, minisign-signed releases and cargo-deny.

Dove is also a rootnod *user*: on the reference host it is a root-installed service that agents restart and redeploy.

## Decision
Copy (not depend on) these modules into rootnod, each with a header comment naming the Dove commit it came from:

| Dove source | rootnod target | Changes |
|---|---|---|
| `src/admin_ui/webauthn.rs`, `cbor.rs` | `crates/passkey` (used by executor and hub) | Remove admin-UI coupling; add fuzz targets |
| `src/admin_ui/soft_authenticator.rs` | `crates/passkey` (feature `testing`) | none |
| `src/admin_ui/auth.rs` (sessions, CSRF, step-up pattern) | `crates/hub` | Step-up verification moves to the executor (ADR-0003); the hub keeps sessions and CSRF only |
| `src/audit.rs` (hash chain, `verify`) | `crates/executor` journal (ADR-0005) | SQLite replaced by an fsynced append-only file; no SQLite in root |
| `src/requests/mod.rs` state machine | `crates/core` | `send_unknown` becomes `unknown` |
| `src/admin/transport.rs` peer check | `crates/core` (IPC) | Add `SO_PEERPIDFD` |
| `src/tailscale.rs` | `crates/hub` setup + `doctor` | Mount only the hub port; never use Funnel |
| `deploy/systemd/*`, `deploy/deb/*`, `deny.toml`, release workflow, `rust-toolchain.toml`, `AGENTS.md` + `AGENTS.local.md` | same paths | Adjust per unit |

- **Crypto backend:** follow Dove and use `aws-lc-rs` for signature verification, rather than adding RustCrypto `p256` as ADR-0003 first assumed. One reviewed crypto stack for both projects.
- **Licensing:** Dove is Apache-2.0 only. Copied files stay Apache-2.0 unless the copyright holder dual-licenses them. Decide this before the first commit that copies code (OPEN_QUESTIONS, Q-7).
- **Later:** once both projects use them unchanged, extract `passkey` (and possibly the audit chain) into a shared, published crate.

## Consequences
- Phase 1 and Phase 2 become noticeably cheaper, and the riskiest code (WebAuthn verification) starts from a tested base.
- Fixes must flow both ways between Dove and rootnod until a shared crate exists. Track this in both repos.
