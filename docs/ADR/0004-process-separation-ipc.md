# ADR-0004: Three identities, Unix sockets only, peer credentials with pidfd

- Status: proposed
- Date: 2026-11-15

## Decision
- **Users:**
  - `rootnod-executor` runs as root.
  - `rootnod-hub` runs as a dedicated system user.
  - Agents run as one or more dedicated agent users, members of group `rootnod-agents`.
  - None of these share a writable directory.
- **Sockets:**
  - `/run/rootnod/agent.sock` (`root:rootnod-agents 0660`): request, wait and status.
  - `/run/rootnod/hub.sock` (`root:<hub group> 0660` plus a uid check on every connection; `/run/rootnod` is then `0711`): pending-feed and assertion submission (no enrolment: see the ADR-0003 P2-05 amendment). Implemented in P2-03 as `crates/approver/src/hub.rs`; the approver only opens it when `hub_user` is configured, and refuses a root `hub_user` before binding anything.
  - The executor checks `SO_PEERCRED` on **every** connection: agent uids are matched against policy, and the hub socket accepts only the hub uid. It also obtains `SO_PEERPIDFD` (nix 0.32, Linux ≥ 6.5) to record a reuse-safe process identity.
  - The executor never opens a TCP socket (`RestrictAddressFamilies=AF_UNIX`).
- **Protocol:** length-prefixed frames (4-byte big-endian length, at most 64 KiB) carrying versioned JSON with `deny_unknown_fields`. The canonical encoding used for digests (ADR-0003) is a separate deterministic TLV, never JSON.
- **The executor is synchronous** (a thread per connection with a bounded pool, no tokio) to keep the root code base and dependency tree small. The hub uses tokio and axum.
- **Socket activation:** the executor is socket-activated by systemd, so a crashed executor fails closed and the socket permissions are owned by systemd units.

## Consequences
- Agents that currently run as the owner's login user must move to a separate user before rootnod protects anything (ADR-0009).
- The friendly agent label is display-only, and the UI marks it as unverified.
