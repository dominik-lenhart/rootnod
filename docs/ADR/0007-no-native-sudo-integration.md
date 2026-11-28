# ADR-0007: No native sudo plugin; the rootnod CLI is the integration point

- Status: superseded by ADR-0011 (the plugin path stays rejected; PAM is the integration)
- Date: 2026-11-15

## Context
Ubuntu ≥ 25.10 ships sudo-rs as `/usr/bin/sudo`, and sudo-rs has no plugin API. The original sudo's `approval_plugin` hook works only after switching the system-wide sudo through `update-alternatives`. The maintained Rust bindings are stale (last released 2020). A sudo plugin also inherits sudo's free-form argv model, which ADR-0002 rejects.

## Decision
- Agents use `rootnod request <action> ...`.
- An optional `rootnod sudo ...` shim never executes anything. It prints the closest typed action, or reports `unsupported`, and exits with a distinct code.
- The spec's phase-5 sudo plugin is removed from the roadmap unless sudo-rs gains an approval hook.
