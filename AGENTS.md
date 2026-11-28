# AGENTS.md

Guide for coding agents working on rootnod. Host-specific notes go in `local/` or `AGENTS.local.md` (both gitignored). Never commit them. If `AGENTS.local.md` exists, read it first; it points to the current handoff.

## State
Phase 0 is complete: see `docs/`. v1 is consent mode (ADR-0011) plus the secret vault (ADR-0012). Work follows `docs/PLAN.md` in priority order. Every issue's acceptance criteria are tests.

## Security invariants (do not weaken)
- No shell anywhere in the executor. Every action is a typed enum variant mapped to a fixed absolute argv (ADR-0002).
- The executor verifies every approval assertion itself against pinned keys. Never trust the hub's "approved" (ADR-0003).
- Caller identity comes only from `SO_PEERCRED`/`SO_PEERPIDFD`. Client-supplied names are labels only.
- Write the `consumed` record and fsync it before spawning. Ambiguous outcomes become `unknown` and are never retried.
- Fail closed on every error path. Default deny in policy.
- Auto-approval (ADR-0016) is the one path without an owner assertion: opt-in, sudo only, never secrets, decided in the approver and never in the hub, and every failure asks the owner.
- Never weaken an acceptance criterion to make a demo pass.

## Never do
- Run root or integration tests on a developer or production host. Use the disposable VM or CI harness (P1-10).
- Change sudoers, groups, polkit, SSH or service accounts on any real host without explicit human approval.

## Commands
- Toolchain: `~/.cargo/bin` may not be on `PATH` in non-login shells.
- Full test suites and builds on the shared host go through `heavy` (see the user's global instructions).
