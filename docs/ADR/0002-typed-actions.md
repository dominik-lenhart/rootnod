# ADR-0002: Typed action catalogue, no shell, catalogue driven by measured workflows

- Status: deferred to contained mode by ADR-0011
- Date: 2026-11-15

## Context
Shell strings make approval meaningless, because the approved text does not determine what runs. A survey of real agent sessions on the reference host (private details in `local/`) found that privileged usage is dominated by four kinds of work:
1. container operations (`docker exec/logs/ps/inspect/compose`),
2. reads of root-owned files,
3. installs of artifacts into root-executed locations (`/usr/local/bin`, `/etc/systemd/system`, `/etc/cron.d`, `/etc/sudoers.d`, reverse-proxy configs),
4. `sh -c` wrappers.

Service control and journal reads, which make up the spec's MVP, account for only about 5–10 % of privileged calls.

## Decision
- Every action is a Rust enum variant with a typed, bounded parameter struct. The executor maps each variant to a **fixed argv with an absolute binary path**, a clean environment, `cwd=/` and an explicit `umask`.
- Unknown fields are rejected (`deny_unknown_fields`).
- MVP catalogue (Phase 1): `service.status|start|stop|restart|reload` and `journal.read` (unit-scoped, line-bounded).
- Next catalogue entries, in order of measured demand:
  - `file.read`: allowlisted paths, size-bounded, with a redaction policy.
  - `artifact.install`: see below.
  - `config.test_and_reload`: a validator command fixed per rule (for example a proxy's `-t`), then reload.
- **`artifact.install` binds content, not paths.** On request, the executor copies the source into a root-owned staging directory (`O_NOFOLLOW`, regular file, size cap) and hashes it. The approval digest includes the SHA-256 and the target path. The executor installs the staged copy atomically (write temp, fsync, `rename`). The install target and mode are fixed per policy rule, never chosen by the caller.
- No `exec`, `sh`, `run` or "custom command" action exists, now or later.

## Consequences
- Every new workflow needs a catalogue entry and a policy rule. This is friction on purpose: it is where review happens.
- Approving `artifact.install` into `/etc/sudoers.d` or `/usr/local/bin` is effectively approving root code. The UI must label such rules as **root-equivalent**, and the policy may restrict them to `deny`.

## Alternatives considered
- **Argv allowlists with globs**, as agent-sudo does. Rejected: arguments are the escalation surface.
- **Approving shell strings with a warning.** Rejected as the core model of the problem.
