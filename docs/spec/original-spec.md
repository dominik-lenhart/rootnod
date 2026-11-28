# Agent Privilege Gateway — Implementation Specification

**Status:** Draft for implementation · **Date:** 2026-11-15 · **Working name:** `agentgate` · **Target:** Ubuntu Linux, single-owner self-hosted deployment · **License target:** MIT or Apache-2.0 (confirm dependencies)

## 0. Decision / read this first

**Do not start implementing before evaluating** [sudo-approve](https://github.com/douglasjordan2/sudo-approve) and [Square sudo_pair](https://github.com/square/sudo_pair). `sudo-approve` already provides phone push, WebAuthn/passkey, multi-host signing and a root executor in Python. This project is justified **only** if it measurably improves on its deployment footprint, security boundaries, integration/UX, or maintainability. Reuse protocol ideas, not code blindly. Audit upstream security before deploying.

**Hard boundary:** An agent that runs as root or retains `NOPASSWD: ALL`, equivalent polkit rights, Docker/root socket access, privileged service modification, or write access to root-executed code can bypass the product. Installation must detect and remediate these bypasses before advertising protection.

**MVP recommendation:** Rust-only backend, **no Next.js**. Bundle a small static PWA (e.g. Vite + TypeScript + lightweight UI, build output embedded in the Rust hub). Next.js introduces a separate Node runtime without supplying necessary MVP features. Native sudo integration is phase 2; the MVP uses a controlled CLI plus a tightly restricted executor. The MVP **does not support arbitrary shell commands as root**.

## 1. Product goals

An AI coding agent running as an unprivileged Linux user can request a specifically scoped privileged action; a human receives an iPhone web-push notification, views the exact action, approves via WebAuthn/passkey (Face ID or device passcode depending on authenticator), and execution resumes without exposing a reusable root credential to the agent.

Primary success criteria:

1. Setup on a fresh Ubuntu host is straightforward; no Python/Node runtime needed on the server once binaries/assets are installed.
2. Agent CLI usage is simple, non-interactive, machine-readable and carries the real subprocess exit status.
3. Allowed read-only/low-risk actions can run without push; sensitive actions need explicit approval; dangerous/unbounded actions are denied.
4. An unprivileged agent cannot bypass the gate to obtain root, modify its policy, forge approval, or re-use a grant (within the documented threat model).
5. Single machine in MVP, extensible later to multiple machines/approvers.
6. The system fails closed on disconnection, timeout, daemon crash and authentication failure.

**Non-goals for MVP:** full sudo compatibility; generic root shell; agent-controllable arbitrary `bash -c`; native iOS app; SaaS/multi-tenancy; Kubernetes; automatic approval based on LLM interpretation; protecting against a compromised host root; comprehensive sandboxing of all possible effects of privileged actions.

## 2. Existing solutions (research starting points)

| Project | Fit / what to inspect | Gap relative to this spec |
|---|---|---|
| [sudo-approve](https://github.com/douglasjordan2/sudo-approve) | Near-exact functional match: mobile push, WebAuthn, signed single-use approvals, root executor; multi-host via Tailscale | Python-based; review arbitrary command handling, packaging, performance, security posture |
| [Square/sudo_pair](https://github.com/square/sudo_pair) | Rust sudo plugin, second-person approval precedent | Different UX; prerelease project; inspect maintenance and integration |
| [crypdick/sudoplz](https://github.com/crypdick/sudoplz) | AI-agent sudo interception with approval | GUI/askpass and encrypted sudo password; not the target mobile PWA architecture |
| [Z7Lab/agent-sudo](https://github.com/Z7Lab/agent-sudo) | Allowlisted root actions | No passkey mobile push |
| [daemonsudo/daemonsudo](https://github.com/daemonsudo/daemonsudo) | Human approval for agent tool calls, signed receipts | MCP/tool gate rather than OS privilege boundary |

The existence of these projects is not evidence of production security. Perform a focused source audit and license check before reusing components.

## 3. Deployment modes

### 3.1 MVP: single Ubuntu host

- `agentgate-hub`: unprivileged Rust daemon, serves the PWA, WebAuthn endpoints, approval workflow, Web Push and persistent metadata; binds **loopback only**. Expose HTTPS to the owner's phone through **Tailscale Serve** (not Funnel), or a comparably authenticated reverse proxy.
- `agentgate-executor`: small root-owned Rust systemd service, accepts local requests **only** through a Unix domain socket, never TCP. Performs authenticated policy-constrained, typed actions. Owns no web UI or push credentials.
- `agentgate` CLI: unprivileged binary invoked by agents (and humans); creates a request and waits for status/result. `agentgate request service.restart --unit nginx.service --reason 'Apply validated config'`.
- Web UI: static PWA assets from the hub; installed to iPhone Home Screen, pushes via Web Push and VAPID. The phone must be able to access the hub over HTTPS for review/approval. iOS web push requires Home Screen installation and user-initiated permission grant.
- SQLite state owned by hub; root executor maintains its own minimal durable replay/execution journal, root-owned and **not writable by the hub or agent**.

**Critical separation:** The hub cannot command the executor to run arbitrary processes. It may convey an approval only for a *previously registered* executor-originated immutable request. The executor independently checks action policy and matching approval before execution. If hub compromise can create root commands, the security boundary has failed.

### 3.2 Future multi-host

Each executor must have independent device identity; client certificate / mutually authenticated channel or strongly authenticated signed request protocol; host-bound grants and revocation. Avoid introducing network-facing root sockets. Keep remote executors outbound-connecting only. Multi-host explicitly **not** MVP.

## 4. Trust model and identities

- **Owner:** authenticates to UI with registered passkey; register credentials only via a secure, one-time local bootstrap process requiring physical/admin access; no public self-registration. Support at least two credentials for device loss.
- **Agent:** dedicated unprivileged Linux user or restricted group, no sudo root rights and no access to executor credentials, hub DB, signing keys, policy files, deployment binaries or root-run scripts.
- **CLI identity:** executor derives UID/GID/PID with `SO_PEERCRED` (Linux Unix socket credentials); never trusts client-supplied usernames or agent names. Display a configured per-UID friendly agent label as untrusted metadata. Verify supplemental groups using the OS where needed.
- **Hub:** unprivileged and separately isolated from agent (separate Unix users, no shared writable directories). Hub may manage notifications and WebAuthn verification but may not change executable policy.
- **Executor:** root; owns the authoritative policy, request digest, execution state, and replay journal. Exposes minimal socket API with least-privilege DAC permissions, bounded request sizes and resource limits.
- **Approval authenticity:** For stronger separation, a dedicated approval-verification process or carefully designed signed approval envelope is needed. The signer must not provide an unconstrained signing oracle. For MVP, the verifier may trust the hub's verified passkey decision as an explicit limitation **only if** the design documents the resulting hub-compromise risk. Preferred: verification over a challenge for a specific executor-created request, using a pinned owner credential/public key and exact request binding; do not claim browser WebAuthn intrinsically signs a raw command hash. The hub must enforce one pending challenge ↔ one request, verify RP ID/origin/user verification, and send an authenticated, narrowly scoped decision over IPC.

### Hard-to-bypass deployment checklist

Installer and `agentgate doctor` must check `id`, `groups`, `sudo -l` (both non-interactive and effective rule evaluation as appropriate), `/etc/sudoers*`, root/group access paths, `docker`/`lxd`/`libvirt` groups, systemd/polkit, writable root-executed service units/scripts/configs, writable `PATH` targets, cron, root SSH keys and root-owned socket ACLs. This is a **best-effort audit**, not a proof. Do not automatically remove access without showing a plan and retaining a human emergency admin path. In particular a policy line permitting `NOPASSWD: ALL` nullifies gating, even if an `agentgate` wrapper is installed.

## 5. Action and policy model

### 5.1 Use typed operations, not shell strings

MVP actions:

- `service.status`: fixed `/usr/bin/systemctl` or discovered trusted absolute binary; permitted unit names from root-owned allowlist; can usually remain unprivileged.
- `service.restart`, `service.start`, `service.stop`: one exact allowlisted systemd unit, explicitly configured per operation.
- `service.reload`: same constraints, optional.
- `journal.read`: scoped to defined units and bounded number of lines; avoid exposing secrets from privileged logs.

**Never** accept free-form executable paths, shell fragments, pipes, command substitution, `bash -c`, `sh -c`, arbitrary environment variables, `sudo -i`, arbitrary filesystem writes, or unconstrained command arguments in MVP.

Service units must be root-owned and not writable or indirectly controllable by the agent; verify systemd drop-ins and `ExecStart` dependency paths. Any restartable unit that executes an agent-writable script should be considered privilege escalation and blocked until fixed. Beware of `systemctl edit`, `systemd-run`, and symlink abuse. Allowlist by exact unit identity; normalize/canonicalize and reject aliases/templates unless explicitly modeled.

### 5.2 Root-owned policy file example

```toml
# /etc/agentgate/policy.toml — root:root 0600
version = 1

[[rules]]
id = "nginx-status"
action = "service.status"
units = ["nginx.service"]
effect = "allow"

[[rules]]
id = "nginx-restart"
action = "service.restart"
units = ["nginx.service"]
caller_uids = [1001]
effect = "approve"

# default deny; invalid, ambiguous, unavailable policy => deny
```

No `allow all root commands` wildcard. Admin updates require a separate authenticated root workflow outside the agent environment; changes must be revalidated and recorded.

### 5.3 Optional temporary grants (post-MVP)

Time-limited grants may be scoped to `(host, caller UID, typed action, exact unit)` with max uses and expiry. Never issue generic root sessions. Strongly consider omitting this until threat model and revocation are proven.

## 6. Request, approval and execution protocol

1. CLI connects to local unprivileged hub ingress or restricted executor socket and submits **typed structured data** (`action`, `unit`, `reason`, optional display labels). Reject unknown fields and oversized payloads.
2. Root executor authenticates caller UID with peer credentials, independently validates authoritative policy, assigns unpredictable request ID + nonce, constructs a canonical immutable action payload and digest, writes pending state durably, sends public display fields to hub.
3. Hub stores pending record, sends Web Push with action/host/agent label but **no sensitive tokens**; notification links to a pending-request detail screen.
4. Owner opens PWA, inspects exact action, hostname, caller identity, reason and risk warning. Clicks Approve; browser runs **fresh request-specific WebAuthn authentication** requiring user verification. A session cookie alone is never enough. RP ID and expected origin strictly checked.
5. Hub associates verified WebAuthn challenge with the exact executor-generated ID/digest, captures approval and expiry; sends authenticated decision to executor. Preferred protocol provides cryptographically verified request binding, not merely 'approved=true'.
6. Executor atomically checks: pending status, exact original digest, caller identity, policy still allows, host identity, unique nonce, unexpired approval, no previous consumption. **Mark consumed durably before executing**. Execute only hardcoded typed operation with sanitized environment and absolute executable path, no shell.
7. Executor returns bounded stdout/stderr (streaming optional later), timeout, exit status and audit outcome; CLI prints output and exits with the underlying status where possible. Distinct exit codes for denied, expired, unavailable and protocol errors.
8. Requests automatically expire after 120 seconds by default (configurable with hard upper bound). Denials, expiration, restarts and network failure never permit execution.

**Concurrency:** All state transitions serialized or transactionally CAS-guarded; duplicate approvals and parallel CLI clients cannot execute twice. Restart recovery must never re-run an action with ambiguous completion status.

**TOCTOU:** Approval must bind to typed immutable parameters, and execution must revalidate policy and trusted execution targets. A signed/approved display string is not sufficient when runtime executables, scripts or service definitions can change between review and execution.

## 7. WebAuthn, phone and push

- Rust: evaluate `webauthn-rs` for registration and authentication; follow its current documented API, validate origin, RP ID, challenge, signature and `UV` requirement.
- The passkey ceremony proves fresh user verification; **Face ID itself is not guaranteed**: devices can offer PIN/passcode alternatives. UI copy must say 'Confirm with passkey / device authentication'.
- Keep WebAuthn challenges single-use, short-lived, securely random, server-side bound to pending request; rate-limit attempts.
- Setup flow: privileged CLI bootstrap prints **single-use local enrollment token**; admin opens authenticated URL from trusted network and enrolls device. Token TTL 5 minutes; prevent replay. Register recovery passkey before enabling mandatory approval.
- Web push: VAPID; HTTPS; service worker; `manifest.webmanifest`, standalone display, icon; explicit setup instructions for 'Add to Home Screen' on iOS. Notification includes no command secrets; body may hide sensitive args by policy. Never embed approval capability in push URL.
- Push delivery is best-effort, not an auth channel. PWA must show pending requests on manual refresh, even if push fails. Approval cannot be completed directly from notification without full authenticated review + fresh WebAuthn.
- Prevent CSRF and cross-origin misuse, strict CSP, secure HttpOnly SameSite session cookies, short session duration; no persistent bearer secrets in browser localStorage.
- HTTPS via Tailscale Serve default; public HTTPS deployments outside scope until hardened and independently reviewed.

## 8. API / local protocol (proposed; versioned)

Prefer strongly typed JSON on local Unix sockets (or a compact framed protocol); API version included. All externally exposed endpoints are behind HTTPS + authenticated session, except explicitly restricted enrollment and static files.

### CLI commands

```bash
agentgate doctor
agentgate request service.restart --unit nginx.service --reason "Deploy new config"
agentgate request service.status --unit nginx.service --json
agentgate pending --json
agentgate request --help
```

Use `--json` for structured outcomes, avoid ANSI in JSON, keep stderr for diagnostics; support `--timeout` within server-side bounds. Optional `agentgate sudo ...` compatibility command should **not** silently approximate arbitrary `sudo`; return unsupported and explain typed actions.

### Hub endpoints

- `GET /api/v1/requests` — pending/recent, authenticated
- `GET /api/v1/requests/:id` — immutable details, authenticated
- `POST /api/v1/requests/:id/webauthn/start` — create fresh bound challenge
- `POST /api/v1/requests/:id/approve` — verify WebAuthn and decide
- `POST /api/v1/requests/:id/deny` — authenticated denial with CSRF protection
- `POST /api/v1/passkeys/register/start|finish` — enrollment-only / authenticated owner operation
- `POST /api/v1/push/subscriptions` — validated authenticated subscription
- `GET /api/v1/health` — minimal status only, no secrets

Data shape (illustrative):

```json
{
  "id": "random-identifier",
  "host_id": "host-fingerprint",
  "caller_uid": 1001,
  "agent_label": "codex",
  "action": "service.restart",
  "parameters": {"unit": "nginx.service"},
  "request_digest": "sha256-of-canonical-action",
  "reason": "Deploy new config",
  "created_at": "ISO-8601",
  "expires_at": "ISO-8601",
  "status": "pending"
}
```

Note: status, identity, digest and audit must be computed server-side; no browser-supplied or caller-supplied status/host/UID accepted as truth.

## 9. Implementation stack and packaging

- Rust stable, pinned minimum supported toolchain, Cargo workspace.
- `tokio` for async runtime; `axum` for hub HTTPS-behind-proxy API; `serde` for strict payload types; `tracing` for structured events; `rusqlite` (bundled SQLite) or `sqlx` SQLite if the footprint stays reasonable; `webauthn-rs`; reputable VAPID/Web Push library; `ed25519-dalek` **only if** signing protocol needs it. Confirm latest advisories and API versions before locking.
- Root executor uses minimal dependencies; Unix sockets and `SO_PEERCRED` via a maintained safe Rust abstraction or carefully audited syscall wrapper; no shell invocation; `std::process::Command` with explicit args/env.
- Web UI: Vite + TypeScript, optionally Preact/Svelte, plain CSS. Static built artifacts embedded via `rust-embed`/`include_dir`; no production Node runtime. No Next.js unless later real requirements demand server rendering.
- systemd services: separate UIDs, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `RestrictAddressFamilies`, capability/device/file-system limits where compatible. Root executor requires carefully scoped writable audit journal and Unix socket paths. Run systemd hardening validation; never copy restrictive options blindly if they break required operations.
- Production package: GitHub Releases for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`, architecture checks, checksum/signature, Debian `.deb` packages desirable. Never use `curl | sudo bash` as mandatory install path. One-time sudo admin installation; normal daily use unprivileged.
- No external DB, Redis, Docker, SaaS or background Node process required.
- Measure **real** idle RSS and disk size in CI / release validation. Tentative goals: combined Rust daemons idle RSS < 40 MiB and release binaries+UI < 30 MiB. These are targets, not verified guarantees.

## 10. Security and operational controls

- Root-owned configs/keys; permissions verified at startup; refuse insecure ownership or writable parents.
- Cross-process authentication via peer credentials; no trusting filesystem path or bearer header alone.
- Canonical request encoding, no digest ambiguity; strict action schema and input bounds.
- Transactional/replay-safe approvals; no network-facing executor; explicit deny defaults.
- Root actions timeout, bounded memory/output, prevent zombie children and unbounded queues; set umask, cwd, environment and `PATH` explicitly.
- Don't leak command output or unit secrets in web push, logs or analytics.
- Audit: request, actor identity, policy decision, approver credential ID, result, timestamps, policy version; append-only where feasible. SQLite audit alone is not tamper-proof against root. Don't claim tamper-proof audit without external/signature-backed anchoring.
- Agent cannot disable, stop, or alter executor/hub, credentials, policy or systemd units; audit this in `doctor`.
- Avoid privilege through `docker`, `podman` privileged sockets, `lxd`, polkit, systemd D-Bus, cron, deployment service writable paths, setuid files and filesystem capabilities.
- Admin recovery: independent privileged SSH account or out-of-band console; explicit recovery runbook; never remove last working sudo route.
- Keep emergency admin separate from automated agent account, and test on disposable VM before touching production.
- Security disclosure policy and upgrade procedure before public launch.

## 11. UX scope

### Mobile PWA

- Setup: passkey registration, push subscription, PWA install instructions, test notification.
- Inbox: pending requests first; historical recent decisions.
- Request detail: host, verified caller UID, agent label, action, target unit, reason (untrusted), exact parameters, age, expiry, severity, policy matched.
- Two explicit actions: Reject and Approve; Approve always invokes fresh request-bound WebAuthn.
- Clear expired/already-used/network-error states; ensure failures cannot accidentally green-light a request.
- Accessible responsive layout, dark mode, short touch targets appropriate for iPhone.

### Agent/CLI

- Prompt text for agent docs: 'Use agentgate for privileged typed operations; never try sudo or modify policy.' **This is UX, not a security boundary**.
- Agent receives a deterministic response showing `pending`, `approved`, `denied`, `expired`, `failed`; stream/update until final outcome; agent can continue its task afterward.
- Useful denial errors, documented JSON schema and examples for Codex/Claude Code/OpenCode; MCP adapter later, not necessary for MVP.

## 12. Acceptance tests (release-blocking)

1. Agent UID with no sudo requests `service.restart nginx.service`; owner approves with enrolled passkey; exactly one restart occurs; CLI reports success.
2. User rejects; zero privileged action occurs. Timeout/push failure/offline/no passkey also results in zero execution.
3. Alter unit, action, ID, host, nonce, digest or expiry after creating request; approval rejected.
4. Replay same grant, double click, concurrent approvals, daemon crash/restart; never execute twice.
5. Unapproved action, unknown unit, shell injection string, arbitrary executable, `systemd-run`, templated service, `sudo -i`, malicious environment rejected.
6. Agent attempts to alter root policy, privileged service unit, binary, root-owned script, socket, audit and keys; filesystem rights prohibit it.
7. Agent possessing `NOPASSWD: ALL` or root/docker equivalent detected by preflight and deployment marked **NOT PROTECTED**.
8. Hub compromised simulation: must not be able to generate previously unrequested root operations or mutate executor authoritative policy. Document any remaining ability to approve pending actions and its severity.
9. Browser origin mismatch, reused WebAuthn challenge, missing UV, CSRF, unauthenticated API and passkey removal abuse rejected.
10. iPhone Home Screen PWA receives push, deep-links to request; works when phone app is re-opened after a missed push.
11. No duplicate execution on output timeout or CLI disconnect; durable `unknown` status if an action's completion cannot safely be established.
12. Verify no root-access bypass via agent-writable systemd service script, writable drop-in, symlink or privileged container socket.
13. System boots without approval service; privileged requests deny/fail closed and emergency admin SSH remains functional.

Add property-based tests for policy matching and canonicalization, adversarial fuzzing of socket message parsing, integration tests in disposable Ubuntu VMs, and negative sudoers/polkit/Docker access tests.

## 13. Suggested development phases and implementation order

**Phase 0 — Feasibility and security review (mandatory):** Compare upstream `sudo-approve`, inspect sudo approval plugin API, define threat model, map exact root workflows used on current Ubuntu host, decide whether genuine Rust rewrite is justified. Document root bypass checklist and red-team cases. Deliver ADRs.

**Phase 1 — Rust local security core:** Root executor + typed operations + strict root-owned policy + `SO_PEERCRED` + CLI + audit + tests. Verify isolation before making a web UI.

**Phase 2 — Approval service:** Non-root hub, persistent state, safe request-bound approval protocol, WebAuthn enrollment/approval and PWA manual request inbox; HTTPS behind Tailscale Serve.

**Phase 3 — Phone experience:** iOS Home Screen PWA and Web Push, notifications, onboarding wizard, multiple recovery passkeys, install script/package and doctor command.

**Phase 4 — Hardening/release:** VM-based adversarial tests, reproducible-ish build pipeline, dependency/advisory review, upgrade/rollback, security docs, threat model publication, benchmark measurements, pre-1.0 tag.

**Phase 5 — Optional:** Native sudo approval plugin (`sudo_plugin` approval hook), signed remote multi-host directives, finer action templates, MCP server, temporary scoped grants. Native sudo integration must preserve sudoers policy checks and fail closed; it **cannot** compensate for the agent already having unrestricted root access.

## 14. Repository layout (proposal)

```text
agentgate/
  Cargo.toml
  crates/
    core/               # protocol, typed actions, canonical encoding
    executor/           # root daemon, policy evaluation, journal
    hub/                # web server, WebAuthn, push, metadata
    cli/                # agentgate binary
    policy/             # root-owned policy parser/validation
  web/                  # Vite + TypeScript PWA; build to static assets
  packaging/
    systemd/
    deb/
  tests/
    integration/
    vm/
    security/
  docs/
    THREAT_MODEL.md
    INSTALL.md
    RECOVERY.md
    PROTOCOL.md
    SECURITY.md
    ADR/
  .github/workflows/
```

## 15. Definition of done

- One clean Ubuntu host can be installed from a documented, pinned release without Python/Node runtime.
- Installer refuses to label an existing unrestricted sudo agent as protected.
- An unprivileged agent can request an exact authorized action; iPhone approves with a **fresh passkey ceremony**; only that action runs once.
- Unsafe commands remain blocked regardless of whether the agent ignores prompt instructions.
- CI covers failure and bypass cases above; package includes documented rollback and separate emergency admin path.
- Benchmark results and upstream comparison are documented. No claims of full sandbox security or third-party security audit unless demonstrated.

## 16. Implementation-agent instructions

Start with **Phase 0**, not code generation. Read this spec and inspect the linked competitors and current sudo/Linux documentation. Produce: (a) concise architecture decision records, (b) concrete threat model including hub compromise and user/agent/root separation, (c) a prioritized GitHub-style issue plan with test criteria, (d) explicit open security questions. Then implement Phase 1 using tests-first where possible. Never weaken an acceptance criterion to make a demo work; ask for human review before installation alters sudoers, polkit, service accounts or SSH access. Do not run untrusted code as root and do not deploy directly to a production machine.

---

### Research references (accessed 2026-11-15)

- https://github.com/douglasjordan2/sudo-approve
- https://github.com/square/sudo_pair
- https://github.com/crypdick/sudoplz
- https://github.com/Z7Lab/agent-sudo
- https://github.com/daemonsudo/daemonsudo
- https://www.man7.org/linux/man-pages/man8/sudo_plugin.8@@sudo.html
- https://docs.rs/webauthn-rs/latest/webauthn_rs/
- https://developer.apple.com/documentation/usernotifications/sending-web-push-notifications-in-web-apps-and-browsers
