# Phase 0: Upstream comparison

Accessed 2026-11-15. Each project's source was read only; none of it was executed. Citations refer to the upstream repo at the commit listed.

## Summary

| Project | License | Activity | How root is gated | Command form | Approval strength | Verdict |
|---|---|---|---|---|---|---|
| [sudo-approve](https://github.com/douglasjordan2/sudo-approve) @ `58e9496` | MIT | 9 commits, last 2026-07-06, 0 tests | Root executor (Python, loopback TCP) that polls an unprivileged Flask hub | **Shell string**, `subprocess.run(shell=True)` as root | WebAuthn checked **only by the hub**; Ed25519 decision signed by the hub | Reuse ideas, do not fork |
| [square/sudo_pair](https://github.com/square/sudo_pair) | Apache-2.0 | Dormant since 2022–23, describes itself as prerelease | sudo approval/IO plugin | sudo argv | Second local Unix user types `y` on a socket | Plugin precedent only |
| [crypdick/sudoplz](https://github.com/crypdick/sudoplz) | MIT | Small, active | askpass + age-encrypted sudo password + GUI/TOTP | `/proc/ppid/cmdline` | Same-user GUI click | Wrong model; README says it does not work with sudo-rs |
| [Z7Lab/agent-sudo](https://github.com/Z7Lab/agent-sudo) | none | 1 day of commits | NOPASSWD gatekeeper script + path allowlist | Path checked, arguments unchecked | No human | Ideas for the auto-allow tier |
| [daemonsudo](https://github.com/daemonsudo/daemonsudo) | MIT | Early, active | MCP proxy + agent hooks (no privilege boundary) | Tool name + arguments | Capability link / Telegram nonce | Receipt-ledger ideas |

## sudo-approve (closest functional match)

**Security finding reported privately.** Reading the code turned up a security issue, which was reported to the maintainer by email on 2026-11-28, together with some smaller points. Its details stay out of this repository until a fix is released or until 2027-02-26, whichever comes first; this section will then be completed.

**Design differences** (visible in sudo-approve's own README and code):

1. **The hub is the only verifier** of the passkey, the HMAC token and the signing key; the executor trusts the hub's signed decision. Positive: the hub cannot inject a command, because the executor only runs commands it submitted itself (`executor.py:98`).
2. **Arbitrary shell as root by design.** Root's environment is inherited, so there is TOCTOU on referenced files.
3. **Caller identity is a bearer file over loopback TCP.** There are no peer credentials, and `session_id` is hard-coded to `"current"`.
4. **The single-use record is flushed but not fsynced.**

**Reused as ideas, not code:** the hub/executor split with the executor pulling, "executor only executes what it submitted", decisions bound to host, request, nonce and expiry, recording the nonce before execution, CAS state updates, QR onboarding, and the service-worker push pattern.

**Why a rewrite rather than a fork:** the flaws are in the design (shell model, hub-trusted verification, IPC), not in individual lines. Fixing them replaces the command model, verifier, challenge scheme and IPC, which leaves almost nothing of the original. The project has no tests to inherit.

## Measurable axes the rewrite must win on

These numbers are release-gated (see PLAN.md, R-02).

| Axis | sudo-approve | rootnod target |
|---|---|---|
| Components whose compromise yields root execution without a human | the hub (see the privately reported finding above) | **0** (executor verifies the assertion against pinned keys) |
| Unauthenticated state-changing endpoints | withheld until the private report is closed | **0** |
| Command representation | shell string as root | typed action, schema-validated, fixed argv |
| Caller identity | bearer token file | `SO_PEERCRED` + `SO_PEERPIDFD` |
| Single-use record | flushed, not fsynced | fsync before exec; restart yields `unknown`, never a re-run |
| Runtime dependencies on the server | Python 3.11 + 6 packages + CDN JS | 3 static-ish binaries, embedded assets |
| Code running as root | about 200 lines of Python plus the interpreter and `cryptography` | target < 3 kLoC of Rust, no async runtime, no HTTP |
| Tests | 0 | the acceptance suite from spec §12 |

## sudo plugin API and sudo-rs (affects spec phase 5)

- sudo ≥ 1.9 offers an `approval_plugin` with `open`, `check` and `close` hooks. It receives `run_argv`, `run_envp`, `user_info` and `command_info`. `check()` is a synchronous C callback. sudo_pair shows that blocking in it works, but the documentation does not guarantee this.
- Square's `sudo_plugin` and `sudo_plugin-sys` crates were last released in 2020 and are effectively unmaintained.
- **sudo-rs, the default `sudo` on Ubuntu ≥ 25.10, has no plugin API at all.** The askpass approach is also blocked there.
- **Consequence:** native sudo integration would require switching the host back to `sudo.ws` through `update-alternatives`. That is a host-wide change of security-critical software. Phase 5's sudo plugin is therefore demoted to "probably never" (ADR-0007).

## Name

`agentgate` is taken on GitHub by at least two direct competitors in the same space (human-approval gateways for agents), and `agentgateway` (6k stars) floods search results. The project is renamed **rootnod** ("a nod for root"). No crates.io crate and no exact GitHub repo use that name as of 2026-11-15.
