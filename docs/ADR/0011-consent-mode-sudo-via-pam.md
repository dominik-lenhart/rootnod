# ADR-0011: v1 is "consent mode": phone approval for sudo via PAM; agents otherwise unchanged

- Status: proposed (owner direction 2026-11-15)
- Date: 2026-11-15
- Supersedes: ADR-0007; narrows ADR-0002 and ADR-0009 to a later "contained mode"

## Context
The owner's requirement: agents keep doing everything exactly as today. The only additions are that `sudo`, and selected sensitive secrets, need an approval on the phone. Only critical operations should prompt.

## Spike result (throwaway container, ubuntu:26.04, sudo-rs 0.2.13, `pam_exec` standing in for the module)
- sudo-rs runs the PAM `auth` stack of service `sudo` (`sudo-i` for `-i`) **without a tty**, and exit 0 or non-zero from the module allows or denies the command.
- The PAM module runs inside the sudo process. The parent's `/proc/<pid>/cmdline` gave the exact command (`sudo sh -c echo hi; whoami`). `PAM_USER` and `PAM_RUSER` are set, and `PAM_TTY` is empty for agents.
- Without a tty, every `sudo` called PAM again, so there was no cached reuse. `Defaults timestamp_timeout=0` makes this uniform for tty sessions too.
- `sudo -n` fails with "interactive authentication is required" **without calling PAM**. Agent instructions must use plain `sudo`.
- A deny surfaces as `sudo: PAM error: System error`. The module should print a clear message of its own.

## Real-module spike (M0-02, 2026-11-16, Rust `pam_rootnod.so`, `tests/container/m0-02.sh`)
All 27 cases pass in the container: allow and deny with and without a tty, EOF, garbage, missing socket, a socket owned by a non-root uid, malformed module arguments, a panic inside the module, an approver that never answers, an approver killed mid-wait, Ctrl-C while waiting, `-u`, `-i` (service `sudo-i`), `-s`, `-E`, `-S`, `-n`, and `timestamp_timeout=0`. Three sudo-rs behaviours shape the module (confirmed in the sudo-rs 0.2.13 source):
- **`PAM_AUTH_ERR` is retried** up to `passwd_tries` (3) times, so one deny would cause three approval requests. The module returns `PAM_PERM_DENIED`, which ends authentication at once. The suite asserts exactly one approver call per deny.
- **A conversation message without a terminal fails authentication.** sudo-rs stores the converser's "A terminal is required to authenticate" error and returns it even when every module returned success. The module therefore uses the PAM conversation only when `PAM_TTY` is set. Otherwise it writes its status line to stderr, and only when fd 2 is a pipe, socket or character device: if the caller closed fd 2, it could be a file root opened.
- **SIGINT and SIGQUIT are blocked during `pam_authenticate`.** Ctrl-C cannot interrupt a blocking wait. The module waits in 200 ms slices and checks `sigpending()`, so Ctrl-C abandons the request (denied about 0.3 s after the signal in the suite).
- With a tty and the default timestamp, a second `sudo` in the same session skipped PAM. `timestamp_timeout=0` is required (rollout step 4), and the suite checks it.
- The approver can read the requester from the kernel: `SO_PEERCRED` gives the sudo process (uid 0), and `/proc/<pid>/cmdline` of that process is the exact sudo command line (`sudo touch /tmp/ran`). Its parent gives the ancestry.

## Decision
- **Components:**
  - `pam_rootnod.so` (Rust cdylib, thin): connects to `/run/rootnod/approver.sock`, checks that the server's uid is 0, waits up to a timeout and returns `PAM_SUCCESS` or `PAM_PERM_DENIED` (not `PAM_AUTH_ERR`, which sudo-rs retries; see M0-02). Any error means deny. No policy logic and no crypto run inside sudo.
  - `rootnod-approver` (root daemon, the former "executor" minus execution):
    - accepts only uid-0 peers (sudo processes);
    - obtains a pidfd for the peer and reads the command line, cwd, uid and process ancestry **itself**;
    - evaluates root-owned policy rules;
    - for `ask`, builds the canonical request and digest D and verifies the passkey assertion against pinned keys (ADR-0003);
    - writes the decision to the journal (ADR-0005).
  - `rootnod-hub`: unchanged (unprivileged user, PWA, Web Push, relay).
- **Policy rules** match the parsed sudo argv: `allow` (no prompt), `ask` (phone) or `deny`. The default is `ask`. Any sudo option other than plain `sudo <cmd>` or `-u root` (for example `-E`, `--preserve-env`, `-s`, `-i`, `-u other`) is never matched by an `allow` rule.
  - The shipped `allow` list holds read-only diagnostics only: `systemctl status|is-active|show|cat|list-*`, `journalctl` with read flags, `ss`, `iptables -S`, `angie -t`, `docker ps|logs|inspect`.
  - The owner extends the list through the policy file, which is root-owned and changed through an approved sudo.
- **Grants:** the phone can approve "this exact command again for 1 h" or "anything matching this rule for 15 min", always scoped to one uid and recorded in the journal. This addresses approval fatigue (Q-4 is now decided).
  - A **rule grant** is a temporary allow rule. It covers only requests that the rule matches as an allow rule would: a plain `sudo [-u root] cmd`, the exact command (no basename fallback) and no option under a wildcard. A looser match asks again and cannot be approved with a rule grant (security review, 2026-11-16).
  - A **command grant** is **off by default** (owner decision, 2026-11-16; `command_grants = true` in `approver.toml` enables it): four review rounds each found new ways a program reads files the check cannot see. When enabled, it is keyed on the argv text, so it is offered and honoured only while the working directory, the executable (resolved through `secure_path`) and every path in the arguments sit on a root-only writable chain (root-owned, not group- or world-writable, symlinks followed). The check runs again on every use, outside the approver lock. Consequence: a command run from the agent's own home or project directory never gets a command grant, because tools like `make` read files there implicitly.
    - Arguments must have a shape whose file references are visible: plain words and paths (`[A-Za-z0-9._+/-]`, plus `@,%` only without `/`), single-letter short options (`-X`), `--name` and `--name=<word or path>`. Option clusters and attached values (`-rf`, `-Csub`, `-f/path`), `if=/path`, any `:` (`host:file` cannot be told apart from `user:group`), spaces, quotes, `~`, `$` and `..` mean ask every time.
    - The direct entries of the cwd and of directory arguments must be trusted too, symlinks by their target (not recursive, at most 4096 entries). Every `secure_path` candidate up to the chosen executable must be root-only. Bare names resolve like sudo (first executable file) through `secure_path` in `approver.toml`, which must equal sudo's (`rootnod doctor` checks it).
- **Secrets:** an encrypted vault inside rootnod, released only on approval (ADR-0012).
- **The agent user stays as it is.** No user migration, no workspace move. The only change on the host is that `NOPASSWD: ALL` becomes a password-required rule, so sudo goes through PAM.
- **Approve from any enrolled device.** Push goes to every subscribed device: the iPhone as a Home Screen PWA, and the Mac through Safari Web Push, which needs no install. Passkeys synced through iCloud Keychain work on both. The owner's own interactive `sudo` is gated the same way (owner decision), so there is no password prompt, only a tap.
- **The approval UI** shows the exact command line, cwd, uid and the process ancestry (for example `t3 → claude → bash`, or `sshd → bash`) as an untrusted hint of who is asking.

## What consent mode does NOT protect against (shown honestly in `doctor` and in the UI)
- **Docker group membership.** `docker run -v /:/host` is root without sudo. Consent mode stops agents from using root *through sudo* without the owner, which covers ordinary and mistaken use. It does not stop a deliberately malicious or injected agent that uses docker. Closing that gap is "contained mode" (later): a filtering docker socket proxy, or the separate user from ADR-0009.
- **Anything the owner's uid can already do** (other hosts via SSH keys, files in the owner's home).
- **Password fallback is weak** when agent and owner share a uid, because the agent can modify the owner's shell (an alias `sudo=...`) to capture a typed password. Break-glass therefore does not rely on the owner's password. See RECOVERY (separate root SSH key or provider console).

## Consequences
- Agents' behaviour stays the same apart from two changes: drop `-n`, and use `rootnod secret` instead of reading token files.
- The typed-action executor (ADR-0002) is no longer needed for v1. It stays the design for contained mode.
- The PAM module runs inside a setuid binary, so it must be minimal, must not panic (`panic = "abort"` is not acceptable either: catch and deny), and needs fuzzing of its socket protocol.
