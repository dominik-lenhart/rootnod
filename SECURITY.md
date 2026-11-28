# Security policy

rootnod decides who gets root on a host, so security reports are welcome and taken seriously.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a security problem.**

Report privately through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/dominik-lenhart/rootnod/security/advisories/new) (Security tab of the
repository). Only the maintainers see the report.

Please include the affected version (`rootnod --version`) or commit, the steps, what you expected, what happened,
and the impact you see. Use test hosts and test secrets; never send a real token, vault key or journal. If you
accidentally obtained someone's real secret, say so and delete it.

What to expect (targets, not a contract): acknowledgement within 3 working days, an assessment within 10 working
days, and coordinated disclosure after a fix is available. Reporters who act in good faith, test only on systems
they own and avoid harming other people's data will not face legal action from the maintainers.

## Supported versions

rootnod is pre-1.0 and has had no external security review. Security fixes go into the latest release and `main`;
there are no backports to older releases. Upgrade by installing the new `.deb` (deploy/INSTALL.md); the package
restarts running services, approver first.

## Scope

In scope, for the code in this repository and the configuration under `deploy/`:

- running anything as root through sudo without an owner's approval when policy says `ask`, or with an approval for a
  different request (wrong command line, wrong uid, wrong host, replayed or expired challenge)
- releasing a secret without the approval its policy demands, to a different uid, session, project or command, or
  leaking a value into the journal, a log, the hub, a push, an error message or a world-readable file
- enrolling a passkey, revoking one or changing policy, the vault or automatic approval without root
- anything the hub, the PWA, the proxy, the explainer or the judge can do beyond what the threat model grants them
  (docs/THREAT_MODEL.md: H-*, J-*, V-*)
- a PAM module or approver failure that lets sudo through instead of denying (rootnod must fail closed)
- an automatic approval (ADR-0016) of a request that the fixed rules should have sent to the phone

Out of scope:

- an agent that already has another root path: `NOPASSWD` rules, the `docker` group, writable root-run scripts,
  polkit. Consent mode does not contain such an agent, and `rootnod doctor` reports these paths (THREAT_MODEL G-1,
  G-10)
- a compromised kernel or root, physical access to an unlocked phone, a compromised Tailscale control plane
- what an approved command does: approving `sudo rm -rf /` runs it
- a model's judgement as such. A request rated wrongly by the judge is in scope only where the fixed rules around it
  (ADR-0016) should have stopped it
- the nets listed below, which are documented as nets and not boundaries

## Known limits

Read the [threat model](docs/THREAT_MODEL.md) before you rely on rootnod, in particular:

- In consent mode (v1) agents keep the owner's uid. rootnod gates `sudo` and the release of secrets; it does not contain an agent that can reach root another way (for example the docker group). `rootnod doctor` lists such paths.
- A secret injected with `rootnod run` lives in the environment of a process of the agent's uid, which that uid can read. The output scrubbing of `rootnod run` is a net for accidents, not a boundary.
- `rootnod run --secret-file`/`--secret-dir` writes a value to a private file (0600 in a 0700 directory, on a tmpfs where there is one) that is removed when the command ends, or at the next `rootnod run` if `rootnod run` was killed. The agent's uid can read that file while it exists, as it can read the environment. A `.rootnod.toml` profile holds names only; its check for pasted values is a net, too.
- `rootnod helper` (git credential helper, MCP header helper) prints a secret without a tap when the owner marked it as a helper secret and its policy is `allow`. It refuses a terminal or a file as its output, so the value does not land in an agent's tool output by accident; a program of the same uid that pipes it on (`| cat`) still gets it. This, too, is a net, not a boundary.
- `rootnod admin vault recovery export` shows the vault key at root's terminal for a paper copy. Whoever holds that copy and a copy of the vault directory holds every secret: keep it offline. It runs only from a root login (SSH as root or the console): the shipped sudo policy denies it, and the approver refuses a file, a pipe, the journal, and a pty whose master a non-root process holds (an agent's own terminal, tmux, `script`, sudo from a user's terminal). Still a net, not a boundary: root can always read the key.
- `rootnod doctor --scan` and `rootnod hook pre-commit` find known token formats, not every secret: a password a person chose, or a token without a fixed prefix, passes them. `rootnod admin secret leaked <name>` stops further releases at once; it cannot take back a value already released.
- `rootnod-proxy` (ADR-0015) lets agents use an `allow` secret without holding it: it runs under its own system user and adds the value to requests for the upstream the owner fixed at root's terminal. Agents can still do everything the token allows at that upstream, and the proxy's user sees the values it forwards (and, for a GitHub App, short-lived JWTs with the App's full permissions). Its scrubbing of responses is a net, not a boundary.
- The phone's secret card shows labels next to the signed request: the session (read from the agent's own environment) and the repository (a `.git` the agent could have made), both marked unverified, the delivery (`file`, `dir`, marked "requested") and recent use. None of them is signed; the hub only lets them annotate the secrets C names. Hints such as "asked often" or "rotate due" are only hints: nothing loosens a policy on its own. `rootnod run --wait <dur>` keeps a request on the phone longer (up to `max_wait_secs`, at most 2 h), so a stale request can still be approved later. The wait counts from the command's start, asking again never extends it, and a request whose requesting process has ended is abandoned; a restart never turns a pending request into a release.
