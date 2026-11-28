# rootnod

**A human nod for root.** Your AI agents keep working exactly as before. When one of them runs `sudo` (anything beyond a short read-only allow list) or asks for a managed secret, your phone gets a push notification. You see the exact command line and approve it with a passkey. Nothing runs as root without that nod, unless you switch on the opt-in auto-approval (ADR-0016, off by default): then a sudo request that a sandboxed model rates low or medium, and that passes fixed rules, runs without a card. Secrets are never covered.

v1 is **consent mode** (ADR-0011). It plugs into sudo through PAM (works with Ubuntu's sudo-rs) and needs no user migration. It does not contain an agent that can already reach root another way, for example through the docker group, and `rootnod doctor` tells you which of these paths remain. Contained mode is a later stage.

> **Status: pre-alpha, in daily use on the author's own host.** Consent mode (PAM-gated sudo with passkey approval on the phone) and the secret vault work and are covered by unit, container and browser tests. There has been no external security review: read [SECURITY.md](SECURITY.md) and [RECOVERY.md](RECOVERY.md) before relying on it.

## Install

rootnod needs Linux with systemd, sudo-rs (tested on Ubuntu 26.04), Tailscale for the phone, and a device with
passkeys and Web Push (tested: iPhone as a Home Screen app, Mac Safari). Two optional features, request explanations
(ADR-0013) and auto-approval (ADR-0016), run the [Claude Code](https://claude.com/claude-code) CLI in a sandbox and need
a Claude subscription; INSTALL.md steps 9 and 11 set them up, and without them rootnod works the same. Each [release](https://github.com/dominik-lenhart/rootnod/releases) has a `.deb` for amd64 and arm64,
a minisign-signed checksum list, an SBOM and build provenance.

```sh
apt install ./rootnod_<version>_amd64.deb      # download and verification commands are in INSTALL.md, step 1; changes nothing about sudo yet
```

Then follow [deploy/INSTALL.md](deploy/INSTALL.md): configuration, vault key, Tailscale, two passkeys, a tested
break-glass root login, and only then the switch that puts sudo behind rootnod. Building from source works too
(`deploy/deb/build.sh` builds the same package).

## For agents

```sh
rootnod secret list                                        # names, groups, how each is released; never values
rootnod run --secret CF_API_TOKEN=infra/cloudflare -- wrangler deploy
rootnod doctor                                             # is the vault reachable, is sudo gated, which token files are still lying around
```

The value goes only into the command's environment, and the command's output is scrubbed of it (also base64, hex and URL-encoded). The scrubbing is a net for accidents such as `curl -v`, not a security boundary: the command runs as the agent's user. `rootnod secret get` prints a value and always needs an approval.

## Why another one?

Several tools gate agent privileges already. [docs/phase0/COMPARISON.md](docs/phase0/COMPARISON.md) compares them. None of them combines all of the following:

- typed actions instead of shell strings,
- a root executor that verifies the passkey assertion itself, so a compromised web hub cannot approve anything,
- caller identity taken from kernel peer credentials (`SO_PEERCRED`/`SO_PEERPIDFD`) instead of bearer tokens,
- an honest preflight that reports **NOT PROTECTED** while the agent still has a root-equivalent bypass such as `NOPASSWD: ALL`, the `docker` group or a writable root-run script.

## Shape

```
agent: sudo <cmd> ─▶ sudo-rs ─▶ pam_rootnod.so ──(root-only unix socket)──▶ rootnod-approver (root, no network)
                                                                             ▲   │ command line + challenge D
                                                                             │   ▼
                                                             assertion ──── rootnod-hub (unprivileged, loopback)
                                             │  PWA + Web Push via Tailscale Serve
                                             ▼
                                        owner's phone (passkey)
```

## Documents

- [Original spec](docs/spec/original-spec.md) (working name `agentgate`, renamed: see ADR-0001)
- [Upstream comparison](docs/phase0/COMPARISON.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Bypass checklist and red-team cases](docs/BYPASS_CHECKLIST.md)
- [Architecture decision records](docs/ADR/)
- [Open security questions](docs/OPEN_QUESTIONS.md)
- [Prioritized implementation plan](docs/PLAN.md)
- [Install guide](deploy/INSTALL.md) and [recovery](RECOVERY.md)
- [Releasing and verifying releases](docs/releasing.md), [dependencies](docs/dependencies.md), [measurements](docs/benchmarks.md)
- [Changelog](CHANGELOG.md)
- [Agent guide](AGENTS.md)

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
