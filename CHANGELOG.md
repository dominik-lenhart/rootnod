# Changelog

All notable changes to rootnod. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/) (see docs/releasing.md). While the major version is 0, a
minor release may change configuration or behaviour: read the notes before upgrading.

## [Unreleased]

## [0.1.0] - 2026-11-28

The first public release. rootnod has run on its author's host since November 2026; it has had no external security
review.

### Added

- Consent mode (ADR-0011): `pam_rootnod` puts every sudo call that the policy does not allow behind a passkey approval
  on the owner's phone. Tested with sudo-rs on Ubuntu 26.04.
- The root-side approver verifies every passkey assertion itself against pinned credentials (ADR-0003); the hub and
  the PWA only relay. Enrolment at root's terminal with a fingerprint check.
- Secret vault (ADR-0012): `rootnod run --secret ENV=name -- cmd`, `rootnod secret get`, per-secret policies,
  session grants, group grants, project binding, git credential and header helpers, `--secret-file`/`--secret-dir`,
  `.rootnod.toml` profiles, `--wait`, import and quarantine of plain-text token files, a paper copy of the vault key.
- Web Push and the PWA through Tailscale Serve, unlock for single requests (ADR-0014, off by default).
- Request explanations by a sandboxed model (ADR-0013) and opt-in automatic approval of low and medium risk sudo
  requests (ADR-0016, off by default; never for secrets).
- `rootnod-proxy` (ADR-0015): agents use an `allow` secret without holding it; GitHub App installation tokens.
- `rootnod doctor`, `rootnod doctor --scan`, `rootnod hook pre-commit`, `rootnod admin sudo suggest`.
- `rootnod --version`.
- Release packaging: one `.deb` per architecture (amd64, arm64) with a minisign-signed checksum list, an SBOM and
  build provenance (docs/releasing.md). The package changes nothing about sudo and refuses removal while sudo is
  gated.
- RECOVERY.md: lost phone, renamed host, approver or hub down, lost vault key.

### Security

- No allow rule covers a command that reads out what other services keep secret (review M2): `systemctl cat` and
  `show`, `docker inspect` and `logs`, `docker ps --no-trunc`, `nginx -T`, the journal beyond one unit or with every
  field, `docker cp`, `export`, `save`, `top`, `attach` and `compose`/`stack config` (also through `docker-compose`
  and `podman`), and `systemctl status` without a unit, of a slice, user manager, PID, glob or path, or with options
  beyond `--no-pager`, `-l` and `-n`. The journal and status checks are allow lists of narrow forms, so an unknown
  option asks; commands behind wrappers (`env`, `timeout`) and in shell strings are found too (a net: shell quoting
  can hide a word from it). Such a command gets a card (rule id `discloses`) even where the policy allows it, and
  automatic approval never decides it. The shipped policy no longer lists `systemctl cat`, `systemctl show`, `docker
  inspect` and `docker logs`. **Operators:** if your `/etc/rootnod/policy.toml` allows any of these, they now ask;
  nothing else changes.

[Unreleased]: https://github.com/dominik-lenhart/rootnod/compare/v0.1.0...main
[0.1.0]: https://github.com/dominik-lenhart/rootnod/releases/tag/v0.1.0
