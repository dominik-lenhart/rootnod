# Releasing

How rootnod releases are versioned, cut, signed and verified. Adapted from Dove's process.

## Versioning

Semantic versioning, tags `vX.Y.Z`. While the major version is 0, a minor bump may change behaviour or
configuration; read the changelog.

- Patch: bug fixes and security fixes, no configuration changes.
- Minor: new features and additive changes (new config keys with defaults, new journal record types, new socket
  verbs that older clients never send).
- Major: breaking changes to the configuration files, the journal format, the PAM or socket protocols.
- The journal is never rewritten. An approver refuses to start on a journal record it does not know, and the
  configuration files refuse unknown keys, so a rollback across a release that added either is described in that
  release's notes.
- Prereleases use `-rc.N` or `-beta.N` (`v0.2.0-rc.1`). They are marked as prerelease on GitHub; the package version
  uses `~` (`0.2.0~rc.1`), so apt orders them before the release.

## What a release contains

- `rootnod_<version>_amd64.deb` and `rootnod_<version>_arm64.deb`, built on Ubuntu 24.04 (glibc 2.39) by
  `deploy/deb/build.sh`. Each holds every binary, the PAM module (`/usr/lib/rootnod/pam_rootnod.so`), the systemd
  units (none enabled), configuration templates under `/usr/share/rootnod/etc`, the service accounts (sysusers) and
  the documentation. The package creates `/etc/rootnod` and nothing in it, and never touches `/etc/pam.d` or sudoers.
  Its `prerm` refuses removal while a PAM file loads `pam_rootnod`.
- `rootnod-<tag>-sbom.tar.gz`: one CycloneDX SBOM per shipped binary (docs/dependencies.md).
- `SHA256SUMS` over the packages and the SBOM archive, and `SHA256SUMS.minisig`, a minisign signature over it with
  the trusted comment `rootnod <tag>`. The public key is committed at `deploy/release/minisign.pub`.
- GitHub build provenance attestations for the packages and the SBOM archive.

Before the release is created, each package is installed on a fresh `ubuntu:26.04` container and checked
(`tests/package/check-deb.sh`), and the P1-08 sudo suite runs with the binaries and the module taken from the
package. The `Package` workflow does the same on pull requests that touch packaging.

## One-time setup

Generate a signing key without a password (the workflow cannot type one) on a machine that does not run coding
agents, and keep a copy offline:

```sh
minisign -G -W -p deploy/release/minisign.pub -s rootnod-release.key
gh secret set MINISIGN_SECRET_KEY --repo dominik-lenhart/rootnod < rootnod-release.key
```

Commit `deploy/release/minisign.pub`. The secret holds the whole key file. Then delete the local key file, or move
it to the offline copy.

Repository settings: Actions enabled; no special workflow permissions (each job declares its own). Attestations on
private repositories need GitHub Enterprise; public repositories get them for free.

## Release trust

The package installs a root daemon and a PAM module that sudo loads, so whoever can make the workflow sign a build
can run code as root on every host that installs it. The signature proves that the release workflow of this
repository built the package, nothing more. What guards it:

- Only the owner can push to this repository. Keep it that way, use 2FA (a passkey or hardware key) on the GitHub
  account, and give tokens on machines that run agents the narrowest scope and an expiry.
- The `verify` job refuses a tag whose commit is not on `main`. A tag carries its own copy of the workflow, so this
  catches mistakes and a tag pushed by a token that cannot change `main`, not an attacker who controls the account.
- The signing key lives only in the repository secret `MINISIGN_SECRET_KEY` and offline. Never keep an unencrypted
  copy on a machine that runs coding agents.

If the account or the key may be compromised, rotate the key (see "Key rotation") and publish a release that only
the new key signs.

## Cutting a release

1. On `main` with green CI, set `version` under `[workspace.package]` in `Cargo.toml` and refresh `Cargo.lock`
   (`cargo update --workspace`).
2. In `CHANGELOG.md` rename the `## [Unreleased]` content into `## [X.Y.Z] - <date>`, add a fresh empty
   `## [Unreleased]`, and update the compare links at the bottom. The release notes are exactly this section. Say in
   it what an operator must do: a new config key, a changed unit, an order for upgrading (approver before the PAM
   module), a rollback limit.
3. Commit (`release: vX.Y.Z`), push, wait for CI.
4. Tag and push:
   ```sh
   git tag -s vX.Y.Z -m "rootnod vX.Y.Z"      # or -a if you do not sign tags
   git push origin vX.Y.Z
   ```
5. Watch the `Release` workflow. It fails at once if the tag is not `v` + the workspace version, the changelog has no
   section for it, or `deploy/release/minisign.pub` is missing. It builds and checks both packages, writes the SBOM,
   signs `SHA256SUMS`, verifies the signature against the committed public key, attests and creates the release.
6. Verify the published artifacts (next section), then upgrade your own host (deploy/INSTALL.md, "Upgrading").

A failed run before "Create the release" can be re-run from the Actions page. After the release exists, delete it
and the tag (`gh release delete vX.Y.Z --cleanup-tag`) before pushing the tag again, or cut the next patch version.

## Verifying a release by hand

```sh
tag=v0.1.0; arch=amd64
base=https://github.com/dominik-lenhart/rootnod/releases/download/$tag
curl -fsSLO "$base/rootnod_${tag#v}_$arch.deb" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.minisig"

# 1. signature over the checksum list (public key from this repository)
minisign -V -p minisign.pub -m SHA256SUMS
#    the trusted comment line must read exactly: Trusted comment: rootnod v0.1.0

# 2. the package against the list
sha256sum --ignore-missing -c SHA256SUMS

# 3. build provenance (proves the package was built by this repository's workflow)
gh attestation verify "rootnod_${tag#v}_$arch.deb" --repo dominik-lenhart/rootnod
```

`minisign.pub` is `deploy/release/minisign.pub` from this repository; take it from a clone you trust, not from the
release page.

## Key rotation

1. Generate a new key pair (see One-time setup) under a new file name.
2. Replace the secret `MINISIGN_SECRET_KEY`, commit the new `deploy/release/minisign.pub` and say so in the next
   release's notes, which that key signs.
3. If the old key may be compromised, publish the new key through a channel users can check (a signed git tag and an
   announcement) and mark the old releases as untrusted in the notes.

## A bad release

- Do not move or re-upload a tag. Publish a fixed patch release instead.
- Mark the bad release as a prerelease or delete it, so that "latest" resolves to the previous good one
  (`gh release edit vX.Y.Z --prerelease`, `gh release delete vX.Y.Z`).
- If the bad release wrote journal records an older approver does not know, a downgrade alone does not work: say in
  the notes how to go back (as ADR-0015 and ADR-0016 do for their records and keys).
- If the signing key leaked, follow the rotation steps and revoke the repository secret immediately.
