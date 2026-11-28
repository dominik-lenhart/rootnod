# Dependencies

How rootnod keeps its dependency tree in check (R-03), and the hand review of the code that runs inside sudo.

## Rules

- **`cargo deny`** runs in CI on every change and weekly (`deny.toml`): RustSec advisories and yanked crates fail the
  build, licences are an allow list, crates come from crates.io only, and OpenSSL (`openssl`, `openssl-sys`,
  `native-tls`) is banned. A separate CI job checks with `cargo tree` that no OpenSSL crate is in the tree at all.
- **Pinned toolchain and actions.** `rust-toolchain.toml` pins Rust 1.100.0; every GitHub Action is pinned to a full
  commit SHA, updated by Dependabot as a reviewed pull request.
- **An SBOM with every release.** The release workflow writes a CycloneDX SBOM per shipped binary
  (`rootnod-<tag>-sbom.tar.gz`, listed in the signed `SHA256SUMS`).
- **New crates on the root side are reviewed.** The approver and the PAM module run as root. A new dependency there
  needs a reason in the commit message; prefer the standard library or a few lines of our own.

## The PAM module (reviewed 2026-11-27)

`pam_rootnod.so` is loaded into setuid sudo, so every line of it runs as root in a process the agent started. It is
kept to one dependency:

| Crate | Version | Why | Review |
|---|---|---|---|
| `libc` | 0.2.191 | `SO_PEERCRED` and the few syscalls below | Maintained by the Rust project (rust-lang/libc). Declarations and constants only, no code of its own runs at load time; its build script only selects `cfg`s for the target and rustc version. No transitive dependencies. |

What the module uses from it: `getsockopt` with `SOL_SOCKET`/`SO_PEERCRED` and `ucred` (the approver's socket must be
uid 0), `getuid`, `fstat` and the `S_IF*` constants plus `fcntl(F_GETFL)` with `O_ACCMODE` (where a status line may
be written), `write`, `sigpending`/`sigismember` with `SIGINT`/`SIGQUIT` (Ctrl-C denies). libpam itself is linked as
`libpam.so.0` from the system (`#[link(name = "libpam.so.0", modifiers = "+verbatim")]`), so no `-dev` package or
binding crate is involved.

Everything else is the standard library: `UnixStream` to the approver, `catch_unwind` at the FFI boundary (the release
profile keeps `panic = "unwind"` for it; a caught panic denies). The `test-panic` feature exists for the container
suite only and is never built into a release: `tests/package/check-deb.sh` checks the shipped module for it.

Review again whenever `crates/pam/Cargo.toml` or `Cargo.lock`'s `libc` entry changes.

## The other binaries

Distinct crates in each binary's normal dependency tree (`cargo tree -e normal`, 2026-11-27):

| Binary | Runs as | Crates |
|---|---|---|
| `pam_rootnod.so` | root (inside sudo) | 2 (itself and `libc`) |
| `rootnod-explain-read` | dynamic user | 18 |
| `rootnod-judge` | dynamic user | 35 |
| `rootnod-approver` | root, no network | 69 |
| `rootnod` (CLI) | the caller | 71 |
| `rootnod-proxy` | `rootnod-proxy` | 157 |
| `rootnod-hub` | `rootnod-hub` | 172 |

The approver's direct dependencies are `aws-lc-rs` (vault encryption), `base64`, `getrandom`, `nix`, `serde`,
`serde_json`, `sha2`, `toml`, `zeroize` and rootnod's own crates. It has no async runtime and no HTTP stack; the
network-facing crates (axum, reqwest, rustls) live in the hub and the proxy, which run unprivileged.
