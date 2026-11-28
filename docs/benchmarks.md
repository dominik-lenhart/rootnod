# Measurements

Numbers for R-02, measured on 2026-11-27 on the reference host (x86_64, 12 cores, Ubuntu with sudo-rs, consent mode
switched on). They describe one host and one day, not a guarantee. Re-measure for each minor release and update this
page.

## Binary and package size

Release profile (`lto = "thin"`, stripped), x86_64, from `deploy/deb/build.sh`:

| File | Size |
|---|---|
| `rootnod_<version>_amd64.deb` | 6.6 MiB |
| `rootnod-hub` (embeds the PWA) | 10.2 MiB |
| `rootnod-proxy` | 7.0 MiB |
| `rootnod-approver` | 5.1 MiB |
| `rootnod` (CLI, embeds the enrolment page) | 2.1 MiB |
| `rootnod-explain-read` | 0.6 MiB |
| `rootnod-judge` | 0.5 MiB |
| `pam_rootnod.so` | 0.3 MiB |

## Memory at idle

Resident set size from `ps -o rss`, both services up for about three days with daily use (a few dozen requests a
day):

| Service | RSS |
|---|---|
| `rootnod-approver` | 17 MiB |
| `rootnod-hub` | 18 MiB |

The explainer and the judge are socket-activated per request and hold no memory between requests.

## sudo latency for an allowed command

What every `sudo` on the allow list costs, with no card on the phone: `systemctl is-active rootnod-approver`, 15
runs each, median (min to max):

| | Median | Range |
|---|---|---|
| without sudo | 8 ms | 4 to 9 ms |
| `sudo` (sudo-rs, `pam_rootnod`, approver, policy `allow`) | 31 ms | 26 to 37 ms |

The difference includes sudo-rs itself, not only rootnod. Not measured: the time from a request that needs a card to
the push on the phone and back. It is dominated by push delivery (Apple's and the browser's push services) and by the
owner.

## Code that runs as root

Non-test, non-comment lines of Rust in the crates linked into the approver and the PAM module (test modules after
`#[cfg(test)]` excluded):

| Crate | Lines |
|---|---|
| approver | 7,078 |
| vault | 842 |
| policy | 826 |
| core | 799 |
| passkey | 786 |
| judge (library part) | 471 |
| explain-read (library part) | 469 |
| redact | 385 |
| pam | 368 |
| **Total** | **12,024** |

Phase 0 set a target of under 3,000 lines ([COMPARISON.md](phase0/COMPARISON.md)). rootnod missed it: the vault
(ADR-0012), the proxy support (ADR-0015) and automatic approval (ADR-0016) all live in the approver, which runs as
root. It still has no async runtime and no HTTP stack, and its unit allows only Unix sockets
(`RestrictAddressFamilies=AF_UNIX`); the network-facing code runs in the hub and the proxy under their own users.
