#!/bin/sh
# Builds the PAM module, the approver, the CLI and the fake judge, then runs the P9-07 suite (auto-approval, ADR-0016)
# in a disposable ubuntu:26.04 container with the real sudo-rs. Nothing is installed on the host.
set -eu
cd "$(dirname "$0")/../.."
export PATH="$HOME/.cargo/bin:$PATH"
# The CLI embeds root's enrolment page from the PWA build; without it `rootnod admin enroll` refuses to start.
[ -f web/dist/enroll.html ] || { echo "build web/ first (cd web && bun run build)" >&2; exit 1; }
cargo build -q -p pam-rootnod --lib
cargo build -q -p rootnod-approver -p rootnod -p rootnod-proxy --bins
cargo build -q -p rootnod-judge --example fake_judge
# The real wrapper and read tool, for the check that a redacted file is only partly read (ADR-0016 §3).
cargo build -q -p rootnod-judge -p rootnod-explain-read --bins
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp target/debug/libpam_rootnod.so target/debug/rootnod-approver target/debug/rootnod target/debug/rootnod-proxy \
    target/debug/examples/fake_judge target/debug/rootnod-judge target/debug/rootnod-explain-read \
    tests/container/p9-auto.sh "$stage/"
chmod -R a+rX "$stage"
# CAP_SYS_PTRACE: sudo is setuid and non-dumpable, so reading its /proc/<pid>/cwd needs it (a real root
# service has it; docker drops it). The approver unit must keep it in CapabilityBoundingSet.
docker run --rm --cap-add SYS_PTRACE -v "$stage:/r:ro" ubuntu:26.04 sh /r/p9-auto.sh
