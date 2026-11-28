#!/bin/sh
# Builds the PAM module, the approver and the CLI, then runs the P1-08 suite in a disposable ubuntu:26.04 container.
# Nothing is installed on the host.
set -eu
cd "$(dirname "$0")/../.."
export PATH="$HOME/.cargo/bin:$PATH"
# The CLI embeds root's enrolment page from the PWA build; without it `rootnod admin enroll` refuses to start.
[ -f web/dist/enroll.html ] || { echo "build web/ first (cd web && bun run build)" >&2; exit 1; }
cargo build -q -p pam-rootnod --lib
cargo build -q -p rootnod-approver -p rootnod -p rootnod-proxy --bins
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp target/debug/libpam_rootnod.so target/debug/rootnod-approver target/debug/rootnod target/debug/rootnod-proxy tests/container/p1-08.sh "$stage/"
chmod -R a+rX "$stage"
# CAP_SYS_PTRACE: sudo is setuid and non-dumpable, so reading its /proc/<pid>/cwd needs it (a real root
# service has it; docker drops it). The approver unit must keep it in CapabilityBoundingSet.
docker run --rm --cap-add SYS_PTRACE -v "$stage:/r:ro" ubuntu:26.04 sh /r/p1-08.sh
