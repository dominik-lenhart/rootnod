#!/bin/sh
# Builds the PAM module (normal and test-panic builds) and the stand-in approver, then runs the M0-02 suite in a
# disposable ubuntu:26.04 container. Nothing is installed on the host.
set -eu
cd "$(dirname "$0")/../.."
export PATH="$HOME/.cargo/bin:$PATH"
cargo build -q -p pam-rootnod --lib --example spike_approver
cargo build -q -p pam-rootnod --lib --features test-panic --target-dir target/test-panic
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp target/debug/libpam_rootnod.so "$stage/libpam_rootnod.so"
cp target/test-panic/debug/libpam_rootnod.so "$stage/libpam_rootnod_panic.so"
cp target/debug/examples/spike_approver "$stage/"
cp tests/container/m0-02.sh "$stage/"
chmod -R a+rX "$stage"
docker run --rm -v "$stage:/r:ro" ubuntu:26.04 sh /r/m0-02.sh
