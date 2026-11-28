#!/bin/sh
# Builds the rootnod .deb for this machine's architecture into target/debian (R-01). Used by the release workflow and
# by the package check in CI; runs the same on a developer machine (through `heavy` on a shared host).
#
#   deploy/deb/build.sh            # bun and cargo-deb must be installed
#   DEB_VERSION=0.2.0~rc.1 deploy/deb/build.sh   # a prerelease: Debian orders "~" before the release
#
# The PWA is built first and required (ROOTNOD_REQUIRE_PWA=1): a hub without it cannot approve anything.
set -eu

here=$(cd "$(dirname "$0")/../.." && pwd)
cd "$here"

(cd web && bun install --frozen-lockfile && bun run build)
ROOTNOD_REQUIRE_PWA=1 cargo build --release --locked \
    -p rootnod -p rootnod-approver -p rootnod-hub -p rootnod-proxy -p rootnod-judge -p rootnod-explain-read -p pam-rootnod

rm -rf target/deb
deploy/deb/render.sh target/deb
rm -rf target/debian
cargo deb --no-build --locked -p rootnod ${DEB_VERSION:+--deb-version "$DEB_VERSION"} --output target/debian/
ls -l target/debian/*.deb
