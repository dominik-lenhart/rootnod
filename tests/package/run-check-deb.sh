#!/bin/sh
# Checks a built .deb in disposable ubuntu:26.04 containers (R-01): the package checks of check-deb.sh, then the P1-08
# sudo suite (tests/container/p1-08.sh) with the binaries and the PAM module taken from the package, so the suite runs
# what a user installs. Nothing is installed on the host.
#
#   tests/package/run-check-deb.sh target/debian/rootnod_<version>_<arch>.deb
#   DOCKER="docker --context rootless" tests/package/run-check-deb.sh ...     # rootless daemon
set -eu
cd "$(dirname "$0")/../.."
deb=${1:?usage: run-check-deb.sh <rootnod.deb>}
docker=${DOCKER:-docker}
# `rootnod --version` prints the upstream version: a prerelease is 0.2.0-rc.1 there and 0.2.0~rc.1 in the package.
version=$(dpkg-deb -f "$deb" Version | tr '~' '-')

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp "$deb" "$stage/rootnod.deb"
cp tests/package/check-deb.sh tests/container/p1-08.sh "$stage/"
mkdir "$stage/x"
dpkg-deb -x "$deb" "$stage/x"
cp "$stage/x/usr/lib/rootnod/pam_rootnod.so" "$stage/libpam_rootnod.so"
cp "$stage/x/usr/sbin/rootnod-approver" "$stage/x/usr/bin/rootnod" "$stage/x/usr/bin/rootnod-proxy" "$stage/"
rm -rf "$stage/x"
chmod -R a+rX "$stage"

$docker run --rm -e VERSION="$version" -v "$stage:/r:ro" ubuntu:26.04 sh /r/check-deb.sh
# CAP_SYS_PTRACE as in tests/container/run-p1-08.sh.
$docker run --rm --cap-add SYS_PTRACE -v "$stage:/r:ro" ubuntu:26.04 sh /r/p1-08.sh
