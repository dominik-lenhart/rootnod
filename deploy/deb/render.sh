#!/bin/sh
# Renders the systemd units and the read-tool configs for the .deb into $1 (R-01). deploy/systemd and deploy/etc
# describe a hand install under /usr/local (deploy/INSTALL.md); a Debian package must not install there, so the
# package gets the same files with its own paths. Fails if any /usr/local path is left over.
set -eu

out=${1:?usage: render.sh <out-dir>}
here=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$out/systemd" "$out/etc"

render() {
    sed -e 's#/usr/local/sbin/rootnod-approver#/usr/sbin/rootnod-approver#g' \
        -e 's#/usr/local/bin/rootnod#/usr/bin/rootnod#g' \
        -e 's#/usr/local/libexec/rootnod-#/usr/libexec/rootnod/rootnod-#g' \
        -e 's#/usr/local/lib/rootnod/pam_rootnod.so#/usr/lib/rootnod/pam_rootnod.so#g' \
        "$1" > "$2"
}

for f in "$here"/deploy/systemd/*; do render "$f" "$out/systemd/$(basename "$f")"; done
for f in "$here"/deploy/etc/*; do render "$f" "$out/etc/$(basename "$f")"; done

if grep -rn '/usr/local' "$out"; then
    echo "render.sh: a /usr/local path is left in the package files (above); add it to render()" >&2
    exit 1
fi
