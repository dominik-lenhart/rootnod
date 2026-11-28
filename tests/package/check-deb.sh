#!/bin/sh
# Runs inside a disposable ubuntu:26.04 container (tests/package/run-check-deb.sh) with the .deb at /r/rootnod.deb and
# the expected version in $VERSION. Checks what installing, upgrading and removing the package does to a fresh host.
set -eu

fail() { echo "FAIL: $*"; exit 1; }
pass() { echo "PASS: $*"; }

# The ubuntu image keeps dpkg from installing /usr/share/doc; a real host installs it.
rm -f /etc/dpkg/dpkg.cfg.d/excludes
# A host with sudo (sudo-rs on 26.04) and systemd's tools, as the package expects; the PAM files must stay untouched.
apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo-rs systemd >/dev/null 2>&1
[ -f /etc/pam.d/sudo ] || fail "sudo-rs did not install /etc/pam.d/sudo"

snapshot() { find /etc/pam.d /etc/sudoers /etc/sudoers.d -type f -exec sha256sum {} + 2>/dev/null | sort; }
before=$(snapshot)

dpkg -i /r/rootnod.deb >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "dpkg -i"; }
pass "installs on a fresh ubuntu:26.04"

[ "$(snapshot)" = "$before" ] || fail "/etc/pam.d or sudoers changed"
pass "sudo and PAM configuration unchanged"

[ "$(rootnod --version)" = "rootnod $VERSION" ] || fail "rootnod --version: $(rootnod --version)"
pass "rootnod --version is $VERSION"

check_mode() { [ "$(stat -c '%a %U:%G' "$1")" = "$2" ] || fail "$1 is $(stat -c '%a %U:%G' "$1"), want $2"; }
check_mode /usr/bin/rootnod "755 root:root"
check_mode /usr/bin/rootnod-hub "755 root:root"
check_mode /usr/bin/rootnod-proxy "755 root:root"
check_mode /usr/sbin/rootnod-approver "755 root:root"
check_mode /usr/libexec/rootnod/rootnod-judge "755 root:root"
check_mode /usr/libexec/rootnod/rootnod-explain-read "755 root:root"
check_mode /usr/lib/rootnod/pam_rootnod.so "644 root:root"
check_mode /etc/rootnod "755 root:root"
pass "binaries, module and /etc/rootnod with the expected owners and modes"

for u in approver.service hub.service proxy.service explain.socket explain@.service judge.socket judge@.service; do
    f=/usr/lib/systemd/system/rootnod-$u
    [ -f "$f" ] || fail "missing $f"
    if grep -n '/usr/local' "$f"; then fail "$f names /usr/local"; fi
done
grep -q '^ExecStart=/usr/sbin/rootnod-approver ' /usr/lib/systemd/system/rootnod-approver.service || fail "approver ExecStart"
grep -q '"/usr/libexec/rootnod/rootnod-explain-read"' /usr/share/rootnod/etc/judge-mcp.json || fail "judge-mcp.json path"
if find /etc/systemd/system -name 'rootnod*' | grep .; then fail "a unit was enabled"; fi
if [ -n "$(ls -A /etc/rootnod)" ]; then fail "/etc/rootnod is not empty: $(ls -A /etc/rootnod)"; fi
if dpkg -L rootnod | grep '^/usr/local'; then fail "files under /usr/local"; fi
pass "units shipped with package paths, none enabled, no configuration written"

for u in rootnod-hub rootnod-proxy; do
    getent passwd "$u" | grep -q ':/nonexistent:/usr/sbin/nologin$' || fail "user $u: $(getent passwd "$u")"
done
pass "service accounts without a login shell"

if ldd /usr/lib/rootnod/pam_rootnod.so | grep 'not found'; then fail "pam_rootnod.so has unresolved libraries"; fi
for b in /usr/bin/rootnod /usr/bin/rootnod-hub /usr/sbin/rootnod-approver; do
    if ldd "$b" | grep 'not found'; then fail "$b has unresolved libraries"; fi
done
pass "every library resolves"

if grep -aq 'The rootnod PWA was not built' /usr/bin/rootnod-hub; then fail "the hub carries the placeholder page"; fi
# The test-panic feature (container suite only) must never reach a release module.
if grep -aq 'test_panic' /usr/lib/rootnod/pam_rootnod.so; then fail "the module was built with test-panic"; fi
pass "the hub embeds the PWA"

for d in README.md SECURITY.md RECOVERY.md INSTALL.md CHANGELOG.md copyright; do
    [ -f "/usr/share/doc/rootnod/$d" ] || fail "missing /usr/share/doc/rootnod/$d"
done
pass "documentation installed"

dpkg -i /r/rootnod.deb >/tmp/upgrade.log 2>&1 || { cat /tmp/upgrade.log; fail "reinstall over itself"; }
pass "installs over itself (upgrade path)"

# Removal while sudo is gated would lock sudo for everyone: the package must refuse.
cp /etc/pam.d/sudo /tmp/sudo.pam
sed -i '1i auth [success=done default=die] /usr/lib/rootnod/pam_rootnod.so' /etc/pam.d/sudo
if dpkg -r rootnod >/tmp/remove.log 2>&1; then fail "removed while /etc/pam.d/sudo loads pam_rootnod"; fi
grep -q 'lock sudo for everyone' /tmp/remove.log || { cat /tmp/remove.log; fail "no reason given"; }
[ -f /usr/lib/rootnod/pam_rootnod.so ] || fail "the module is gone after a refused removal"
pass "refuses removal while a PAM file loads pam_rootnod"

# A commented-out line does not block removal.
cp /tmp/sudo.pam /etc/pam.d/sudo
sed -i '1i # auth [success=done default=die] /usr/lib/rootnod/pam_rootnod.so' /etc/pam.d/sudo
mkdir -p /var/lib/rootnod && echo data > /var/lib/rootnod/journal
dpkg --purge rootnod >/tmp/purge.log 2>&1 || { cat /tmp/purge.log; fail "purge"; }
if [ ! -d /etc/rootnod ] || [ ! -f /var/lib/rootnod/journal ]; then fail "purge deleted the owner's data"; fi
getent passwd rootnod-hub >/dev/null || fail "purge deleted the hub user"
[ ! -e /usr/lib/rootnod/pam_rootnod.so ] || fail "the module is still there after purge"
pass "purge removes the files and keeps configuration, state and users"

echo "ALL PASS"
