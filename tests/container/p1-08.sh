#!/bin/sh
# P1-08: the full sudo flow with the real approver, in a throwaway ubuntu:26.04 container. Never run on a host.
# Run with tests/container/run-p1-08.sh.
set -u
[ -f /.dockerenv ] || { echo "refusing to run outside a container"; exit 2; }

apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo-rs procps curl git systemd >/dev/null 2>&1
useradd -m agent
useradd -m stranger
echo 'agent ALL=(ALL) ALL' > /etc/sudoers.d/agent && chmod 440 /etc/sudoers.d/agent
echo 'Defaults timestamp_timeout=0' > /etc/sudoers.d/zz && chmod 440 /etc/sudoers.d/zz
install -d -m 755 /usr/local/lib/rootnod
install -m 644 /r/libpam_rootnod.so /usr/local/lib/rootnod/pam_rootnod.so
install -m 755 /r/rootnod-approver /r/rootnod /r/rootnod-proxy /usr/local/bin/
for svc in sudo sudo-i; do
    printf 'auth [success=done default=die] /usr/local/lib/rootnod/pam_rootnod.so\naccount include common-account\nsession include common-session-noninteractive\n' > /etc/pam.d/$svc
done
install -d -m 700 /etc/rootnod
cat > /etc/rootnod/policy.toml <<'P'
version = 1
default = "ask"
[[rule]]
id = "id"
verdict = "allow"
command = ["id", "**"]
[[rule]]
id = "touch"
verdict = "ask"
command = ["touch", "*"]
[[rule]]
id = "no-shadow"
verdict = "deny"
command = ["cat", "/etc/shadow"]
P
chmod 600 /etc/rootnod/policy.toml
useradd -r -M -s /usr/sbin/nologin rootnod-hub
printf 'host_id = "container"\nttl_secs = 4\nhub_user = "rootnod-hub"\nsecret_users = ["agent"]\n' > /etc/rootnod/approver.toml

FAILS=0
APID=
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAILS=$((FAILS+1)); }
check() { if eval "$2"; then pass "$1"; else fail "$1"; echo "        | $(tail -6 /tmp/out | tr '\n' '|')"; fi; }
start() {
    touch /tmp/approver.log
    n=$(grep -c ready /tmp/approver.log)
    rootnod-approver >>/tmp/approver.log 2>&1 &
    APID=$!
    # Waits for a new "ready" line, not for the socket: a killed approver leaves its socket file behind.
    i=0; while [ "$(grep -c ready /tmp/approver.log)" = "$n" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
}
stop() { kill "$APID" 2>/dev/null; wait "$APID" 2>/dev/null; APID=; }
# Runs sudo as the agent in the background; output in /tmp/out, exit code in /tmp/rc.
# Output goes through a pipe: the module writes its status lines only to a pipe, socket or tty, never to a file.
bg() { rm -f /tmp/rc /tmp/ran; ( { runuser -u agent -- "$@" 2>&1; echo $? > /tmp/rc; } | cat >/tmp/out ) & BG=$!; }
# The same, in the foreground; sets rc.
run() { rm -f /tmp/rc; { runuser -u agent -- "$@" 2>&1; echo $? > /tmp/rc; } | cat >/tmp/out; rc=$(cat /tmp/rc); }
# Waits for bg and sets rc. Not in $(...): a subshell cannot wait for its sibling.
done_rc() { wait "$BG" 2>/dev/null; rc=$(cat /tmp/rc 2>/dev/null || echo none); }
pending_id() {
    i=0; while [ $i -lt 50 ]; do
        id=$(rootnod admin pending 2>/dev/null | awk 'NR==1{print $1}')
        [ -n "$id" ] && { echo "$id"; return; }
        sleep 0.1; i=$((i+1))
    done
}
journal_has() { grep -c "$1" /var/lib/rootnod/journal; }

start
echo "== policy"
run sudo id
check "allow rule runs without asking" '[ $rc = 0 ] && grep -q "^uid=0(root)" /tmp/out && ! grep -q waiting /tmp/out'
run sudo cat /etc/shadow
check "deny rule refuses at once" '[ $rc != 0 ] && grep -q "denied by rule no-shadow" /tmp/out && ! grep -q waiting /tmp/out'

echo "== ask"
bg sudo touch /tmp/ran; id=$(pending_id)
rootnod admin approve "$id" >/dev/null; done_rc
check "ask, then terminal approve" '[ -n "$id" ] && [ "$rc" = 0 ] && [ -e /tmp/ran ] && grep -q "waiting for approval on your phone, code" /tmp/out'
check "approving the same id again fails" '! rootnod admin approve "$id" 2>/dev/null'

echo "== sudo suggestions (P8-03)"
for n in 1 2 3; do bg sudo uname -a; id=$(pending_id); rootnod admin approve "$id" >/dev/null; done_rc; done
for n in 1 2 3; do bg sudo sh -c true; id=$(pending_id); rootnod admin approve "$id" >/dev/null; done_rc; done
rootnod admin sudo suggest >/tmp/out 2>&1; rc=$?
check "approved three times, an exact allow rule is suggested; a shell only listed, without a rule" '[ $rc = 0 ] && grep -qF "command = [\"uname\", \"-a\"]" /tmp/out && grep -q "approved 3 times" /tmp/out && ! grep -q "\"sh\"" /tmp/out && grep -A1 "3x  sudo sh -c true" /tmp/out | grep -q "no rule suggested: not on the safe list"'
runuser -u agent -- rootnod admin sudo suggest >/tmp/out 2>&1; rc=$?
check "an agent gets no suggestions" '[ $rc != 0 ] && ! grep -q "\[\[rule\]\]" /tmp/out'
bg sudo touch /tmp/ran; id=$(pending_id)
rootnod admin deny "$id" >/dev/null; done_rc
check "ask, then deny" '[ -n "$id" ] && [ "$rc" != 0 ] && [ ! -e /tmp/ran ] && grep -q "rootnod: denied (denied)" /tmp/out'
# Agent tools capture output in a regular file of the agent: the status lines must reach it (2026-11-18 host bug).
rm -f /tmp/agent-err; runuser -u agent -- sh -c 'umask 077; sudo touch /tmp/ran 2>/home/agent/err.txt; echo $? > /tmp/rc' & BG=$!
id=$(pending_id); rootnod admin deny "$id" >/dev/null; wait "$BG"
check "waiting and denied reach a stderr file of the agent" 'grep -q "waiting for approval on your phone, code" /home/agent/err.txt && grep -q "rootnod: denied (denied)" /home/agent/err.txt'
# ... but never a file root opened (here: stderr closed, so whatever sudo opens could land on fd 2), nor a root file.
touch /tmp/rootfile; chmod 666 /tmp/rootfile
runuser -u agent -- sh -c 'sudo cat /etc/shadow 2>>/tmp/rootfile'
check "never a regular file that is not the agent's" '! grep -q rootnod /tmp/rootfile'
bg sudo -E id; id=$(pending_id)
rootnod admin deny "$id" >/dev/null; done_rc
check "an option disqualifies the allow rule" '[ -n "$id" ] && [ "$rc" != 0 ]'
bg script -qec "sudo touch /tmp/ran" /dev/null; id=$(pending_id)
rootnod admin approve "$id" >/dev/null; done_rc
check "ask, approve, with a tty" '[ -n "$id" ] && [ -e /tmp/ran ]'
rootnod admin pending > /tmp/listing 2>&1
bg sudo touch /tmp/ran; id=$(pending_id); rootnod admin pending > /tmp/listing 2>&1
check "pending shows command, uid and ancestry" 'grep -q "sudo touch /tmp/ran" /tmp/listing && grep -q "uid=$(id -u agent)" /tmp/listing && grep -q "via " /tmp/listing'
t0=$(date +%s); done_rc; el=$(( $(date +%s) - t0 ))
check "no decision: expires after the ttl" '[ "$rc" != 0 ] && [ ! -e /tmp/ran ] && grep -q "expired" /tmp/out && [ $el -le 8 ]'

echo "== the requester goes away"
bg sudo touch /tmp/ran; id=$(pending_id)
pkill -INT -x sudo; done_rc; sleep 0.5
check "killed sudo: approval no longer possible" '! rootnod admin approve "$id" 2>/dev/null && [ ! -e /tmp/ran ]'

echo "== access"
runuser -u agent -- rootnod admin pending >/tmp/out 2>&1; rc=$?
check "admin socket refuses non-root" '[ $rc != 0 ]'
check "sockets are root-only" '[ "$(stat -c %a:%U /run/rootnod/approver.sock /run/rootnod/admin.sock | sort -u)" = "600:root" ]'

check "hub socket is root:rootnod-hub 0660, its dir traversable" '[ "$(stat -c %a:%U:%G /run/rootnod/hub.sock)" = "660:root:rootnod-hub" ] && [ "$(stat -c %a /run/rootnod)" = 711 ]'
printf 'hub_user = "root"\n' > /tmp/bad-hub.toml
rootnod-approver --config /tmp/bad-hub.toml >/tmp/out 2>&1; rc=$?
check "a root hub_user is refused at start" '[ $rc != 0 ] && grep -q "must not be root" /tmp/out'

echo "== enrolment (P2-05)"
# A relay may write the terminal's output only to a terminal or a file only root can read: capture into fresh 0600 files.
umask 077
rm -f /tmp/out
rootnod admin credentials >/tmp/out 2>&1; rc=$?
check "no passkey is enrolled at first" '[ $rc = 0 ] && [ ! -s /tmp/out ]'
runuser -u agent -- rootnod admin enroll </dev/null >/tmp/out 2>&1; rc=$?
check "enrol refuses non-root" '[ $rc != 0 ] && ! grep -q enroll/ /tmp/out'
n_issued=$(journal_has enrolment_issued)
rootnod admin enroll </dev/null >/tmp/out 2>&1; rc=$?
check "enrol needs a terminal and issues no token without one" '[ $rc != 0 ] && grep -q "needs a terminal" /tmp/out && [ "$(journal_has enrolment_issued)" = "$n_issued" ]'
# A terminal the owner's processes hold (as tmux or screen would): directly, and relayed through sudo.
runuser -u agent -- script -qfc 'sleep 8' /dev/null </dev/null >/dev/null 2>&1 &
sleep 1
P=$(for p in /dev/pts/[0-9]*; do [ "$(stat -c %U "$p")" = agent ] && echo "$p"; done | head -1)
timeout 3 rootnod admin enroll --no-tailscale <"$P" >/tmp/out 2>&1
check "enrol refuses a terminal an ordinary user's process holds" 'grep -q "only root can see" /tmp/out && grep -q "script (pid" /tmp/out && [ "$(journal_has enrolment_issued)" = "$n_issued" ]'
timeout 3 sudo rootnod admin enroll --no-tailscale <"$P" >/tmp/out 2>&1
check "... also behind sudo" 'grep -q "only root can see" /tmp/out && [ "$(journal_has enrolment_issued)" = "$n_issued" ]'
timeout 3 script -qc "sudo rootnod admin enroll --no-tailscale" /dev/null </dev/null >/tmp/out 2>&1
check "root relaying through sudo on a terminal only root sees is fine" 'grep -Eq "/#[0-9a-f]{32}" /tmp/out'
rm -f /tmp/pub; (umask 022; timeout 3 script -qc "rootnod admin enroll --no-tailscale" /dev/null </dev/null >/tmp/pub 2>&1)
check "enrol refuses when root's script writes to a file others can read" 'grep -q "file others can read" /tmp/pub && ! grep -Eq "/#[0-9a-f]{32}" /tmp/pub'
timeout 3 script -qc "rootnod admin enroll --no-tailscale" /dev/null </dev/null 2>&1 | cat >/tmp/out
check "enrol refuses when root's script passes the terminal on to a pipe" 'grep -q "pipe or socket (descriptor 1)" /tmp/out && ! grep -Eq "/#[0-9a-f]{32}" /tmp/out'
rm -f /tmp/fifo; mkfifo /tmp/fifo; (cat /tmp/fifo >/tmp/leak &); timeout 3 script -qc "rootnod admin enroll --no-tailscale" /tmp/fifo </dev/null >/tmp/out 2>&1
check "enrol refuses when root's typescript is a named pipe, even a root-only one" 'grep -q "file others can read" /tmp/out && ! grep -Eq "/#[0-9a-f]{32}" /tmp/leak'
timeout 3 script -qc "rootnod admin enroll --no-tailscale >/tmp/redirected" /dev/null </dev/null >/tmp/out 2>&1
check "enrol refuses to print the link anywhere but the terminal" 'grep -q "descriptor 1 is not a terminal" /tmp/out && ! grep -q "#" /tmp/redirected'
n_issued=$(journal_has enrolment_issued)
timeout 3 script -qc "rootnod admin enroll" /dev/null </dev/null >/tmp/out 2>&1
check "without tailscale, enrol stops before issuing a token" 'grep -q "tailscale not found" /tmp/out && [ "$(journal_has enrolment_issued)" = "$n_issued" ]'
printf '#!/bin/sh\n[ "$1 $2" = "debug prefs" ] && echo %s\n' "'{\"OperatorUser\":\"agent\"}'" > /usr/local/bin/tailscale
chmod 755 /usr/local/bin/tailscale
timeout 3 script -qc "rootnod admin enroll" /dev/null </dev/null >/tmp/out 2>&1
check "with a tailscale operator user, enrol stops before issuing a token" 'grep -q "operator user (agent)" /tmp/out && [ "$(journal_has enrolment_issued)" = "$n_issued" ]'
rm /usr/local/bin/tailscale
timeout 3 script -qc "rootnod admin enroll --no-tailscale" /dev/null </dev/null >/tmp/out 2>&1 &
EPID=$!
sleep 1.5
check "root's enrolment page is on a root-only socket while enrol runs" '[ "$(stat -c %a:%U /run/rootnod/enroll.sock)" = "600:root" ]'
E="curl -s --unix-socket /run/rootnod/enroll.sock"
check "the socket serves the enrolment page" '$E http://x/ | grep -q /enroll.js'
check "a post from another origin is refused" '[ "$($E -o /dev/null -w %{http_code} -H "Origin: https://evil" -H "Sec-Fetch-Site: cross-site" -H "Content-Type: application/json" -d "{}" http://x/api/begin)" = 403 ]'
wait "$EPID"
check "enrol prints a single-use link on the enrolment origin and waits for the device" 'grep -Eq "^ +https://[^/]+:8443/#[0-9a-f]{32}.?$" /tmp/out && grep -q "Waiting for the device" /tmp/out'
check "the journal never holds the token" 't=$(grep -oE "/#[0-9a-f]{32}" /tmp/out | cut -c3-); [ -n "$t" ] && ! grep -q "$t" /var/lib/rootnod/journal && [ "$(journal_has enrolment_issued)" -ge 1 ]'
check "the page socket is gone when enrol ends" '[ ! -e /run/rootnod/enroll.sock ]'
check "an interrupted enrol cancels its token" '[ "$(journal_has "cancelled by root")" -ge 1 ]'

echo "== policy file safety"
chmod 644 /etc/rootnod/policy.toml
bg sudo id; id=$(pending_id); [ -n "$id" ] && rootnod admin deny "$id" >/dev/null; done_rc
check "unsafe policy file: fallback asks even for allow-listed commands" '[ -n "$id" ]'
chmod 600 /etc/rootnod/policy.toml

echo "== approver down, restart, journal"
bg sudo touch /tmp/ran; id=$(pending_id)
kill -9 "$APID"; wait "$APID" 2>/dev/null; done_rc
check "approver killed while pending: deny" '[ "$rc" != 0 ] && [ ! -e /tmp/ran ]'
run sudo id
check "approver down: deny" '[ $rc != 0 ] && grep -q "approver unavailable" /tmp/out'
start
check "restart recovers the open request" '[ "$(journal_has "recovered.*$id")" = 1 ] || { cut -f1 /var/lib/rootnod/journal | tail -4 | cut -c1-150 >>/tmp/out; echo "id=$id" >>/tmp/out; false; }'
check "journal chain verifies (approver started)" 'grep -q ready /tmp/approver.log'
check "journal is root-only" '[ "$(stat -c %a:%U /var/lib/rootnod/journal)" = "600:root" ]'
run sudo id
check "works again after restart" '[ $rc = 0 ]'
consumed=$(journal_has '"consumed"')
check "one consumed record per allowed sudo (10: 4, and the 6 approved in the P8-03 block)" '[ "$consumed" = 10 ] || { echo "consumed=$consumed" >>/tmp/out; false; }'

echo "== vault (P3-01)"
check "without a vault-kek credential the vault is off and approvals work" 'grep -q "vault off: no vault-kek credential" /tmp/approver.log'
rootnod admin secret list >/tmp/out 2>&1; rc=$?
check "secret commands say the vault is off" '[ $rc != 0 ] && grep -q "the vault is off" /tmp/out'
script -qec "rootnod admin vault keygen 1" /dev/null >/tmp/out 2>&1
check "keygen never prints a key to a terminal" 'grep -q "never to the terminal" /tmp/out && ! grep -Eq "[0-9a-f]{64}" /tmp/out'
# What systemd hands the unit for LoadCredentialEncrypted=vault-kek: a decrypted, root-only file.
CRED=/run/credentials/rootnod-approver.service
install -d -m 700 "$CRED"
rootnod admin vault keygen 1 > "$CRED/vault-kek"; chmod 400 "$CRED/vault-kek"
stop
export CREDENTIALS_DIRECTORY="$CRED"
start
check "with the vault-kek credential the vault is on" 'grep -q "vault on, key versions \[1\]" /tmp/approver.log'
SECRET=ghp_containerSECRETvalue0123
SECRET2=cf-SECOND-container-secret
printf '%s\n' "$SECRET" | rootnod admin secret set github >/tmp/out 2>&1
printf '%s' "$SECRET2" | rootnod admin secret set cloudflare >>/tmp/out 2>&1
rootnod admin secret list >>/tmp/out 2>&1
check "root stores and lists secrets by name" 'grep -q "^Stored github" /tmp/out && grep -q "^github  ask  key v1" /tmp/out && grep -q "^cloudflare  ask  key v1" /tmp/out'
check "the vault is root-only" '[ "$(stat -c %a:%U /var/lib/rootnod/vault)" = "700:root" ] && [ "$(stat -c %a:%U /var/lib/rootnod/vault/*.sealed | sort -u)" = "600:root" ]'
head -c 65537 /dev/zero | tr '\0' a | rootnod admin secret set big >/tmp/out 2>&1; rc=$?
check "a value over 64 KiB is refused, not cut" '[ $rc != 0 ] && grep -q "1 byte to 64 KiB" /tmp/out && [ ! -e /var/lib/rootnod/vault/big.sealed ]'
{ head -c 65536 /dev/zero | tr '\0' a; printf '\r\nX'; } | rootnod admin secret set big >/tmp/out 2>&1; rc=$?
check "... also when the extra comes after a line break at the limit" '[ $rc != 0 ] && [ ! -e /var/lib/rootnod/vault/big.sealed ]'
printf 'line one\nline two\n' | script -qec "rootnod admin secret set pem" /dev/null >/tmp/out 2>&1
check "a multi-line paste at the terminal is refused, not stored as its first line" 'grep -q "pipe longer or multi-line values in" /tmp/out && [ ! -e /var/lib/rootnod/vault/pem.sealed ]'
runuser -u agent -- rootnod admin secret list >/tmp/out 2>&1; rc=$?
check "an ordinary user cannot list secrets" '[ $rc != 0 ] && ! grep -q github /tmp/out'
chmod 600 "$CRED/vault-kek"; rootnod admin vault keygen 2 >> "$CRED/vault-kek"; chmod 400 "$CRED/vault-kek"
stop; start
rootnod admin vault status >/tmp/out 2>&1
check "a new key version: status asks for a rotation" 'grep -q "loaded: 1,2; in use: 1\." /tmp/out && grep -q "vault rotate" /tmp/out'
rootnod admin vault rotate >/tmp/out 2>&1; rootnod admin vault status >>/tmp/out 2>&1
check "rotation re-wraps every DEK under the new key" 'grep -q "Re-wrapped 2 secrets" /tmp/out && grep -q "in use: 2\." /tmp/out'
chmod 600 "$CRED/vault-kek"; sed -i '/^1 /d' "$CRED/vault-kek"; chmod 400 "$CRED/vault-kek"
stop; start
rootnod admin vault check >/tmp/out 2>&1
check "with the old key gone every secret still opens" 'grep -q "All 2 secrets open" /tmp/out'
rootnod admin secret rm cloudflare >/tmp/out 2>&1
check "root deletes a secret" 'grep -q "^Deleted cloudflare" /tmp/out && [ ! -e /var/lib/rootnod/vault/cloudflare.sealed ]'
check "the journal records the vault changes by name" '[ "$(journal_has secret_stored)" = 2 ] && [ "$(journal_has vault_rotated)" = 1 ] && [ "$(journal_has secret_deleted)" = 1 ]'
leaks=0
for v in "$SECRET" "$SECRET2"; do
    h=$(printf %s "$v" | od -An -tx1 | tr -d ' \n')
    grep -rqF -e "$v" -e "$h" /var/lib/rootnod /tmp/approver.log && leaks=$((leaks+1))
done
check "no value reaches the journal, the vault files or the approver's log" '[ $leaks = 0 ]'
echo "== secret release (P3-02)"
check "the secret socket is open to local users, the others stay root-only" '[ "$(stat -c %a:%U /run/rootnod/secret.sock)" = "666:root" ]'
sum=$(printf %s "$SECRET" | sha256sum | cut -d' ' -f1)
rm -f /tmp/child /tmp/childran
bg rootnod run --secret TOKEN=github -- sh -c 'printf %s "$TOKEN" | sha256sum | cut -d" " -f1 > /tmp/child'
id=$(pending_id); rootnod admin pending > /tmp/listing 2>&1; [ -n "$id" ] && rootnod admin approve "$id" >/dev/null; done_rc
check "the owner sees which secret, for which command" 'grep -q "secret" /tmp/listing && grep -q "sh -c" /tmp/listing'
check "approved: only the command gets the value, in its environment" '[ "$rc" = 0 ] && [ "$(cat /tmp/child)" = "$sum" ] && grep -q "waiting for approval of secret github" /tmp/out && ! grep -qF "$SECRET" /tmp/out'
bg rootnod run --secret TOKEN=github -- touch /tmp/childran
id=$(pending_id); [ -n "$id" ] && rootnod admin deny "$id" >/dev/null; done_rc
check "denied: nothing printed, no child started" '[ "$rc" != 0 ] && [ ! -e /tmp/childran ] && grep -q "secret github: denied" /tmp/out && ! grep -qF "$SECRET" /tmp/out'
bg rootnod secret get github
id=$(pending_id); [ -n "$id" ] && rootnod admin approve "$id" >/dev/null; done_rc
check "secret get prints the value after approval" '[ "$rc" = 0 ] && grep -qxF "$SECRET" /tmp/out'
rootnod admin secret policy github deny >/dev/null
run rootnod run --secret TOKEN=github -- touch /tmp/childran
check "policy deny: refused at once, no child" '[ "$rc" != 0 ] && [ ! -e /tmp/childran ] && grep -q "never released" /tmp/out'
rootnod admin secret policy github allow >/dev/null
run rootnod run --secret TOKEN=github -- sh -c 'printf %s "$TOKEN" | sha256sum | cut -d" " -f1'
check "policy allow: released without asking, still journaled" '[ "$rc" = 0 ] && grep -qx "$sum" /tmp/out && ! grep -q waiting /tmp/out && [ "$(journal_has secret_policy)" -ge 2 ]'
rootnod admin secret list >/tmp/out 2>&1
check "the list shows each secret's policy" 'grep -q "^github  allow" /tmp/out'
run rootnod run --secret TOKEN=nosuch -- touch /tmp/childran
check "an unknown secret is refused, no child" '[ "$rc" != 0 ] && [ ! -e /tmp/childran ] && grep -q "no secret named nosuch" /tmp/out'
runuser -u stranger -- rootnod run --secret TOKEN=github -- touch /tmp/childran >/tmp/out 2>&1; rc=$?
check "a user outside secret_users is refused, even under policy allow" '[ $rc != 0 ] && [ ! -e /tmp/childran ] && grep -q "may not ask for secrets" /tmp/out && ! grep -qF "$SECRET" /tmp/out'
run cat /var/lib/rootnod/vault/github.sealed
check "the agent cannot read the vault" '[ "$rc" != 0 ]'
echo "== agent use (2026-11-19)"
cat > /tmp/leak.sh <<'L'
#!/bin/sh
echo "plain: $TOKEN"
printf %s "$TOKEN" | base64
printf %s "user:$TOKEN" | base64 >&2
printf '%s' "$TOKEN" | od -An -tx1 | tr -d ' \n'; echo
printf 'Authorization: Bearer %s\r\n' "$TOKEN" >&2
exit 7
L
chmod 755 /tmp/leak.sh
run rootnod run --secret TOKEN=github -- /tmp/leak.sh
b64=$(printf %s "$SECRET" | base64); hex=$(printf %s "$SECRET" | od -An -tx1 | tr -d ' \n')
check "run scrubs the value and its encodings from stdout and stderr" '! grep -qF -e "$SECRET" -e "$b64" -e "$hex" /tmp/out && [ "$(grep -c "redacted:github" /tmp/out)" -ge 5 ] && grep -q "^plain: \[redacted:github\]" /tmp/out'
check "run passes the exit status through" '[ "$rc" = 7 ]'
run rootnod run --secret TOKEN=github -- sh -c 'kill -TERM $$'
check "a signal that ends the command is the exit status 128+n" '[ "$rc" = 143 ]'
run rootnod run --secret TOKEN=github -- sh -c 'printf "%s" "$TOKEN" | head -c 10; sleep 1; printf "%s\n" "${TOKEN#??????????}"'
check "a value written in two parts, with a pause, is still scrubbed" '! grep -qF "$SECRET" /tmp/out && grep -q "redacted:github" /tmp/out'
bg rootnod secret get github
id=$(pending_id); [ -n "$id" ] && rootnod admin deny "$id" >/dev/null; done_rc
check "secret get asks the owner even under policy allow" '[ -n "$id" ] && [ "$rc" != 0 ] && ! grep -qF "$SECRET" /tmp/out'
rootnod admin secret describe github GitHub test token, read only >/tmp/out 2>&1
run rootnod secret list
check "agents list names, groups and how each is released, never a value" 'grep -q "github  *no approval  *GitHub test token, read only" /tmp/out && ! grep -qF "$SECRET" /tmp/out'
runuser -u stranger -- rootnod secret list >/tmp/out 2>&1; rc=$?
check "a stranger gets no list" '[ $rc != 0 ] && ! grep -q github /tmp/out'
run rootnod doctor
check "doctor finds the vault and reports sudo gating" 'grep -q "ok    secrets:" /tmp/out && grep -q "ok    sudo:" /tmp/out'

echo "== import (P3-04)"
# Secret requests are rate-limited per minute; start this part in a fresh minute.
sleep $((61 - $(date +%s) % 60))
install -d -o agent -m 700 /home/agent/.config/svc /home/agent/.config/other
printf 'svc-TOKEN-0123456789\n' > /home/agent/.config/svc/token
printf '# env\nexport OTHER_KEY="other-KEY-abcdef"\nPLAIN=x\n' > /home/agent/.config/other/env.sh
chown agent /home/agent/.config/svc/token /home/agent/.config/other/env.sh; chmod 600 /home/agent/.config/svc/token
cat > /tmp/manifest.toml <<'M'
[[secret]]
name = "infra/svc"
file = "/home/agent/.config/svc/token"
policy = "ask"
description = "svc API"
[[secret]]
name = "infra/other"
file = "/home/agent/.config/other/env.sh"
policy = "allow"
key = "OTHER_KEY"
M
chown agent /tmp/manifest.toml
rootnod admin secret import /tmp/manifest.toml --dry-run --allow-loose >/tmp/out 2>&1; rc=$?
check "as root, import needs to know whose files it reads" '[ $rc != 0 ] && grep -q "say whose files these are" /tmp/out'
SUDO_UID=$(id -u agent) rootnod admin secret import /tmp/manifest.toml >/tmp/out 2>&1; rc=$?
check "a policy looser than ask must be on the command line" '[ $rc != 0 ] && grep -q "add --allow-loose" /tmp/out && [ ! -e "/var/lib/rootnod/vault/infra+svc.sealed" ]'
SUDO_UID=$(id -u agent) rootnod admin secret import /tmp/manifest.toml --dry-run --allow-loose >/tmp/out 2>&1
check "a dry run checks everything and imports nothing, and prints no length or stable hash" 'grep -q "^infra/svc  ask  tag [0-9a-f]\{8\}  ok (dry run)$" /tmp/out && ! grep -q -e bytes -e sha256 /tmp/out && [ ! -e "/var/lib/rootnod/vault/infra+svc.sealed" ]'
SUDO_UID=$(id -u agent) rootnod admin secret import /tmp/manifest.toml --allow-loose >/tmp/out 2>&1; rc=$?
check "import puts each value straight into the vault and prints none" '[ $rc = 0 ] && [ "$(grep -c imported /tmp/out)" = 2 ] && ! grep -q -e svc-TOKEN -e other-KEY /tmp/out'
SUDO_UID=$(id -u agent) rootnod admin secret import /tmp/manifest.toml --allow-loose >/tmp/out 2>&1; rc=$?
check "a second import replaces nothing" '[ $rc != 0 ] && grep -q "already exists" /tmp/out'
printf '[[secret]]\nname = "x/shadow"\nfile = "/etc/shadow"\npolicy = "allow"\n' > /tmp/evil.toml; chown agent /tmp/evil.toml
SUDO_UID=$(id -u agent) rootnod admin secret import /tmp/evil.toml --allow-loose >/tmp/out 2>&1; rc=$?
ln -sf /etc/shadow /home/agent/.config/svc/link
printf '[[secret]]\nname = "x/link"\nfile = "/home/agent/.config/svc/link"\npolicy = "allow"\n' > /tmp/evil2.toml; chown agent /tmp/evil2.toml
SUDO_UID=$(id -u agent) rootnod admin secret import /tmp/evil2.toml --allow-loose >>/tmp/out 2>&1; rc2=$?
ln -sfn /etc /home/agent/.config/etclink
printf '[[secret]]\nname = "x/dir"\nfile = "/home/agent/.config/etclink/shadow"\npolicy = "allow"\n' > /tmp/evil3.toml; chown agent /tmp/evil3.toml
SUDO_UID=$(id -u agent) rootnod admin secret import /tmp/evil3.toml --allow-loose >>/tmp/out 2>&1; rc3=$?
check "under sudo a root file, a symlink or a symlinked directory is refused" '[ $rc != 0 ] && [ $rc2 != 0 ] && [ $rc3 != 0 ] && [ ! -e /var/lib/rootnod/vault/x+dir.sealed ] && [ ! -e /var/lib/rootnod/vault/x+shadow.sealed ] && [ ! -e /var/lib/rootnod/vault/x+link.sealed ]'
ln -sf /etc/shadow /home/agent/swap.toml
SUDO_UID=$(id -u agent) rootnod admin secret import /home/agent/swap.toml --dry-run >/tmp/out 2>&1; rc=$?
check "a manifest swapped for a symlink to a root file is refused and not quoted" '[ $rc != 0 ] && ! grep -q "root:" /tmp/out'
run rootnod run --secret T=infra/other -- sh -c 'test "$T" = other-KEY-abcdef && echo same'
check "an imported key line is released as its value" '[ "$rc" = 0 ] && grep -qx same /tmp/out'
start=$(date +%s)
run timeout 20 rootnod run --secret T=infra/other -- sh -c 'sleep 30 & echo started; exit 4'
check "run ends with the command, not with a background process that holds its output" '[ "$rc" = 4 ] && grep -qx started /tmp/out && [ $(($(date +%s) - start)) -lt 10 ]'
SUDO_UID=$(id -u agent) rootnod admin secret verify /tmp/manifest.toml >/tmp/out 2>&1; rc=$?
check "verify compares each file with the vault" '[ $rc = 0 ] && [ "$(grep -c "matches the vault" /tmp/out)" = 2 ]'
SUDO_UID=$(id -u agent) rootnod admin secret quarantine /tmp/manifest.toml >/tmp/out 2>&1; rc=$?
check "quarantine refuses without --confirm-switched" '[ $rc != 0 ] && [ -e /home/agent/.config/svc/token ]'
printf 'changed-TOKEN-0000000000\n' > /home/agent/.config/svc/token
SUDO_UID=$(id -u agent) rootnod admin secret quarantine /tmp/manifest.toml --confirm-switched >/tmp/out 2>&1; rc=$?
check "a file that no longer matches the vault stays where it is" '[ $rc != 0 ] && [ -e /home/agent/.config/svc/token ] && grep -q "changed-TOKEN" /home/agent/.config/svc/token'
check "an env file read by key stays by default, other lines and all" 'grep -q "other/env.sh  kept: it has lines besides OTHER_KEY" /tmp/out && grep -q OTHER_KEY /home/agent/.config/other/env.sh'
printf 'svc-TOKEN-0123456789\n' > /home/agent/.config/svc/token
printf '[[secret]]\nname = "infra/svc"\nfile = "/home/agent/.config/etclink/passwd"\npolicy = "ask"\n' > /tmp/evil4.toml; chown agent /tmp/evil4.toml
SUDO_UID=$(id -u agent) rootnod admin secret quarantine /tmp/evil4.toml --confirm-switched >/tmp/out 2>&1
check "quarantine never moves anything through a symlinked directory" '[ -e /etc/passwd ] && ! grep -q "moved to" /tmp/out'
SUDO_UID=$(id -u agent) rootnod admin secret quarantine /tmp/manifest.toml --confirm-switched --strip-keys --whole-files >/tmp/out 2>&1; rc=$?
check "strip-keys and whole-files exclude each other" '[ $rc != 0 ] && [ -e /home/agent/.config/svc/token ]'
chmod 640 /home/agent/.config/other/env.sh
ln /home/agent/.config/other/env.sh /home/agent/envlink
SUDO_UID=$(id -u agent) rootnod admin secret quarantine /tmp/manifest.toml --confirm-switched --strip-keys >/tmp/out 2>&1; rc=$?
check "a file with a second name (hard link) is not moved" '[ $rc != 0 ] && grep -q "env.sh  kept: has more than one name" /tmp/out && [ "$(stat -c %U /home/agent/envlink)" = agent ]'
rm /home/agent/envlink
SUDO_UID=$(id -u agent) rootnod admin secret quarantine /tmp/manifest.toml --confirm-switched --strip-keys >/tmp/out 2>&1; rc=$?
q=$(ls -d /var/lib/rootnod/quarantine/*/ | head -1)
check "quarantine moves the files to a root-only place, not deleted" '[ $rc = 0 ] && [ ! -e /home/agent/.config/svc/token ] && [ "$(stat -c %a:%U "$q")" = "700:root" ] && [ "$(stat -c %a:%U "${q}home%agent%.config%svc%token")" = "600:root" ] && grep -q "svc/token" "${q}MOVED"'
env_q="${q}home%agent%.config%other%env.sh"
check "strip-keys leaves the other lines in place, same owner and mode, and keeps the whole file in quarantine" '[ "$(cat /home/agent/.config/other/env.sh)" = "$(printf "# env\nPLAIN=x")" ] && [ "$(stat -c %a:%U /home/agent/.config/other/env.sh)" = "640:agent" ] && grep -q OTHER_KEY "$env_q" && [ "$(stat -c %a:%U "$env_q")" = "600:root" ] && grep -q "env.sh.*without OTHER_KEY" "${q}MOVED"'
run cat "${q}home%agent%.config%svc%token"
check "the agent cannot read the quarantined file" '[ "$rc" != 0 ]'
run rootnod doctor
check "doctor names plain-text token files it can still read, never their content" '! grep -q svc-TOKEN /tmp/out'

echo "== helpers (git credential, MCP headers)"
sleep $((61 - $(date +%s) % 60))
rootnod admin secret policy github allow >/dev/null
run sh -c 'rootnod helper git-credential github get </dev/null | wc -c'
check "a secret not marked as helper is refused to a helper" '! grep -qF "$SECRET" /tmp/out && grep -q "not a helper secret" /tmp/out'
rootnod admin secret helper github on >/tmp/out 2>&1
run rootnod secret list
check "the owner marks a helper secret; agents see it in the list" 'grep -q "github  *no approval, also to helpers" /tmp/out'
want=$(printf 'username=x-access-token\npassword=%s\n' "$SECRET" | sha256sum | cut -d' ' -f1)
run sh -c 'printf "protocol=https\nhost=github.com\n\n" | rootnod helper git-credential github get | sha256sum | cut -d" " -f1'
check "into a pipe the helper gives git its credential, without a tap" '[ "$rc" = 0 ] && grep -qx "$want" /tmp/out'
runuser -u agent -- rootnod helper git-credential github get </dev/null >/tmp/out 2>/tmp/err; rc=$?
check "into a file (an agent's tool output) the helper refuses" '[ $rc != 0 ] && ! grep -qF "$SECRET" /tmp/out /tmp/err && grep -q "pipe" /tmp/err'
want=$(printf 'password=%s\n' "$SECRET" | sha256sum | cut -d' ' -f1)
run sh -c 'cd /tmp && printf "protocol=https\nhost=github.com\n\n" | git -c credential.helper= -c "credential.helper=!rootnod helper git-credential github" credential fill | grep "^password=" | sha256sum | cut -d" " -f1'
check "git itself gets the credential through the helper" '[ "$rc" = 0 ] && grep -qx "$want" /tmp/out'
run sh -c 'printf "protocol=https\nhost=github.com\npassword=x\n\n" | rootnod helper git-credential github store; echo stored=$?'
check "store and erase ask for nothing" 'grep -qx stored=0 /tmp/out'
want=$(printf '{"Authorization":"Bearer %s"}\n' "$SECRET" | sha256sum | cut -d' ' -f1)
run sh -c 'rootnod helper headers github | sha256sum | cut -d" " -f1'
check "the header helper prints the MCP header as JSON" '[ "$rc" = 0 ] && grep -qx "$want" /tmp/out'
rootnod admin secret policy github ask >/dev/null
run sh -c 'rootnod helper headers github | wc -c'
check "with policy ask the mark alone releases nothing" '! grep -qF "$SECRET" /tmp/out && grep -q "not a helper secret" /tmp/out'
rootnod admin secret helper github off >/dev/null

echo "== rename (P8-02)"
rootnod admin secret rename github infra/svc >/tmp/out 2>&1; rc=$?
check "a rename onto an existing secret is refused" '[ $rc != 0 ] && grep -q "already exists" /tmp/out && [ -e /var/lib/rootnod/vault/github.sealed ]'
runuser -u agent -- rootnod admin secret rename github dev/github >/tmp/out 2>&1; rc=$?
check "an agent cannot rename" '[ $rc != 0 ] && [ -e /var/lib/rootnod/vault/github.sealed ]'
rootnod admin secret rename github dev/github >/tmp/out 2>&1; rc=$?
check "root renames; the record moves" '[ $rc = 0 ] && [ -e /var/lib/rootnod/vault/dev+github.sealed ] && [ ! -e /var/lib/rootnod/vault/github.sealed ] && [ "$(journal_has "renamed-from github")" = 1 ]'
run rootnod run --secret T=github -- true
check "the old name is refused at once" '[ "$rc" != 0 ] && grep -q "no secret named github" /tmp/out'
rootnod admin secret rename dev/github github >/dev/null 2>&1
stop; start
run rootnod secret list
check "renamed back, it survives a restart under its name" 'grep -q "github" /tmp/out && ! grep -q "dev/github" /tmp/out && [ -e /var/lib/rootnod/vault/github.sealed ]'

echo "== project binding (P8-04)"
sleep $((61 - $(date +%s) % 60))
install -d -o agent /home/agent/proj /home/agent/elsewhere
rootnod admin secret policy github allow >/dev/null
runuser -u agent -- rootnod admin secret bind github /home/agent/elsewhere >/tmp/out 2>&1; rc=$?
check "an agent cannot bind" '[ $rc != 0 ] && [ "$(journal_has "bind /home/agent")" = 0 ]'
rootnod admin secret bind github /home/agent/proj >/tmp/out 2>&1; rc=$?
check "root binds a secret to its project" '[ $rc = 0 ] && [ "$(journal_has "bind /home/agent/proj")" = 1 ] && rootnod admin secret bind github | grep -q "bound to /home/agent/proj"'
run sh -c 'cd /home/agent/proj/ && rootnod run --secret T=github -- true'
check "inside its project an allow secret is released without asking" '[ "$rc" = 0 ] && ! grep -q waiting /tmp/out'
bg sh -c 'cd /home/agent/elsewhere && rootnod run --secret T=github -- true'; id=$(pending_id)
rootnod admin pending >/tmp/listing 2>&1; rootnod admin deny "$id" >/dev/null; done_rc
check "outside it asks, and says so" '[ -n "$id" ] && [ "$rc" != 0 ] && grep -q "outside its project" /tmp/listing'
rootnod admin secret helper github on >/dev/null
run sh -c 'cd /home/agent/elsewhere && printf "protocol=https\nhost=github.com\n\n" | rootnod helper git-credential github get | wc -c'
check "a helper outside it is refused, never asked" '! grep -qF "$SECRET" /tmp/out && grep -q "outside it" /tmp/out && [ -z "$(rootnod admin pending 2>/dev/null)" ]'
rootnod admin secret helper github off >/dev/null
rootnod admin secret bind github off >/dev/null
run sh -c 'cd /home/agent/elsewhere && rootnod run --secret T=github -- true'
check "bind off: released from anywhere again" '[ "$rc" = 0 ] && ! grep -q waiting /tmp/out'

# P8-05 review M1: group grants are opt-in per group, at root's terminal only.
runuser -u agent -- rootnod admin secret group-grant cloud on >/tmp/out 2>&1; rc=$?
check "an agent cannot opt a group in to group grants" '[ $rc != 0 ] && [ "$(journal_has "group-grant on")" = 0 ]'
rootnod admin secret group-grant cloud on >/dev/null; rc1=$?
rootnod admin secret group-grant cloud >/tmp/out 2>&1
grep -q "cloud: group grants on" /tmp/out; on=$?
rootnod admin secret group-grant cloud off >/dev/null; rc2=$?
check "root opts a group in and out (journaled)" '[ $rc1 = 0 ] && [ $on = 0 ] && [ $rc2 = 0 ] && [ "$(journal_has "group-grant on")" = 1 ] && [ "$(journal_has "group-grant off")" = 1 ] && rootnod admin secret group-grant cloud | grep -q "group grants off"'

echo "== vault recovery (P7-01)"
# The loaded key (version 2 only since the rotation above), to look for it where it must not be.
KEYHEX=$(awk '$1 == 2 {print $2}' "$CRED/vault-kek")
nokey() { ! grep -qiF -e "$KEYHEX" -e "$(echo "$KEYHEX" | cut -c1-16)" -e "$(echo "$KEYHEX" | cut -c49-64)" "$@"; }
run rootnod doctor
check "doctor warns while no verified copy of the key exists" 'grep -q "warn  vault recovery: no verified copy" /tmp/out'
rootnod admin vault recovery export >/tmp/out 2>&1; rc=$?
check "export refuses a stdout that is not a terminal" '[ $rc != 0 ] && grep -q "only to root.s terminal" /tmp/out && nokey /tmp/out && [ "$(journal_has "recovery exported")" = 0 ]'
rootnod admin vault recovery export 2>&1 </dev/null | cat >/tmp/out
check "... or a pipe" 'grep -q "only to root.s terminal" /tmp/out && nokey /tmp/out && [ "$(journal_has "recovery exported")" = 0 ]'
{ sleep 1; printf '\n'; } | script -qec "rootnod admin vault recovery export" /dev/null >/tmp/paper 2>&1
grep -o '[0-9a-f]\{8\}-[0-9a-f]\{2\}' /tmp/paper > /tmp/groups
check "at root's terminal export shows the key as 8 checksummed groups" 'grep -q "^2[[:space:]]*$" /tmp/paper && [ "$(wc -l < /tmp/groups)" = 8 ] && [ "$(cut -c1-8 /tmp/groups | tr -d "\n")" = "$KEYHEX" ]'
check "the journal records the export by fingerprint, without a key byte" '[ "$(journal_has "recovery exported 2:")" = 1 ] && nokey /var/lib/rootnod/journal /tmp/approver.log'
run rootnod doctor
check "doctor still warns: exported, never checked" 'grep -q "warn  vault recovery: the key was exported but the copy never checked" /tmp/out'
# A typed copy with group 3 wrong (check digits of another group): named by its position, the value never shown.
bad3=$(sed -n 4p /tmp/groups)
{ sleep 1; printf '2\n%s\n%s\n%s\n' "$(sed -n 1p /tmp/groups)" "$(sed -n 2p /tmp/groups)" "$bad3"; } \
    | script -qec "rootnod admin vault recovery verify" /dev/null >/tmp/out 2>&1
check "a wrong group is named by its position, without the value" 'grep -q "Group 3 of key version 2 does not match its check digits" /tmp/out && nokey /tmp/out && ! grep -qF "$bad3" /tmp/out && [ "$(journal_has "recovery verified")" = 0 ]'
rootnod admin vault recovery verify </dev/null >/tmp/out 2>&1; rc=$?
check "verify never reads a copy from a file or a pipe" '[ $rc != 0 ] && grep -q "never read from a file or a pipe" /tmp/out'
{ sleep 1; tr -d '\r' < /tmp/paper | sed -n '/^2$/,+2p'; printf '\n'; } | script -qec "rootnod admin vault recovery verify" /dev/null >/tmp/out 2>&1
check "paste reports progress and explains how to finish" 'grep -q "4/8 groups read" /tmp/out && grep -q "Version 2. 8/8 groups read" /tmp/out && grep -q "Press Enter to verify" /tmp/out && ! grep -qFf /tmp/groups /tmp/out'
check "verify: the typed copy matches the loaded key, journaled" 'grep -q "Key version 2: the copy matches" /tmp/out && grep -q "Every loaded key version has a verified copy" /tmp/out && [ "$(journal_has "recovery verified 2:")" = 1 ] && nokey /tmp/out'
rootnod admin vault status >/tmp/out 2>&1
run rootnod doctor
check "status and doctor see the verified copy" 'grep -q "ok    vault recovery: a verified copy" /tmp/out'
# A host that lost its key: the plain credential and systemd's host secret are gone; the vault directory and the
# journal came back from a backup. Restore from the paper copy, then start as systemd would (ImportCredential=).
stop
rm -f "$CRED/vault-kek" /var/lib/systemd/credential.secret /etc/credstore.encrypted/vault-kek
n=$(wc -l < /tmp/approver.log); start
check "without the key the vault is off" 'tail -n +$((n+1)) /tmp/approver.log | grep -q "vault off: no vault-kek credential"'
{ sleep 1; printf '2\n'; for i in 1 2 3 4 5; do echo "$bad3"; done; } | script -qec "rootnod admin vault recovery restore" /dev/null >/tmp/out 2>&1
check "a copy that keeps failing restores nothing" '[ ! -e /etc/credstore.encrypted/vault-kek ] && grep -q "wrong 5 times" /tmp/out'
{ sleep 1; printf '2\n'; cat /tmp/groups; printf '\n'; } | script -qec "rootnod admin vault recovery restore" /dev/null >/tmp/out 2>&1
check "restore checks the copy against the vault and writes an encrypted credential" 'grep -q "The key opens all .* secrets" /tmp/out && [ "$(stat -c %U /etc/credstore.encrypted/vault-kek)" = root ] && nokey /tmp/out /etc/credstore.encrypted/vault-kek'
{ sleep 1; printf '2\n'; cat /tmp/groups; printf '\n'; } | script -qec "rootnod admin vault recovery restore" /dev/null >/tmp/out 2>&1
check "restore never replaces a credential" 'grep -q "exists; move it away first" /tmp/out'
stop
systemd-creds decrypt --name=vault-kek /etc/credstore.encrypted/vault-kek "$CRED/vault-kek" && chmod 400 "$CRED/vault-kek"
n=$(wc -l < /tmp/approver.log); start
rootnod admin vault check >/tmp/out 2>&1
check "after a restore the old vault opens" 'tail -n +$((n+1)) /tmp/approver.log | grep -q "vault on, key versions \[2\]" && grep -q "^All [0-9]* secrets open" /tmp/out'
check "no key byte in the journal, the approver log or any output but export" 'nokey /var/lib/rootnod/journal /tmp/approver.log /tmp/out'

echo "== leaks and new plain text (P7-04)"
sleep $((61 - $(date +%s) % 60))
rootnod admin secret leaked github >/tmp/out 2>&1; rc=$?
check "leaked sets deny at once and lists recent releases (uid, session, cwd, command)" '[ $rc = 0 ] && grep -q "github is now never released" /tmp/out && grep -q "Released [0-9]* time" /tmp/out && grep -q "uid $(id -u agent)" /tmp/out && grep -q "rotate it at its provider" /tmp/out'
check "the leak report holds no value" '! grep -qF -e "$SECRET" -e "$(printf %s "$SECRET" | od -An -tx1 | tr -d " \n")" /tmp/out'
run rootnod run --secret TOKEN=github -- touch /tmp/childran
check "leaked: the next request is refused" '[ "$rc" != 0 ] && [ ! -e /tmp/childran ] && grep -q "never released" /tmp/out'
PLANT="ghp_$(printf 'q7Zk2mX9pL4vR8nT1wB6yH3cF5dJ0sGaQ7zK')"
install -d -o agent -m 700 /home/agent/proj /home/agent/repo
printf 'A=1\nGITHUB_TOKEN=%s\n' "$PLANT" > /home/agent/proj/.env; chown agent /home/agent/proj/.env
run rootnod doctor --scan
check "doctor --scan finds a planted token: path, size, format, no part of it" 'grep -q "/home/agent/proj/.env (58 bytes, GitHub token)" /tmp/out && ! grep -qF -e "$PLANT" -e "$(echo "$PLANT" | cut -c5-20)" /tmp/out'
run sh -c 'cd /home/agent/repo && git init -q && printf "#!/bin/sh\nexec rootnod hook pre-commit\n" > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit && echo hello > ok.txt && git add ok.txt && git -c user.email=a@b -c user.name=a commit -qm ok && echo committed'
check "the pre-commit hook lets a clean commit through" '[ "$rc" = 0 ] && grep -q committed /tmp/out'
run sh -c "cd /home/agent/repo && cp /home/agent/proj/.env deploy.env && git add deploy.env && git -c user.email=a@b -c user.name=a commit -qm leak"
check "the pre-commit hook refuses a staged token and prints no part of it" '[ "$rc" != 0 ] && grep -q "deploy.env (58 bytes) holds a GitHub token" /tmp/out && ! grep -qF -e "$PLANT" -e "$(echo "$PLANT" | cut -c5-20)" /tmp/out && [ "$(runuser -u agent -- git -C /home/agent/repo rev-list --count HEAD)" = 1 ]'

echo "== profiles, one tap per run, file mode (P7-02, P7-03)"
sleep $((61 - $(date +%s) % 60))
V1=p1-ONE-container-value-0123; V2=p2-TWO-container-value-4567; V3=p3-THREE-container-value-89
printf %s "$V1" | rootnod admin secret set p/one >/dev/null 2>&1
printf %s "$V2" | rootnod admin secret set p/two >/dev/null 2>&1
printf %s "$V3" | rootnod admin secret set p/three >/dev/null 2>&1
h() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
# Approves (or denies) every request that shows up while bg runs, and counts them in /tmp/taps.
decide_all() {
    : > /tmp/taps
    i=0; while [ $i -lt 80 ] && [ ! -e /tmp/rc ]; do
        for id in $(rootnod admin pending 2>/dev/null | awk 'length($1) == 16 && $2 == "code" {print $1}'); do
            grep -qx "$id" /tmp/taps || { echo "$id" >> /tmp/taps; rootnod admin pending > /tmp/listing 2>&1; rootnod admin "$1" "$id" >/dev/null; }
        done
        sleep 0.1; i=$((i+1))
    done
}
SHOWV='for v in A B C; do eval "printf %s \"\$$v\"" | sha256sum | cut -d" " -f1; done'
rm -f /tmp/childran
bg rootnod run --secret A=p/one --secret B=p/two --secret C=p/three -- sh -c "touch /tmp/childran; $SHOWV"
decide_all deny; done_rc
check "three ask secrets, denied with one tap: none released, no child" '[ "$(wc -l < /tmp/taps)" = 1 ] && [ "$rc" != 0 ] && [ ! -e /tmp/childran ] && grep -q "secrets p/one, p/two, p/three: denied" /tmp/out && ! grep -qF -e "$V1" -e "$V2" -e "$V3" /tmp/out'
bg rootnod run --secret A=p/one --secret B=p/two --secret C=p/three -- sh -c "$SHOWV"
decide_all approve; done_rc
check "three ask secrets in one run need one tap, and the owner sees all three" '[ "$(wc -l < /tmp/taps)" = 1 ] && [ "$rc" = 0 ] && grep -q "secret p/one, p/two, p/three as A, B, C" /tmp/listing && grep -q "waiting for approval of secrets p/one, p/two, p/three" /tmp/out && [ "$(grep -cx -e "$(h "$V1")" -e "$(h "$V2")" -e "$(h "$V3")" /tmp/out)" = 3 ]'

cat > /usr/local/bin/fake-npm <<'N'
#!/bin/sh
# Stands in for `npm whoami --userconfig <file>` offline: prints the sha256 of the token the file holds.
[ "$1" = whoami ] && [ "$2" = --userconfig ] || exit 2
tok=$(sed -n 's|^//registry.example/:_authToken=||p' "$3")
[ -n "$tok" ] || { echo "not logged in" >&2; exit 1; }
printf %s "$tok" | sha256sum | cut -d' ' -f1
N
chmod 755 /usr/local/bin/fake-npm
rootnod admin secret policy p/two allow >/dev/null
runuser -u agent -- mkdir -p /home/agent/repo/.git /home/agent/repo/web/src
cat > /home/agent/repo/.rootnod.toml <<'T'
[profile.default.env]
A = "p/one"

[profile.default.files.NPMRC]
secret = "p/two"
file = ".npmrc"
template = "//registry.example/:_authToken={{value}}\n"

[profile.docker.files.DOCKER_CONFIG]
secret = "p/two"
file = "config.json"
dir = true
T
chown agent /home/agent/repo/.rootnod.toml
rm -f /tmp/childran
bg sh -c 'cd /home/agent/repo/web/src && rootnod run -- sh -c '"'"'printf %s "$A" | sha256sum | cut -d" " -f1; fake-npm whoami --userconfig "$NPMRC"; stat -c %a "$NPMRC" "$(dirname "$NPMRC")"; echo "$NPMRC" > /tmp/npmrc-path; cat /proc/$PPID/cmdline | tr "\0" " " > /tmp/parent-cmdline'"'"''
decide_all approve; done_rc
check "a profile from a subdirectory: one tap for the ask secret, the explicit command line with the template's hash and host" '[ "$rc" = 0 ] && [ "$(wc -l < /tmp/taps)" = 1 ] && grep -Eq "rootnod: profile default \(/home/agent/repo/.rootnod.toml\): A=p/one NPMRC=p/two:.npmrc#[0-9a-f]{32}@registry.example$" /tmp/out && grep -Eq "^rootnod run --secret A=p/one --secret-file NPMRC=p/two:.npmrc#[0-9a-f]{32}@registry.example -- sh -c" /tmp/parent-cmdline'
check "file mode: the tool reads its token from a 0600 file in a 0700 directory" 'grep -qx "$(h "$V1")" /tmp/out && grep -qx "$(h "$V2")" /tmp/out && grep -qx 600 /tmp/out && grep -qx 700 /tmp/out'
check "file mode: the file is gone after the command" 'p=$(cat /tmp/npmrc-path); [ -n "$p" ] && [ ! -e "$p" ] && [ ! -e "$(dirname "$p")" ]'
run sh -c 'cd /home/agent/repo && rootnod run --profile docker -- sh -c '"'"'test -d "$DOCKER_CONFIG" && stat -c %a "$DOCKER_CONFIG/config.json" && sha256sum < "$DOCKER_CONFIG/config.json" | cut -d" " -f1'"'"''
check "a directory for DOCKER_CONFIG-like tools, the value as the file" '[ "$rc" = 0 ] && grep -qx 600 /tmp/out && grep -qx "$(h "$V2")" /tmp/out'
run sh -c 'cd /home/agent/repo && rootnod run --profile nosuch -- true'
check "an unknown profile is refused" '[ "$rc" != 0 ] && grep -q "no profile nosuch" /tmp/out'
printf '[profile.default.env]\nA = "%s"\n' "$V1" > /home/agent/repo/web/.rootnod.toml; chown agent /home/agent/repo/web/.rootnod.toml
run sh -c 'cd /home/agent/repo/web/src && rootnod run -- true'
check "a value pasted into the profile is refused and not printed" '[ "$rc" != 0 ] && grep -q "never a value" /tmp/out && ! grep -qF "$V1" /tmp/out'
rm /home/agent/repo/web/.rootnod.toml
ln -s /tmp/elsewhere.toml /home/agent/repo/web/.rootnod.toml; cp /home/agent/repo/.rootnod.toml /tmp/elsewhere.toml; chown -h agent /home/agent/repo/web/.rootnod.toml /tmp/elsewhere.toml
run sh -c 'cd /home/agent/repo/web/src && rootnod run -- true'
check "a profile that is a link to a file outside the repository is refused" '[ "$rc" != 0 ] && grep -q "symbolic link" /tmp/out'
rm /home/agent/repo/web/.rootnod.toml
run rootnod run --secret-file F=p/two -- sh -c 'echo "$F" > /tmp/fpath; kill -9 $$'
check "file mode: gone after SIGKILL of the command" '[ "$rc" = 137 ] && [ -n "$(cat /tmp/fpath)" ] && [ ! -e "$(cat /tmp/fpath)" ]'
rm -f /tmp/fpath
runuser -u agent -- rootnod run --secret-file F=p/two -- sh -c 'echo "$F" > /tmp/fpath.t; mv /tmp/fpath.t /tmp/fpath; exec sleep 30' >/dev/null 2>&1 &
i=0; while [ ! -s /tmp/fpath ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
rpid=$(pgrep -u agent -f "^rootnod run --secret-file F=p/two" | head -1); spid=$(pgrep -u agent -x sleep | head -1)
[ -n "$rpid" ] && kill -9 "$rpid"; sleep 0.3
f=$(cat /tmp/fpath)
check "file mode: SIGKILL of rootnod run leaves the file until the next start" '[ -n "$rpid" ] && [ -e "$f" ] && [ "$(stat -c %a:%U "$f")" = "600:agent" ] && [ "$(stat -c %a "$(dirname "$(dirname "$f")")")" = 700 ]'
run rootnod run --secret T=p/two -- true
check "... and the next rootnod run removes it" '[ "$rc" = 0 ] && [ ! -e "$f" ] && [ ! -e "$(dirname "$(dirname "$f")")" ]'
[ -n "$spid" ] && kill "$spid" 2>/dev/null
check "no profile or file-mode value reached the journal or the approver's log" '! grep -qF -e "$V1" -e "$V2" -e "$V3" /var/lib/rootnod/journal /tmp/approver.log'

echo "== proxy (P7-07, ADR-0015)"
useradd -r -M -s /usr/sbin/nologin rootnod-proxy
cp /etc/rootnod/approver.toml /tmp/approver.toml.saved
printf 'secret_users = ["agent"]\nproxy_user = "agent"\n' > /tmp/bad-proxy.toml
rootnod-approver --config /tmp/bad-proxy.toml >/tmp/out 2>&1; rc=$?
check "an agent account as proxy_user is refused at start" '[ $rc != 0 ] && grep -q "proxy_user must not be one of secret_users" /tmp/out'
printf 'proxy_user = "rootnod-proxy"\n' >> /etc/rootnod/approver.toml
stop; start
check "proxy socket is root:rootnod-proxy 0660" '[ "$(stat -c %a:%U:%G /run/rootnod/proxy.sock)" = "660:root:rootnod-proxy" ]'
run rootnod admin secret proxy github https://127.0.0.1:9 --header X-Api-Key --no-scheme
check "an agent cannot bind a route" '[ "$rc" != 0 ] && ! grep -q "proxy https://127.0.0.1:9" /var/lib/rootnod/journal'
rootnod admin secret proxy github https://127.0.0.1:9 --header X-Api-Key --no-scheme >/tmp/out 2>&1; rc=$?
rootnod admin secret policy github allow >/dev/null
check "root binds a route at the terminal" '[ $rc = 0 ] && grep -q "proxied to https://127.0.0.1:9" /tmp/out'
rootnod-proxy >/tmp/out 2>&1; rc=$?
check "the proxy refuses to run as root" '[ $rc != 0 ] && grep -q "must not run as root" /tmp/out'
install -d -m 755 -o rootnod-proxy /run/rootnod-proxy
printf 'refresh_secs = 1\nlisten_tcp = "127.0.0.1:8436"\n' > /tmp/proxy.toml
chmod 644 /tmp/proxy.toml
runuser -u rootnod-proxy -- rootnod-proxy --config /tmp/proxy.toml >/tmp/proxy.log 2>&1 &
RUNUSER=$!
i=0; while ! grep -q ready /tmp/proxy.log && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
sleep 1.5
PROXY_PID=$(pgrep -u rootnod-proxy -x rootnod-proxy)
cp /tmp/proxy.log /tmp/out
check "the client socket is open to all users" '[ "$(stat -c %a:%U /run/rootnod-proxy/http.sock)" = "666:rootnod-proxy" ]'
run curl -s --unix-socket /run/rootnod-proxy/http.sock http://x/
check "the agent sees the route, not the value" 'grep -q "^/github/.https://127.0.0.1:9.X-Api-Key" /tmp/out && ! grep -qF "$SECRET" /tmp/out'
run curl -s --unix-socket /run/rootnod-proxy/http.sock http://x/github/user
check "a request takes the value from the approver; the error names the route only" 'grep -q "rootnod-proxy: github: 127.0.0.1:9 cannot connect" /tmp/out && ! grep -qF "$SECRET" /tmp/out'
check "the fetch is journaled for the agent's uid, without the value" 'grep -q "secret:allow+proxy" /var/lib/rootnod/journal && ! grep -qF "$SECRET" /var/lib/rootnod/journal /tmp/proxy.log'
run curl -s http://127.0.0.1:8436/github/user
check "loopback TCP finds the agent's uid (sock_diag)" 'grep -q "github: 127.0.0.1:9 cannot connect" /tmp/out'
runuser -u stranger -- curl -s --unix-socket /run/rootnod-proxy/http.sock http://x/github/user >/tmp/out 2>&1
check "another uid is refused (Unix socket)" "grep -q \"uid $(id -u stranger) may not use the proxy\" /tmp/out"
runuser -u stranger -- curl -s http://127.0.0.1:8436/github/user >/tmp/out 2>&1
check "another uid is refused (TCP)" "grep -q \"uid $(id -u stranger) may not use the proxy\" /tmp/out"
run sh -c "cat /proc/$PROXY_PID/environ /proc/$PROXY_PID/mem 2>&1 | head -c 200"
check "the agent cannot read the proxy's memory or environment" 'grep -q "Permission denied" /tmp/out'
run curl -s --unix-socket /run/rootnod-proxy/http.sock -H "Origin: https://evil.example" http://x/github/user
check "a browser request is refused" 'grep -q "web browser are refused" /tmp/out'
rootnod admin secret proxy github off >/dev/null
kill "$PROXY_PID" 2>/dev/null; wait "$RUNUSER" 2>/dev/null
cp /tmp/approver.toml.saved /etc/rootnod/approver.toml
stop; start

rootnod admin secret policy github ask >/dev/null
check "no released value reached the journal or the approver's log" '! grep -qF -e "$SECRET" -e "$(printf %s "$SECRET" | od -An -tx1 | tr -d " \n")" /var/lib/rootnod/journal /tmp/approver.log'
chmod 644 "$CRED/vault-kek"
stop; start
check "a key file others can read leaves the vault off, approvals work" 'grep -q "vault off: vault key:.*group and others" /tmp/approver.log && rootnod admin pending >/dev/null'

stop
[ $FAILS -eq 0 ] || { echo "== approver log (tail)"; tail -15 /tmp/approver.log; }
echo "== result: $FAILS failure(s)"
[ $FAILS -eq 0 ]
