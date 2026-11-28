#!/bin/sh
# M0-02: the real pam_rootnod.so inside sudo-rs, in a throwaway ubuntu:26.04 container. Never run this on a host.
# Run with tests/container/run-m0-02.sh, which builds the artifacts and mounts them at /r.
set -u
[ -f /.dockerenv ] || { echo "refusing to run outside a container"; exit 2; }

apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo-rs procps >/dev/null 2>&1
echo "sudo: $(sudo --version | head -1)"
useradd -m agent
echo 'agent ALL=(ALL) ALL' > /etc/sudoers.d/agent && chmod 440 /etc/sudoers.d/agent
install -d -m 755 /usr/local/lib/rootnod
install -m 644 /r/libpam_rootnod.so /usr/local/lib/rootnod/pam_rootnod.so
install -m 644 /r/libpam_rootnod_panic.so /usr/local/lib/rootnod/pam_rootnod_panic.so
install -d -m 700 /run/rootnod
SOCK=/run/rootnod/approver.sock
LOG=/tmp/approver.log
MOD=/usr/local/lib/rootnod/pam_rootnod.so
FAILS=0
APID=

setpam() { # $1 module path, $2 module args
    printf 'auth [success=done default=die] %s %s\naccount include common-account\nsession include common-session-noninteractive\n' "$1" "$2" > /etc/pam.d/sudo
    cp /etc/pam.d/sudo /etc/pam.d/sudo-i
}
stop() { [ -n "$APID" ] && kill "$APID" 2>/dev/null; wait "$APID" 2>/dev/null; APID=; rm -f "$SOCK"; : > "$LOG"; }
start() { # $1 mode [$2 user] [$3 socket]
    stop; : > "$LOG"; chmod 666 "$LOG"
    s=${3:-$SOCK}; rm -f "$s"
    if [ -n "${2:-}" ]; then runuser -u "$2" -- /r/spike_approver "$s" "$1" "$LOG" & else /r/spike_approver "$s" "$1" "$LOG" & fi
    APID=$!
    i=0; while [ ! -S "$s" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
}
calls() { n=$(grep -c '^peer' "$LOG" 2>/dev/null); echo "${n:-0}"; }

# check <name> <allow|deny> <command...>: runs the command as `agent`; allow means exit 0 and /tmp/ran created.
check() {
    name=$1 expect=$2; shift 2
    rm -f /tmp/ran
    t0=$(date +%s%N)
    out=$(timeout 60 runuser -u agent -- "$@" 2>&1); rc=$?
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    ran=no; [ -e /tmp/ran ] && ran=yes
    got=deny; [ $rc -eq 0 ] && [ $ran = yes ] && got=allow
    res=PASS
    [ "$got" = "$expect" ] || res=FAIL
    [ -n "${CALLS:-}" ] && [ "$(calls)" != "$CALLS" ] && res=FAIL
    [ -n "${SAYS:-}" ] && ! printf '%s' "$out" | grep -q "$SAYS" && res=FAIL
    [ $res = FAIL ] && FAILS=$((FAILS+1))
    printf '%s  %-40s expect=%-5s got=%-5s rc=%-3s ran=%-3s %5sms calls=%s\n' "$res" "$name" "$expect" "$got" "$rc" "$ran" "$ms" "$(calls)"
    printf '%s\n' "$out" | sed 's/^/        | /' | tail -3
}

# Runs its arguments under a fresh pty, as an interactive terminal would.
printf '#!/bin/sh\nexec script -qec "$*" /dev/null\n' > /usr/local/bin/TTY && chmod 755 /usr/local/bin/TTY
echo "== decisions (each must reach the approver exactly once: no retries)"
setpam "$MOD" "socket=$SOCK timeout=5"
export CALLS=1
SAYS="waiting for approval" start allow; SAYS="waiting for approval" check "allow, no tty (status on stderr)" allow sudo touch /tmp/ran
SAYS="waiting for approval" start allow; SAYS="waiting for approval" check "allow, tty (status via conversation)" allow TTY sudo touch /tmp/ran
start deny;    check "deny reply, no tty"               deny  sudo touch /tmp/ran
start deny;    check "deny reply, tty"                  deny  TTY sudo touch /tmp/ran
start close;   check "EOF without reply"                deny  sudo touch /tmp/ran
start close;   check "EOF without reply, tty"           deny  TTY sudo touch /tmp/ran
start garbage; check "garbage reply"                    deny  sudo touch /tmp/ran
start allow agent /tmp/agent.sock; setpam "$MOD" "socket=/tmp/agent.sock timeout=5"
               check "socket owned by non-root"         deny  sudo touch /tmp/ran
start allow agent /tmp/agent.sock
               check "socket owned by non-root, tty"    deny  TTY sudo touch /tmp/ran
export CALLS=0
setpam "$MOD" "socket=$SOCK timeout=5"
stop;          check "approver socket missing"          deny  sudo touch /tmp/ran
               check "approver socket missing, tty"     deny  TTY sudo touch /tmp/ran
setpam "$MOD" "socket=$SOCK timeout=0"
start allow;   check "malformed module args"            deny  sudo touch /tmp/ran
setpam /usr/local/lib/rootnod/pam_rootnod_panic.so "socket=$SOCK test_panic"
start allow;   check "panic inside module"              deny  sudo touch /tmp/ran
start allow;   check "panic inside module, tty"         deny  TTY sudo touch /tmp/ran
export CALLS=1
setpam "$MOD" "socket=$SOCK timeout=2"
start hang;    check "approver never answers (2s)"      deny  sudo touch /tmp/ran

echo "== sudo forms (all allowed by the stand-in; the log shows the service and argv)"
setpam "$MOD" "socket=$SOCK timeout=5"
start allow;   check "-u nobody"                        allow sudo -u nobody touch /tmp/ran
start allow;   check "-i (login shell)"                 allow sudo -i touch /tmp/ran
grep -o 'service=[a-z-]*' "$LOG" | head -1 | sed 's/^/        /'
start allow;   check "-s (shell)"                       allow sudo -s touch /tmp/ran
start allow;   check "-E (preserve env)"                allow sudo -E touch /tmp/ran
start allow;   check "-u nobody, tty"                   allow TTY sudo -u nobody touch /tmp/ran
start allow;   check "-i, tty"                          allow TTY sudo -i touch /tmp/ran
start allow;   check "-S (password on stdin)"           allow sudo -S touch /tmp/ran
CALLS=0 start allow; CALLS=0 check "-n (non-interactive) skips PAM"   deny  sudo -n touch /tmp/ran
unset CALLS

echo "== killed approver and Ctrl-C while waiting"
setpam "$MOD" "socket=$SOCK timeout=30"
for sig in KILLAPPROVER INT; do
    start hang; rm -f /tmp/ran
    t0=$(date +%s%N)
    runuser -u agent -- script -qec "sudo touch /tmp/ran; echo rc=\$?" /dev/null >/tmp/bg.out 2>&1 &
    bg=$!
    sleep 1
    if [ $sig = KILLAPPROVER ]; then kill -9 "$APID"; name="approver killed mid-wait (tty)"
    else
        # What the terminal does on Ctrl-C: SIGINT to the foreground process group of the pty (sudo's group).
        spid=; for d in /proc/[0-9]*; do [ "$(cat "$d/comm" 2>/dev/null)" = sudo ] && spid=${d#/proc/}; done
        pgid=$(cut -d' ' -f5 "/proc/$spid/stat"); echo "        sudo pid=$spid pgid=$pgid"
        /usr/bin/kill -s INT -- "-$pgid"; name="Ctrl-C while waiting (tty)"
    fi
    wait "$bg"
    rc=$(sed -n 's/.*rc=\([0-9]*\).*/\1/p' /tmp/bg.out | tail -1); rc=${rc:-killed}
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    ran=no; [ -e /tmp/ran ] && ran=yes
    if [ "$rc" != 0 ] && [ $ran = no ] && [ $ms -lt 5000 ]; then res=PASS; else res=FAIL; FAILS=$((FAILS+1)); fi
    printf '%s  %-40s expect=deny  rc=%-3s ran=%-3s %5sms\n' "$res" "$name" "$rc" "$ran" "$ms"
    sed 's/^/        | /' /tmp/bg.out | tail -2
    APID=
done

echo "== timestamp reuse inside one tty session (two sudo calls)"
start allow
rm -f /tmp/ran; runuser -u agent -- script -qec "sudo true; sudo touch /tmp/ran" /dev/null >/dev/null 2>&1
echo "        default timestamp:   approver calls=$(calls) (2 means no reuse)"
echo 'Defaults timestamp_timeout=0' > /etc/sudoers.d/zz && chmod 440 /etc/sudoers.d/zz
start allow
runuser -u agent -- script -qec "sudo true; sudo touch /tmp/ran" /dev/null >/dev/null 2>&1
n=$(calls); if [ "$n" = 2 ]; then res=PASS; else res=FAIL; FAILS=$((FAILS+1)); fi
echo "$res  timestamp_timeout=0: approver calls=$n (expect 2)"

echo "== what the approver sees about its peer (last run)"
sed 's/^/        /' "$LOG"
stop
echo "== result: $FAILS failure(s)"
[ $FAILS -eq 0 ]
