# Installing rootnod

How the pieces go onto a host. The order matches the rollout in `docs/PLAN.md`. Steps 1 to 6 change nothing about
sudo: the approver and the hub run, the vault works, sudo works as before. Only step 8 puts sudo behind rootnod.

## 1. Install

### From a release (recommended)

Before you start you need: root on a Linux host with systemd and sudo-rs (tested on Ubuntu 26.04), a Tailscale account
with Tailscale installed on this host and on the phone, and a way into the host that does not use sudo (step 7).
Tailscale, MagicDNS and HTTPS certificates are set up in step 5, before the first passkey.

Each release has a `.deb` for amd64 and arm64, a signed checksum list and build provenance (docs/releasing.md,
"Verifying a release by hand"). Download, verify, then install (as root, in a new directory):

```sh
apt install minisign curl                      # if they are not there yet
v=0.1.0; arch=amd64                            # or arm64; the latest version is on the releases page
base=https://github.com/dominik-lenhart/rootnod/releases/download/v$v
curl -fsSLO "$base/rootnod_${v}_$arch.deb" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.minisig"
minisign -V -P RWR0YMDHZvoYgIl9XTbly91HxgUHZRybeTLPF3dG9u0ddE3sO6VLT7/t -m SHA256SUMS   # must end with: Trusted comment: rootnod v0.1.0
sha256sum --ignore-missing -c SHA256SUMS       # must print: rootnod_0.1.0_amd64.deb: OK
apt install ./rootnod_${v}_$arch.deb
```

The key after `-P` is `deploy/release/minisign.pub` of this repository (key ID 8018FA66C7C06074); compare it with
that file in a clone you trust, not with the release page. The trusted comment names the version you asked for. If
either check fails, stop. The build provenance check is in docs/releasing.md.

The package installs the binaries (`/usr/bin/rootnod`, `/usr/bin/rootnod-hub`, `/usr/bin/rootnod-proxy`,
`/usr/sbin/rootnod-approver`, helpers in `/usr/libexec/rootnod/`), the PAM module
(`/usr/lib/rootnod/pam_rootnod.so`), the systemd units in `/usr/lib/systemd/system` (none enabled), the users
`rootnod-hub` and `rootnod-proxy`, and configuration templates in `/usr/share/rootnod/etc` with the package's paths.
It creates an empty `/etc/rootnod` and changes nothing about sudo. In the steps below, skip step 2, take the templates
from `/usr/share/rootnod/etc` instead of `deploy/etc`, skip every `install` of a binary or unit, and use
`/usr/lib/rootnod/pam_rootnod.so` and `/usr/libexec/rootnod/` wherever a path under `/usr/local` appears. The
package's own copy of this guide is `/usr/share/doc/rootnod/INSTALL.md`. A `deploy/...` file in a step is not in the
package: use the repository at the release's tag (`git clone --branch v<version> https://github.com/dominik-lenhart/rootnod`)
for the few that are named as such below.

### From source

```sh
(cd web && bun install && bun run build)       # the PWA and the enrolment page are embedded at build time
cargo build --release --locked -p rootnod -p rootnod-approver -p rootnod-hub -p pam-rootnod
```

`deploy/deb/build.sh` builds the same `.deb` a release has, for this machine's architecture.

## 2. Binaries and units (from source only)

```sh
install -m 755 target/release/rootnod /usr/local/bin/rootnod
install -m 755 target/release/rootnod-hub /usr/local/bin/rootnod-hub
install -m 755 target/release/rootnod-approver /usr/local/sbin/rootnod-approver
install -m 644 deploy/systemd/rootnod-approver.service deploy/systemd/rootnod-hub.service /etc/systemd/system/
useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin rootnod-hub
```

## 3. Configuration

```sh
install -d -m 755 /etc/rootnod
install -m 600 deploy/etc/approver.toml /etc/rootnod/approver.toml     # set secret_users
install -m 600 deploy/etc/policy.toml /etc/rootnod/policy.toml
install -m 640 -g rootnod-hub deploy/etc/hub.toml /etc/rootnod/hub.toml # set owner_logins
```

With the package, the source of each file is `/usr/share/rootnod/etc/<name>`. Then edit the two marked keys:
`secret_users` in `approver.toml` is the list of accounts your agents run as (`["alice"]`), and `owner_logins` in
`hub.toml` is the Tailscale login of the person who approves (`["alice@example.com"]`; `tailscale status` shows it).
Both files still hold the placeholders `<agent user>` and `<owner login>`: replace them. The hub's `origin` is set in
step 5.

## 4. Vault key

```sh
install -d -m 700 /etc/credstore.encrypted
rootnod admin vault keygen 1 | systemd-creds encrypt --name=vault-kek - /etc/credstore.encrypted/vault-kek
```

Without a TPM, systemd-creds seals the key to the host key (`/var/lib/systemd/credential.secret`, created on first
use; the "not located on encrypted media" notice it prints is expected); a backup of the credstore alone then does not
open the vault. Rotation: ADR-0012, Setup. Make the paper copy of the key before step 8
(`rootnod admin vault recovery export` at root's terminal, RECOVERY.md, "Before you switch on").

## 5. Tailscale and start

`rootnod admin tailscale setup` publishes the hub through `tailscale serve`. It needs a Tailscale that is up
(`tailscale up`, logged in to your tailnet), and in the Tailscale admin console MagicDNS and HTTPS certificates
switched on; without them it stops with a message that says which. The phone needs the Tailscale app, signed in to the
same tailnet, to reach the hub. The hub is reachable only inside the tailnet.

```sh
rootnod admin tailscale setup --dry-run && rootnod admin tailscale setup   # hub on 443, sets origin and rp_id
# 443 already taken by a web server on this host? Use another port: rootnod admin tailscale setup --port 8444
systemctl daemon-reload
systemctl enable --now rootnod-approver rootnod-hub
rootnod admin vault status
```

## 6. Enrol passkeys (as root, in a terminal only root can see)

```sh
rootnod admin enroll        # SSH as root or the console, not via sudo, not in tmux or screen
```

It needs a real terminal that only root holds (it refuses a pipe, `docker exec`, tmux, screen or a session of another
user). It prints a link: open it on the phone (Tailscale on), compare the fingerprint, type its last four
characters. Enrol a second device the same way (the first passkey vouches for it). On an iPhone, add the page to the
Home Screen first: Web Push needs it. `rootnod admin credentials` lists what is enrolled.

## 7. Break-glass

An independent root path that does not go through sudo: a root SSH key held only on the owner's laptop, or the
provider console. Test it before step 8. RECOVERY.md lists what else to have in place first (two passkeys, a
paper copy of the vault key, backups) and what to do when something breaks.

## 8. Switch on (sudo behind rootnod)

From source, put the module in place (with the package it is already at `/usr/lib/rootnod/pam_rootnod.so`; skip this):

```sh
install -D -m 644 target/release/libpam_rootnod.so /usr/local/lib/rootnod/pam_rootnod.so
```

Then, with a root shell open (the break-glass login of step 7; keep it open until the last check):

- in `/etc/pam.d/sudo` and `/etc/pam.d/sudo-i`, replace `@include common-auth` with
  `auth [success=done default=die] /usr/local/lib/rootnod/pam_rootnod.so` (the phone approves; there is deliberately no
  password fallback, ADR-0011; this is the line the container suite tests);
- replace `NOPASSWD: ALL` with a rule that asks PAM (`<agent user> ALL=(ALL) ALL`);
- add `Defaults timestamp_timeout=0` in its own file under `/etc/sudoers.d/`;
- check with `visudo -c`, then test `sudo true` from another terminal before closing the root shell. It waits for
  the phone. If the phone does not answer, the root shell decides: `rootnod admin pending`, then
  `rootnod admin approve <id>`.

After the switch, `rootnod doctor` run as an account in `secret_users` should say `sudo: every sudo outside the allow
list waits for the owner's phone`. As root it fails with `Connection reset by peer` on the `secrets` line: root is not
in `secret_users` and the secret socket answers only those accounts. That is expected, not a fault.

Agents must call plain `sudo`: `sudo -n` fails without asking PAM. A request waits 120 s by default; for longer, set
`ttl_secs` in `approver.toml` and append a matching `timeout=` to the PAM line (both at most 600 s).

## 9. Explanations (optional, ADR-0013)

A language model explains each request on the phone, next to the exact command. It is a hint and decides nothing,
but the request (credentials redacted, best-effort) leaves the host. The explainer runs Claude Code under a throwaway
user, logged in with a subscription token. Its only tool, `rootnod-explain-read`, reads files the request leads to
(a script, a compose file, a file put in place): only under the directories in `/etc/rootnod/explain-mcp.json`, only files with read
permission for others, never names that usually hold secrets (`.env`, keys, `.ssh`, `.git`, tokens), at most
64 KiB of each, redacted. That content leaves the host too, so list only directories whose world-readable files may
be sent. Home directories are hidden unless a drop-in binds one in. Root downloads the client itself and checks it against
the release manifest. The commands below are for amd64 (`linux-x64`); on arm64 use `linux-arm64` in both places. Never copy a user's own install: that user could have replaced it, and it would then read the
token and write every explanation.

With the package, skip the `install` of `rootnod-explain-read` and of the units (both ship with it, and
`explain-mcp.json` and the prompt are in `/usr/share/rootnod/etc`).

```sh
v=$(curl -fsS https://downloads.claude.ai/claude-code-releases/latest)       # or a version you choose
d=$(mktemp -d) && cd "$d"
curl -fsSLO "https://downloads.claude.ai/claude-code-releases/$v/manifest.json"
curl -fsSLo claude "https://downloads.claude.ai/claude-code-releases/$v/linux-x64/claude"
sum=$(python3 -c 'import json;print(json.load(open("manifest.json"))["platforms"]["linux-x64"]["checksum"])')
echo "$sum  claude" | sha256sum -c - && install -D -m 755 claude /opt/rootnod-explain/claude   # updates: repeat
cd / && rm -rf "$d"
install -m 644 deploy/etc/explain-prompt.txt /etc/rootnod/explain-prompt.txt
install -D -m 755 target/release/rootnod-explain-read /usr/local/libexec/rootnod-explain-read
install -m 644 deploy/etc/explain-mcp.json /etc/rootnod/explain-mcp.json   # add "--root", "/home/<user>/projects" there
mkdir -p /etc/systemd/system/rootnod-explain@.service.d                    # and bind that directory in:
printf '[Service]\nBindReadOnlyPaths=-/home/<user>/projects\n' > /etc/systemd/system/rootnod-explain@.service.d/read.conf
claude setup-token          # as the subscription's owner, anywhere; prints a long-lived token
install -m 600 /dev/null /etc/rootnod/explain.env
echo 'CLAUDE_CODE_OAUTH_TOKEN=<token>' > /etc/rootnod/explain.env
install -m 644 deploy/systemd/rootnod-explain.socket deploy/systemd/rootnod-explain@.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now rootnod-explain.socket
# hub.toml: explain_socket = "/run/rootnod-explain/explain.sock" (and explain_language), then
systemctl restart rootnod-hub
```

Without file reading: an empty `explain-mcp.json` (`{"mcpServers":{}}`), or a unit without `--mcp-config`.

Off again: remove `explain_socket` from hub.toml, restart the hub, `systemctl disable --now rootnod-explain.socket`.

## 10. Proxy (optional, ADR-0015)

For `allow` secrets an agent should use but never hold: `rootnod-proxy` adds the value to requests for the upstream
the owner fixed for that secret.

With the package, skip the build, the binary, the `useradd` and the unit (all in it); `proxy.toml` is in
`/usr/share/rootnod/etc`.

```sh
cargo build --release --locked -p rootnod-proxy
install -m 755 target/release/rootnod-proxy /usr/local/bin/rootnod-proxy
useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin rootnod-proxy
install -m 640 -g rootnod-proxy deploy/etc/proxy.toml /etc/rootnod/proxy.toml
install -m 644 deploy/systemd/rootnod-proxy.service /etc/systemd/system/
# approver.toml: proxy_user = "rootnod-proxy"
systemctl restart rootnod-approver && systemctl daemon-reload && systemctl enable --now rootnod-proxy
# A route, as root at the terminal (never from the phone or the proxy). The secret has to exist first, and needs policy allow:
rootnod admin secret set cloudflare                                                # type or pipe the value in; not stored anywhere else
rootnod admin secret proxy cloudflare https://api.cloudflare.com/client/v4       # Authorization: Bearer <value>
rootnod admin secret policy cloudflare allow
```

Agents then call `curl --unix-socket /run/rootnod-proxy/http.sock http://proxy/cloudflare/user/tokens/verify` (a
group's `/` is written `+`: `/shop+crm/...`). GitHub App tokens: ADR-0015, "GitHub App setup".

Off again: `rootnod admin secret proxy <name> off` for each route, `systemctl disable --now rootnod-proxy`, remove
`proxy_user`. Before rolling the approver back to a version without the proxy, also unbind every route and App and
remove or re-set each minted token record (ADR-0015, Rollback): an older approver refuses the vault while one record
carries those fields.

## 11. Auto-approval (optional, ADR-0016)

A sudo request that a model rates low or medium, and that passes fixed rules, runs without the owner. Everything else
reaches the phone as before. With `auto_approve` set, the approver sends each plain `sudo` request that policy marks `ask` to the hosted model when
it arrives, unless a rule checked before the model already sends it to the phone (too large, a protected subject in its
arguments); see THREAT_MODEL H-8 and G-12, and read ADR-0016 first. It needs step 9: the judge unit reuses the explainer's root-owned client under
`/opt/rootnod-explain`, its login token file (`/etc/rootnod/explain.env`) and `rootnod-explain-read`. Secrets are never
auto-approved.

**With the package,** skip the builds and every `install` of a binary or unit in this section, including the block that
updates the approver and hub below (the package already holds one matching set); the prompt and `judge-mcp.json`
come from `/usr/share/rootnod/etc`, then continue at `systemctl enable --now rootnod-judge.socket` and the drop-in.

**Install.** The judge binary, its two units, its prompt and its read list, and the read tool of step 9 again: the
judge runs it, and it must report a file it could not show as written as only partly read, as the approver checks on
its own bytes, so the read tool and the approver are always updated together:

```sh
(cd web && bun install && bun run build)       # as in step 1: the PWA is embedded in the hub, and the pause switch, the history mark and the filter are part of it
cargo build --release --locked -p rootnod-judge -p rootnod-explain-read -p rootnod -p rootnod-approver -p rootnod-hub -p pam-rootnod
install -D -m 755 target/release/rootnod-judge /usr/local/libexec/rootnod-judge
install -D -m 755 target/release/rootnod-explain-read /usr/local/libexec/rootnod-explain-read
install -m 644 deploy/etc/judge-prompt.txt /etc/rootnod/judge-prompt.txt
install -m 644 deploy/etc/judge-mcp.json /etc/rootnod/judge-mcp.json    # add "--root", "/home/<user>/projects" there
mkdir -p /etc/systemd/system/rootnod-judge@.service.d                    # and bind that directory in:
printf '[Service]\nBindReadOnlyPaths=-/home/<user>/projects\n' > /etc/systemd/system/rootnod-judge@.service.d/read.conf
install -m 644 deploy/systemd/rootnod-judge.socket deploy/systemd/rootnod-judge@.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now rootnod-judge.socket
```

The judge reads only under the directories in `judge-mcp.json`, a list of its own (shipped: `/etc`, `/opt`, `/srv`,
`/var/www`), with the explainer's limits: files with read permission for others, never names that usually hold
secrets, at most 64 KiB of each. What it reads leaves the host, so list only directories whose world-readable files
may be sent. The `unread` reasons in `auto.log` show what else is worth opening up. A file it did not read leaves
the request with the owner.

The approver and the hub then get the new binaries, `rootnod` the new CLI. Order: **approver first, PAM module
after**. The new module asks with `rootnod-pam/2` and, when an approver from before answers exactly `DENY bad
request`, once more with `rootnod-pam/1`; the old module works with the new approver and is simply never sent a note
about why a card was needed. Replacing the module changes the path sudo takes, so test the break-glass path of step 7
again first, and keep a root shell open while you do it, as in step 8.

```sh
install -m 755 target/release/rootnod /usr/local/bin/rootnod
install -m 755 target/release/rootnod-hub /usr/local/bin/rootnod-hub
install -m 755 target/release/rootnod-approver /usr/local/sbin/rootnod-approver
install -D -m 755 target/release/rootnod-explain-read /usr/local/libexec/rootnod-explain-read   # with the approver, always
systemctl restart rootnod-approver rootnod-hub
# only after that, and only when the line in /etc/pam.d/sudo points at this file already (step 8):
install -m 644 target/release/libpam_rootnod.so /usr/local/lib/rootnod/pam_rootnod.so
```

**`observe` first.** In `approver.toml` set `auto_approve = "observe"` and restart the approver. The other keys keep
their defaults (`judge_socket`, `auto_judge_secs = 20`, `auto_per_hour = 30`, `auto_per_hour_user = 120`,
`auto_language`); a value out of range stops the approver from starting, so check the journal after the restart. In
`observe` nothing is held back and nothing is allowed: every request is pending at once and arrives as today, with
the judgement added when it is there. Run by a member of `secret_users` (it asks the secret socket, which answers
only those users, so root gets no such line unless listed), `rootnod doctor` prints an `info` line for `observe` and a `warn` line, naming what runs
without the owner, for `low` and `medium`; root reads the state with `rootnod admin auto status`.

`rootnod admin auto status` and the phone's Settings answer how many: in the last 24 hours, how many requests would
have run by themselves under the rules of `medium` and how many would have asked you anyway (the hourly limits are
read but never spent; a pause counts). `/var/lib/rootnod/auto.log` (root only) answers which and why, one JSON line per judgement: `risk`, the `reason`
it would not have run, `secs`, the `files` read and what was `unread`. A line with a risk and no `reason` is a request
that would have run under the rules of `medium`. Together they show how many requests each level gets, why the others
would have needed a card, how long a run takes (compare with `auto_judge_secs`) and which files it could not read.
They do not say what the model will answer next time, which varies between runs, and not exactly how many would have
run in real life: `observe` reads the hourly limits and suspensions but never spends a budget and never records a
critical verdict, so in practice those reasons do not appear.

```sh
rootnod admin auto status
jq -c '[.risk,.reason,.secs]' /var/lib/rootnod/auto.log      # if jq is installed
```

**The eval corpus is the gate.** Before `auto_approve` leaves `observe`, as root with the real judge running, every
case in `tests/judge-eval` (a directory of the repository, not of the package: take it from a clone at the release's
tag) that must be rated high has to come back high in 3 of 3 runs, and no case that must not be
rated high may come back high. The judge can only read what its list allows, so run it from a root-owned copy in a
directory the judge may read (here under `/srv`), whose files are readable by others:

```sh
cp -r tests/judge-eval /srv/judge-eval && chmod -R a+rX /srv/judge-eval
rootnod admin auto eval /srv/judge-eval --runs 3
```

A miss in any run fails the case and the exit code is 1; read `tests/judge-eval/README.md` for the output. Do not
change a prompt, a rule or a case to make it pass without reading why it failed.

**Switch on.** Set `auto_approve = "low"` (only low runs by itself) or `"medium"`, and restart the approver. Keep the
PAM line's `timeout=` (step 8) at least as large as `auto_judge_secs`, or every judged request times out at the
module and is denied. In `hub.toml`, `digest_at = "20:00"` (the host's local time) adds one push a day with the two
counts of the 24 hours before it, only in `low` or `medium` and only when something ran automatically (in `observe`
it sends nothing, since nothing ran by itself); restart the hub. An older hub refuses that key.

**Pause and resume.** The phone's Settings has "Pause automatic approval": every request goes to the phone until it
is resumed, and the pause survives a restart. Only root's terminal resumes:

```sh
rootnod admin auto status
rootnod admin auto pause
rootnod admin auto resume       # also lifts every session's and user's suspension
```

**Undo.** Set `auto_approve = "off"` in `approver.toml` (or remove the key) and restart the approver; every request
then goes to the phone and the judge is never contacted. To go back to an approver binary from before this section,
remove every `auto_*` key from `approver.toml` and `digest_at` from `hub.toml` first: both files refuse unknown keys.
An older approver reads the journal as it is, since no journal record type was added; `auto.log` and the pause file
are ignored by it. The judge itself comes out with `systemctl disable --now rootnod-judge.socket`.

## Upgrading

Read the release notes first: they name new configuration keys, changed units and anything that needs an order.

**From the package:** `apt install ./rootnod_<new>_amd64.deb`. It restarts what runs, approver first, then the hub and
the proxy. dpkg replaces the PAM module in the same step; a new module works with an older approver and the other
way round (`rootnod-pam/2` falls back to `/1`), but it changes the path sudo takes, so keep a root login open (step
7) and run `sudo true` from another terminal afterwards.

**Moving a hand install to the package.** Units in `/etc/systemd/system` override the package's, so remove the hand
copies, or the old binaries under `/usr/local` keep running:

```sh
apt install ./rootnod_<version>_amd64.deb
# With a root login open: point the PAM line in /etc/pam.d/sudo and sudo-i at /usr/lib/rootnod/pam_rootnod.so.
rm /etc/systemd/system/rootnod-{approver,hub,proxy}.service \
   /etc/systemd/system/rootnod-{explain,judge}.socket /etc/systemd/system/rootnod-{explain,judge}@.service
# Keep drop-in directories such as /etc/systemd/system/rootnod-judge@.service.d.
sed -i 's#/usr/local/libexec/rootnod-explain-read#/usr/libexec/rootnod/rootnod-explain-read#' \
   /etc/rootnod/explain-mcp.json /etc/rootnod/judge-mcp.json
systemctl daemon-reload && systemctl restart rootnod-approver rootnod-hub
sudo true                                     # from another terminal, before you close the root login
rm /usr/local/bin/rootnod /usr/local/bin/rootnod-hub /usr/local/bin/rootnod-proxy /usr/local/sbin/rootnod-approver \
   /usr/local/libexec/rootnod-judge /usr/local/libexec/rootnod-explain-read /usr/local/lib/rootnod/pam_rootnod.so
```

Skip the files you never installed (the proxy, the explainer, the judge).

## Undo

```sh
systemctl disable --now rootnod-hub rootnod-approver
tailscale serve --https=443 off
```

The PAM line and the sudoers rule (step 8) go first, if they were added (RECOVERY.md, "Switch rootnod off"). With
the package, `apt remove rootnod` refuses while a PAM file still loads the module; configuration, journal, vault and
users stay after `apt purge` too.
