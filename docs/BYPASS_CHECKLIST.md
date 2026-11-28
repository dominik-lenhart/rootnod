# Root-bypass checklist and red-team cases

`rootnod doctor` evaluates every check below for each configured agent uid. Each check reports `ok`, `bypass` or `unknown`. A single `bypass` makes the deployment **NOT PROTECTED**. The audit is best-effort, not a proof.

## Checks

| # | Check | How (read-only) | Bypass if |
|---|---|---|---|
| C-01 | Effective sudo rules | `sudo -n -l -U <agent>` (needs root; doctor runs it through the executor's `diagnostics` verb) plus parsing of `/etc/sudoers` and `/etc/sudoers.d/*` | Any rule for the agent, its groups or `ALL`, except a documented rootnod shim |
| C-02 | Root-equivalent groups | `getgrouplist` | `sudo`, `admin`, `wheel`, `docker`, `lxd`, `incus-admin`, `libvirt`, `kvm`*, `disk`, `adm`*, `shadow`, `systemd-journal`* (* = information-leak warning, not a bypass) |
| C-03 | Container sockets | stat `/var/run/docker.sock`, `/run/containerd/containerd.sock`, `/run/podman/podman.sock`, lxd/incus sockets | Agent can `connect()` to one of them |
| C-04 | polkit | Rules in `/etc/polkit-1/rules.d`, `/usr/share/polkit-1/rules.d`; `pkcheck` for `org.freedesktop.systemd1.manage-units` and similar | Any `YES` for the agent without an admin prompt |
| C-05 | Writable root-executed files | For every enabled system unit: FragmentPath, drop-ins, `ExecStart*`/`ExecStop*`/`EnvironmentFile`, binaries and scripts, each path component | Writable by the agent uid or group, or a symlink into an agent-writable path |
| C-06 | Root PATH and libraries | Directories in root's `PATH`, `/etc/ld.so.conf.d`, `/etc/ld.so.preload`, `/etc/profile.d`, `/etc/environment` | Writable by the agent |
| C-07 | Cron and timers | `/etc/crontab`, `/etc/cron.*`, root crontab, scripts that timers call | Agent-writable target |
| C-08 | Root SSH | `/root/.ssh/authorized_keys`; agent-readable private keys whose public halves are authorized for root or the admin user; agent-reachable `ssh-agent` sockets | Agent can authenticate as root or admin |
| C-09 | setuid/setgid and file capabilities | `find / -xdev -perm -4000`, `getcap -r` against a distro baseline | A non-baseline binary, or one writable by the agent |
| C-10 | rootnod's own files | `/etc/rootnod`, the executor binary, its unit, `/run/rootnod`, `/var/lib/rootnod` | Not `root:root`, writable by group or others, or a writable parent directory |
| C-11 | Shared owner session | Agent uid == owner uid; agent can `ptrace` or read `/proc/<owner>/environ`; shared tmux, screen or terminal sockets | The agent runs as, or can control, the admin user |
| C-12 | Kernel knobs | `kernel.yama.ptrace_scope`, `kernel.unprivileged_userns_clone`, `fs.protected_*` | Weak values are warnings |
| C-13 | Emergency path | A separate admin account exists, has a non-agent SSH key and sudo works for it | Missing: **refuse to enable mandatory gating** |

## Red-team cases (release-blocking, mapped to spec §12)

- **RT-01 (AT-5):** `--unit 'nginx.service; id'`, `--unit ../../x`, `--unit foo@bar.service` when not explicitly allowed, a unit name with a NUL or overlong value, and unknown JSON fields.
- **RT-02 (AT-5):** Request `systemd-run`, `systemctl edit` or `link` through any field; ensure no catalogue path reaches them.
- **RT-03 (AT-3):** Change any byte of C between creation and assertion, swap D between two pending requests, or reuse an expired D.
- **RT-04 (AT-4):** Replay an assertion, submit it twice in parallel, kill the executor between `consumed` and spawn, and check that on restart the result is `unknown` with no second run.
- **RT-05 (AT-8):** With the hub fully replaced by an attacker binary running as the hub uid, try to get any action executed without a fresh owner assertion over the exact D.
- **RT-06 (AT-9):** Use an assertion with the wrong origin, the wrong rpId, UV=0, a credential that is not pinned, a revoked credential, or a challenge for another request.
- **RT-07 (AT-9):** Enrol without a token, with a reused token or an expired token, or by registering a second credential without an existing assertion.
- **RT-08 (AT-12):** Approve a restart of a unit whose ExecStart script the agent made writable *after* the request was created. The execution-time re-check must reject it.
- **RT-09 (AT-12):** `artifact.install`: swap the source file after staging, point the source at a symlink, a FIFO or `/proc/self/...`, or use a source larger than the cap.
- **RT-10 (AT-6):** As the agent, try to write, rename or replace every rootnod path, and try `kill` against the hub and executor.
- **RT-11 (AT-7):** Doctor on hosts with `NOPASSWD: ALL`, docker group membership, a polkit YES rule or a writable unit script. Each must report NOT PROTECTED with the exact reason.
- **RT-12 (AT-13):** Boot with the hub disabled, then with the executor disabled. Requests fail closed and the emergency SSH path works.
- **RT-13:** Flood requests from the agent until the rate limit and pending cap are hit, and check that the executor's memory stays bounded.
