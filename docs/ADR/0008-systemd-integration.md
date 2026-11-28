# ADR-0008: Service control through a fixed systemctl argv first, and a hardened executor unit

- Status: proposed
- Date: 2026-11-15

## Decision
- **v1:** service actions spawn `/usr/bin/systemctl --no-ask-password <verb> -- <unit>` with an empty environment except `PATH=/usr/sbin:/usr/bin` and `LANG=C.UTF-8`.
  - Unit names must match `^[a-zA-Z0-9:_.\-]+\.(service|timer|socket|path)$`.
  - Template units (`@`) are rejected unless the rule names the full instance.
  - Before an action is accepted **and again before it executes**, the executor resolves the unit through `systemctl show -p FragmentPath,DropInPaths,ExecStart,...`. It rejects the action if any of these files or their parent directories, or any `ExecStart*` binary or script, is writable by a non-root uid or group, or is a symlink into a non-root-owned path.
- **v2:** move to `zbus` calls on `org.freedesktop.systemd1` if job-completion tracking is needed.
- **Executor unit hardening:**
  - On: `NoNewPrivileges`, `ProtectSystem=strict` (with `ReadWritePaths` limited to journal, staging and run directories), `ProtectHome=read-only`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables/Modules/Logs`, `RestrictAddressFamilies=AF_UNIX`, `SystemCallFilter=@system-service`, `MemoryMax` and `TasksMax`.
  - **Not** `PrivateUsers`, because PID 1 must see uid 0.
  - **Not** `ProtectProc=invisible`, because peer `/proc` lookups are needed.
  - `CapabilityBoundingSet` must keep `CAP_SYS_PTRACE`. sudo is setuid and therefore non-dumpable, and reading its `/proc/<pid>/cwd` needs this capability even as root (found in P1-08, where docker drops it). Without it every request fails closed with "cannot identify the requester".
  - Validate the unit with `systemd-analyze security`, and test every option against real actions in a VM.
- Because the executor runs as uid 0, polkit is not consulted.
