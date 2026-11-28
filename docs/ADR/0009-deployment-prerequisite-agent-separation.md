# ADR-0009: Protection requires a separate agent identity; doctor says NOT PROTECTED otherwise

- Status: deferred to contained mode by ADR-0011; doctor reports consent mode vs contained mode
- Date: 2026-11-15

## Context
On the reference host, the agents run as the owner's login user. That user has `(ALL) NOPASSWD: ALL` and is in the `docker` group, both of which are root. Agents use the docker group directly for most of their container work.

## Decision
- `rootnod doctor` runs read-only and as any user. It evaluates the bypass checklist (BYPASS_CHECKLIST.md) for each configured agent uid and prints `PROTECTED`, `NOT PROTECTED: <reasons>` or `UNKNOWN: <checks that could not run>`. While any agent uid is `NOT PROTECTED`, the hub UI shows a persistent red banner.
- The installer never modifies sudoers, groups, polkit or SSH. It prints a remediation plan for a human to review and apply.
- **Container access needs its own decision** (OPEN_QUESTIONS.md, Q-1). Options:
  - (a) rootless Docker or Podman for the agent's own containers;
  - (b) typed `container.*` actions in rootnod for production containers;
  - (c) a filtering socket proxy.

  Membership in the `docker` group always means NOT PROTECTED.
