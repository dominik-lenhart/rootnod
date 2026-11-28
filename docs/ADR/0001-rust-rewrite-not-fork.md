# ADR-0001: Rust rewrite, not a fork of sudo-approve; project name `rootnod`

- Status: proposed
- Date: 2026-11-15

## Context
The spec (§0) allows a new project only if it measurably beats sudo-approve. A source audit of sudo-approve (docs/phase0/COMPARISON.md) found design-level flaws:
- a security issue, reported privately to the maintainer on 2026-11-28 (details in COMPARISON.md once the report is closed),
- verification that trusts the hub,
- root execution of shell strings,
- bearer-token IPC.

## Decision
Write rootnod from scratch in Rust and reuse upstream protocol ideas only. The release gate is the axis table in COMPARISON.md. Rename the project from the working title `agentgate`, which collides with existing projects in the same space.

## Consequences
- More initial work. In exchange there is no inherited Python runtime, and the root code base stays small and auditable.
- If the axis table cannot be met (for example, executor-side verification proves infeasible on iOS), revisit this decision before Phase 2.

## Alternatives considered
- **Fork sudo-approve and patch it.** Rejected: fixing it replaces nearly every component.
- **Contribute upstream.** Still worthwhile: the security issue was reported to the maintainer privately (PLAN.md, M0-03).
