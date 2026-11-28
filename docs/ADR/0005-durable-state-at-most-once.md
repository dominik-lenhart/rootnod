# ADR-0005: Executor journal and at-most-once execution

- Status: proposed
- Date: 2026-11-15

## Decision
- The executor keeps an append-only journal of fsynced records with a CRC per record, root-owned at `/var/lib/rootnod/journal`. The authoritative state lives here, not in the hub's SQLite.
- **State machine:**
  - From `pending`, a request moves to `approved`, `denied` or `expired`.
  - From `approved`, it moves to `consumed`, then to `running`, which ends in `succeeded`, `failed` or `unknown`.
- The record `consumed` (carrying N and D) is fsynced **before** the child process is spawned.
- **Recovery after a restart:** any request in `consumed` or `running` without a terminal record becomes `unknown` and is never re-run. `pending` requests older than their expiry become `expired`.
- **Concurrency:** all state transitions go through one mutex-guarded state machine. A duplicate assertion for a consumed request returns `already_consumed`.
- **Expiry:** default 120 s, hard ceiling 600 s in code. It is checked at assertion time, not only by a reaper.
- **Execution limits:** each child runs in its own process group, killed on timeout, with bounded stdout and stderr (64 KiB each, then truncated with a marker) and reaped explicitly.
- **Journal integrity:** a hash chain over the records comes in from Dove's `audit.rs` (ADR-0010); signed checkpoints are post-MVP (idea from daemonsudo). Until then, documentation must not claim the journal is tamper-proof.
- **Compaction:** records older than the retention period roll into a new segment; the hash of the previous segment is carried forward.

## Consequences
- An approved action may end as `unknown`, for example on power loss mid-restart. Operators must check by hand. The CLI exits with a distinct code for this case.

## Amendment 2026-11-20: waiting secret requests (P7-06)
- A secret request from `rootnod run --wait <dur>` lives up to `<dur>` instead of `ttl_secs`, bounded by the approver's `max_wait_secs` (default 300 s, at most 7200 s in code); a longer wait is refused before anything is asked. The wait counts from the requesting process's start, so asking again never extends it; the request is also abandoned once that process has ended (its pidfd), even if the socket stays open. sudo requests keep the 600 s ceiling.
- Recovery is unchanged: a pending request without a final record becomes `recovered` at start and is never allowed, however long it was asked to wait. The CLI with `--wait` time left then makes a new request (new nonce, new D, a fresh push, only the time left); an approval of the old one finds nothing.
