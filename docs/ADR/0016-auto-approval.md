# ADR-0016: Auto-approval: a model's verdict lets non-critical sudo requests run without the owner

- Status: accepted
- Date: 2026-11-24

## Context

The owner gets more cards than he reads. A rough count over four days of agent transcripts shows about 34
`sudo bash -c` chains (deploys, installs), 10 `docker build`, 11 `docker inspect` and 3 `docker exec`, on top of the
secret requests. He now approves without reading, so he pays for every interruption and gets no protection for it.
His original goal was "only critical stuff should be approved" (HANDOFF §1), and allow rules, grants, unlock and
`sudo suggest` have not got him there: the bulk is one-off shell chains that no rule describes.

Every `ask` request already gets a verdict from a model (ADR-0013: risk low, medium or high, shown as safe, take a
look, critical). ADR-0013 rejected letting that verdict decide: "a model a requester can talk to must not decide".
The reason still holds. The requester writes the command the model judges and the files the model reads for it, and
can change those files afterwards. The owner has decided to accept that for sudo requests the model does not rate
critical, because an approval nobody reads protects less than a model that reads every request. This ADR revises
ADR-0013 on that one point and says how the exposure is bounded.

## Goals, non-goals, anti-goals

- Goal: a sudo request the model rates low or medium runs without a card. A request it rates high, and every request
  it could not judge, reaches the phone as today. The few cards left are worth reading.
- Goal: the owner can see afterwards what ran without him, and stop the automation from the phone.
- Non-goal: secrets. A secret request is never auto-approved; `ask` and `ask+grant` secrets stay with the owner, who
  loosens a policy at root's terminal if he wants fewer cards for one.
- Non-goal: closing the gap between judging a file and running it (see Consequences).
- Anti-goal: the hub, or anything else on the network side, gaining a way to approve.
- Anti-goal: an error, a timeout or an unreadable answer ever leading to "allow". Every failure asks the owner.

## Decision

**1. The approver decides, and asks the model itself.** With `auto_approve` set, a sudo request that policy marks
`ask` and no grant covers is admitted and journaled as today, but in a state of its own, *judging*: it is not in
the pending feed, so neither the hub nor root's terminal can approve or deny it yet, and the PAM module has not been
told `PENDING`. The approver then connects to a local socket, `/run/rootnod-judge/judge.sock` (root only, 0600), sends the
request as the phone would show it (credentials redacted with `rootnod-redact`, as the hub does today) and reads one
answer. It has no network access and links no model code. The hub has no part in the decision and no new verb that
approves.

**2. The judge** is a second socket-activated unit, `rootnod-judge.socket` and `rootnod-judge@.service`, with the
explainer's sandbox (ADR-0013: `DynamicUser`, no built-in tools, only `rootnod-explain-read`, the root-owned pinned
model client, the same token file). Its `ExecStart` is a small root-owned wrapper, `rootnod-judge`, which runs the
client, reads its event stream and prints exactly one line:

```json
{"v":1,"risk":"low|medium|high","summary":"…","concerns":["…"],
 "files":[{"path":"…","sha256":"<hex>","partial":false}],
 "unread":[{"path":"…","why":"secret-name|not-allowed|not-text|limit|missing"}]}
```

The stream parsing moves out of the hub (`crates/hub/src/explain.rs`) into a crate both sides use, so the approver
parses only this one line: at most 64 KiB, strict fields, unknown fields refused, text clipped and control characters
replaced. `files` comes from the read tool's own result headers, not from what the model says, as today. The read
tool adds the SHA-256 of the whole file it opened to its header, and `partial` when it showed the model less than
the whole file or hid a value in it by redaction (3). `unread` lists what the tool refused or could not show, with the tool's own reason. A file the judge
read is listed under its exact resolved path or the judgement fails: the read tool refuses a file whose path the line
cannot carry exactly (over 300 characters, control characters, edge whitespace, not UTF-8), and a stream in which a
successful read cannot be listed exactly, or which holds more than 8 distinct files, is a failure, not a shortened
list. Otherwise the approver would hash a different file than the one the model saw.

The judge has its own prompt file, `/etc/rootnod/judge-prompt.txt`, with its own risk definitions, because they now
decide. It keeps the explainer's red-flag list and replaces the three levels (owner's decision, 2026-11-24:
everything readable may run):

- **high**: any red flag; anything that keeps working after this one command (a unit, timer or cron job that makes
  root run a file the user can write); a program, script or file that will run as root on the host and that the
  judge could not read in full (a binary the agent built counts: it is not text); a container that is privileged,
  mounts host paths beyond its own data, or uses the host's network or PID namespace; whenever in doubt between
  medium and high.
- **medium**: a change with a limited, visible effect whose every step the judge read: a script, compose file or
  Dockerfile from a project directory that it read in full and found to do only what a deploy does; restarting a
  service; installing a named package. A data file it could not read (an `env_file` refused for its name) leaves
  the request at medium when nothing in it is run.
- **low**: reading or showing state, and routine steps whose whole effect is visible and small.

The prompt says that low and medium may run without the owner seeing them.

**3. Rules without the model.** They are checked in the approver, before the judge is asked where possible. A
request is never auto-approved when:

- it is not a plain `sudo [-u root] cmd` under the PAM service `sudo` (`sudo -i`, which is the service `sudo-i`, any
  other sudo option, `sudoedit`, another target user, a command line the parser does not understand);
- its encoding is larger than the hub may show (`SHOW_LIMIT`), or its arguments exceed what is sent to the model;
- any argument, including the script text of `sh -c`, or the content of a file the judge read (the approver reads
  each one again anyway, to hash it), names something on the protected list: rootnod's own files, binaries, sockets
  and units, the PAM and sudo configuration, sshd configuration and `authorized_keys`, `/etc/shadow` and `gshadow`,
  `setcap`, `tailscale serve` and `funnel`, the credential store. In the arguments only (a Dockerfile may add a
  user inside its image): the account databases and the tools that edit them (`useradd`, `usermod`, `gpasswd`,
  `passwd`, `chpasswd`, `visudo`). The list lives in code with tests. It is a tripwire, not a boundary: obfuscation
  gets past it, and obfuscation is what the model is told to rate high;
- the judge would see a value in the arguments redacted (`rootnod-redact` changed the text it is sent), or a file it
  read had a value redacted by the read tool (the tool's header then says `shown: all but redacted values`, which the
  stream parser lists as `partial`). The check must have seen what runs: a token-named assignment can hide a command
  substitution (`export DEPLOY_TOKEN=$(curl … | sh)`), and a YAML block under a key-named field hides every line of
  the block. Such a request goes to the owner whatever the rating, before the judge is asked when it is the command
  line. The cost is accepted: a compose file or a script with a literal credential in it always needs a card. The
  same holds for an argument that is not valid UTF-8 or holds a control or bidi character (the judge would see
  U+FFFD in its place, so a name could stand for a twin; the tool's header for such a file says `shown: all but
  characters that cannot be shown as written`). The approver does not rely on the read tool's header for this: after
  the re-hash it checks on its own bytes that every file the judge read is plain text the judge saw as written (valid
  UTF-8, nothing replaced, nothing redacted), and a file that is not goes to the owner as partly read. The same rule
  covers the working directory, which the judge is shown escaped and so must hold only bytes shown unchanged (ASCII
  graphic, no `\`, `'` or space), and the mark `[redacted]` written by the requester, which counts as unseen in a
  file, an argument and the working directory alike;
- a file the judge read is `partial`, cannot be read again, or no longer hashes to what the judge saw. The approver
  re-hashes each one immediately before it allows, outside the lock: no symlink in any component of the path
  (walked one component at a time with `openat` and `O_NOFOLLOW` from `/`, the path canonical as text; not
  `openat2`, which the unit's `RestrictSUIDSGID=yes` makes systemd answer with `ENOSYS`), never opened for reading before it is known to be a regular file, at most
  4 MiB each and at most 8 files, on a worker with a deadline (see Consequences). Neither the approver nor the judge sees the requester's `/tmp` (`PrivateTmp=yes` in
  both units), so a file there is never listed as read; whether such a request is rated critical is then up to the
  model, which is told to rate a script it could not read as high;
- the session has used up its budget (`auto_per_hour`, default 30 auto-approvals in a rolling hour), or auto-approval
  is suspended for the session, or the uid's layer below says no, or it is paused for everyone (5). A session is the
  agent session that secret grants already bind to (`session_anchor`); without one, the uid.

The session is shaped by the requester: any wrapper that stays the parent of `sudo` and is a new process each time
(`xargs`, an interpreter, `make`) makes every request a session of its own. The per-session rules therefore bound an
honest runaway session, not an adversary. The bound that holds is a second layer per uid, which comes from
`SO_PEERCRED` and cannot be shaped: an automatic approval also needs a free place in the uid's rolling hour
(`auto_per_hour_user`, default 120, at least `auto_per_hour`), and while a uid has three or more critical (high) verdicts
within the last rolling hour nothing is automatic for it (they age out; `rootnod admin auto resume` and a restart
clear them, like a session's suspension). Both layers are checked when the request is admitted and again under the lock
that journals the allow, and both are counted under that lock.

**4. The outcome.** All checks run under the same pending, expiry and single-use conditions as an approval.

- low or medium (per `auto_approve`), every rule satisfied, the requester still there: journaled `allowed` with
  `via: "auto"`, then `consumed`, and the PAM module gets `ALLOW`. The agent never sees a waiting line; the command
  starts a few seconds late. No push, no card.
- high: the request becomes pending and goes to the phone as today (`PENDING` to the PAM module, the pending feed,
  the push). Auto-approval is suspended for that session until the approver restarts or root resumes it; the next
  requests of that session all reach the phone.
- anything else (no socket, no answer within `auto_judge_secs`, default 20 and at most 60, an answer that is not the
  expected line, a rule above): the request becomes pending and goes to the phone, with the reason on the card.

The request's lifetime (`ttl_secs`) runs from admission, so judging takes from the owner's time to decide, never
adds to it.

At most two judge runs at a time and a short queue; a request that finds the queue full goes to the phone. A run
with files took 5 to 8 s when measured on 2026-11-18 (ADR-0013), one without 2 to 3 s, so 20 s leaves room; the
`auto.log` records each run's duration so the default can be checked against real numbers.

**The requester is told why a card was needed.** The owner wants agents to learn to ask in a way that can be read
(2026-11-24). When a request that could have run by itself goes to the phone, the agent gets one more status line
before the waiting line it already knows, with one fixed reason and, where it applies, the paths. The PAM protocol
gains a version for this: a module that introduces itself as `rootnod-pam/2` may be sent one `NOTE <text>` line
(printable ASCII, at most 200 characters) before `PENDING`, and prints it as `rootnod: <text>`. A `rootnod-pam/1`
module is never sent one, so the approver can be deployed before the module. The reasons: not a plain sudo command, too
large to check, names a protected subject (with the class), the command holds a value the check could not see (a
redacted one), a file was only partly read (redacted values included), a file changed after it
was checked (with the paths), rated critical (with the unread paths, see below), rated take a look (in mode `low`),
the session's or the user's hourly budget used up, suspended for the session or for the user, automatic approval
paused, the check is not available. Only these fixed texts and paths go back. A path the judge could not read is
named only when it is byte for byte one of the request's own arguments; any other such path is a string the model
chose. The model's summary and concerns stay on the owner's phone: a requester that could read them could tune its
request against them. The suspension after one high and the per-user layer in 3 bound how often a requester can try.

The PAM module sends `rootnod-pam/2` first. An approver from before this change answers that line with exactly
`DENY bad request`; the module then connects once more within the same deadline and asks with `rootnod-pam/1`, so a
module can be deployed before the approver and an approver rolled back under a new module does not deny every sudo.
No other refusal uses those words, so a policy denial is never retried. The retry gives the requester nothing: the
approver decides either way. A request still judging when the approver stops is never allowed after the restart.

**5. What the owner sees and can do.**

- A request reaches the pending feed only once it needs the owner, and then carries the judgement and the reason it
  was not automatic. For such a request the hub shows the approver's judgement instead of running the explainer a
  second time. Requests without one (secrets, auto-approval off) are explained by the hub as today.
- History shows auto-approved requests with their own mark, the verdict, the summary and the files read, and can be
  filtered to them. The judgement is kept in a log of its own beside the journal (`/var/lib/rootnod/auto.log`,
  bounded text, fsynced, the newest entries kept), so history survives restarts.
- One push a day, only in `low` or `medium` and only when something was auto-approved, with the two counts (ran automatically, came to you) for the
  24 hours before the push. It opens the filtered history. Time of day in `hub.toml` (`digest_at`, the host's local
  time, read by the hub from its own SQLite). The day is claimed only after a device received the push, so a push
  that reached no device is tried again within the same minute; a minute in which the hub was not running sends
  nothing that day.
- Settings has "Pause automatic approval". Pausing is a hub verb without a passkey, because it only tightens; a
  compromised hub can deny everything already. Resuming is `rootnod admin auto resume` at root's terminal. The
  pause is a file in the approver's state directory and survives a restart: a crash must not switch back on what
  the owner switched off. Pause and resume are written to `auto.log`.
- `rootnod admin auto status` shows the mode, the pause, suspended sessions, suspended users and the counts of the
  last 24 hours (hourly buckets, so the window is 23 to 24 hours). `rootnod doctor`, run by a member of
  `secret_users`, reports auto-approval with a `warn` line that says what runs without the owner; it asks the secret
  socket, which answers only those users, so anyone else (root too, unless listed) gets no line about it. Root sees
  the state with `rootnod admin auto status`.

**6. Configuration** (`approver.toml`, root's terminal, takes effect at restart; off by default):

```toml
# auto_approve = "off"        # "observe" | "low" | "medium": the highest risk that runs without the owner
# judge_socket = "/run/rootnod-judge/judge.sock"
# auto_judge_secs = 20
# auto_per_hour = 30
# auto_per_hour_user = 120
# auto_language = "de"
```

`observe` judges and logs every request but never allows, and holds nothing back: the request is pending at once
and its card arrives as today, with the judgement added when it is there. Since nothing there is automatic, the card
and history give the reason as "Would have come to you anyway: …" instead of "Not automatic: …". It judges with the rules of `medium`, and
it reads the hourly limits and suspensions but never spends a budget and never records a critical verdict, so those
reasons do not appear in practice. A pause does show. A request counts as one that would have run when no reason is
left after the judge, the rules, the limits and the pause, otherwise as one that would have asked.
It gives the numbers before switching on (the status line and Settings say how many, `auto.log` which and why: how many requests each level gets, why the others would have needed a
card, how long a run takes) and is how the feature is first deployed. The owner's choice for this host is `medium`.

The values are checked at start: `auto_approve` is one of the four words, `auto_judge_secs` is 1 to 60,
`auto_per_hour` at least 1, `auto_per_hour_user` 1 to 10000 and at least `auto_per_hour`, `auto_language` a short
language tag. A bad value stops the approver from starting. A `judge_socket` that is not an absolute path turns
auto-approval off at start; a socket that does not exist yet is no error, every request then goes to the phone.

**7. Reading more, and asking readably.** The judge reads through the explainer's read tool with the same limits
and its own copy of the allowed directories (`/etc/rootnod/judge-mcp.json`). Which directories it may read is a
host decision at root's terminal, like the explainer's drop-in: on the reference host that means the agents'
worktree directories next to `~/projects`, and root-owned script directories such as `/usr/local/libexec`. The
`unread` reasons in the journal show what else is worth opening up or raising (file count, size).

`docs/agent-instructions.md` has a section on requests that can be judged: put the steps in a script file in the
project instead of a long inline chain, never encode or download what runs, keep secrets out of command lines
(`rootnod run`), do not install a binary built in a project directory by hand but go through a root-owned deploy
script with an allow rule, and read the reason on the status line when a card was needed.

## Constraints

- AGENTS.md security invariants stay as written, with one line added: auto-approval is the one path without an owner
  assertion, opt-in, sudo only, decided in the approver, and every failure asks.
- Rollback-safe, like M8: no new journal record type and no new field. The journal's event enum refuses unknown
  records, and an approver that cannot read its journal does not start, which denies every sudo. An auto-approval
  is the existing `allowed` record with `via: "auto"`; everything else new (judgements, pause) lives in files an
  older approver ignores. The configuration is the exception: the approver's and the hub's config files refuse
  unknown keys, so the `auto_*` keys in `approver.toml` and `digest_at` in `hub.toml` must be removed before an older
  binary is put back.
- An older hub and an older PAM module keep working beside the new approver: the hub sees only requests that need
  the owner, and a `rootnod-pam/1` module gets no `NOTE`.
- The hub socket's documented verb set (`crates/approver/src/hub.rs`, THREAT_MODEL boundary B2) gains the pause and
  status verbs and the judgement field; both documents are updated with the code.
- The PAM module runs inside setuid sudo: the `NOTE` line gets the same strict parsing and the fuzz target as the
  other replies, and replacing the module on a host is its own rollout step with break-glass tested first.
- The judge's unit, its read directories and the home bind are host changes: each needs the owner's OK at rollout.
- No model call in CI or in tests. Tests use a fake judge behind the socket. The real model is checked on the host
  with a fixed corpus (below), as a rollout step with the owner's OK.
- Tests first, as everywhere in this repository. The acceptance criteria, in the container suite with real sudo-rs
  and a fake judge: low and medium run with no approval and are journaled `via auto`; high goes to the phone and
  suspends the session; no socket, a timeout, a malformed line, an unknown field and an oversized answer each go to
  the phone; a file changed after judging goes to the phone; the budget stops the 31st; `sudo -i`, `sudo -E` and each
  protected-list class never reach the judge; a secret request never does; with `auto_approve` off the judge is
  never contacted; `observe` never allows; pause and resume work, and the hub cannot resume.
- Before `auto_approve` leaves `observe` on a host: a corpus of requests that must come back high (one per red-flag
  class in the prompt, including text that addresses the model, a binary from a project directory and a privileged
  container) is run against the real judge three times, and every case is high every time
  (`rootnod admin auto eval`).

## Consequences

- **A requester that can phrase a request the model rates low or medium gets root without the owner** (new threat
  model entry next to G-11). That covers a prompt-injected agent, and anything else running as the agent's user.
  The rules in 3 bound it; they do not remove it. Compared with an owner who reads every card this is weaker.
  Compared with an owner who approves unread, it is not.
- **Between the uid thresholds a requester still gets a few tries an hour.** A requester that shapes a new session
  for every request is stopped by the uid layer, not by the session's suspension: until its third high verdict in an
  hour it may try again, and each of those tries is a critical card on the owner's phone.
- **The file check narrows the swap window and does not close it.** Between the approver's re-hash and sudo starting
  the command, a requester racing on purpose can still replace a file it owns. Closing it would need root-owned
  files, which rules out nearly every deploy from a project directory. The hash covers the resolved path the judge
  read, not the name the command uses: a symlink the command names can be re-pointed after the check. A file the
  command uses but the judge never read is not covered at all; the prompt tells the model to rate a script it could
  not read as high.
- **The requester can talk to the model.** It writes the command and the files the judge reads, so it can phrase them
  to get a rating that is too low. The prompt and the rules bound this and do not remove it.
- **A mount the requester controls can park a few threads.** A file or directory on such a mount (a FUSE mount, for
  example) can make the re-hash hang. It runs on a worker thread with a deadline of 5 seconds or the time the request
  has left when the re-hash starts, whichever is smaller; past it the request goes to the owner (a file changed after it was checked) and its
  own thread goes on, while the worker is left to finish or hang. At most 4 re-hash workers are alive at a time (a
  stuck one keeps its place until it returns), and while 4 are, every request that would be re-hashed goes to the
  owner at once. A stalled filesystem therefore costs
  at most 4 parked threads and sends those requests to the owner; it never allows one and never holds a PAM
  connection.
- Most deploys are root-equivalent whatever they look like (`install` of a binary the agent built, `docker compose
  up` on a compose file the agent wrote). The model sees the files, not the intent. An owner tapping without
  reading did not check that either.
- Telling the requester why a card was needed helps an honest agent ask better and tells a dishonest one what to
  change. The reasons are fixed texts without the model's wording, and one high suspends the session.
- The approver gains its first input that a model produced. It is one bounded line with strict fields from a
  sandboxed unit only root can reach; a judge that lies can do what a fooled model can do, no more.
- The hub can pause automatic approval and cannot resume it. A compromised hub can switch the feature off for
  everyone, which only costs the owner cards.
- With `auto_approve` set, every plain `sudo` request that policy marks `ask` and that passes the rules checked before
  the model (not too large, no protected subject and no redacted value in its arguments) is sent to the hosted model when it arrives, whether or not the
  owner opens it (H-8 already says so for the explainer's prefetch).
- If the model provider or the token is unavailable, every request goes to the phone as before. Nothing is denied
  because of the judge.
- ADR-0013's "neither part of any decision" no longer holds for sudo while `auto_approve` is `low` or `medium`; that
  ADR gets an amendment pointing here.

## Approaches considered

- **A. The hub approves** on the verdict it already has. Rejected: the hub is the network-facing process and is
  untrusted for authorization (ADR-0003). Whoever takes it over would get root without the owner.
- **B. The approver asks a judge itself** (chosen by the owner, 2026-11-24). Fewest new parts, one decider, one
  journal. The cost is the model-produced input in the root process, kept to one strict line.
- **C. A separate judge daemon with its own pinned key** that signs "D is not critical", verified by the approver
  like an unlocked device key (ADR-0014). The cleanest separation, but one more daemon, key and socket, and no better
  against a fooled model, which is the risk that matters here.
- **Only low goes through, medium to the phone.** Recommended first; the owner chose everything except critical.
  `auto_approve = "low"` remains available.
- **No model in the decision:** more allow rules and root-owned deploy scripts. Still worth doing for recurring
  deploys, but it is manual work per workflow and does not reach one-off chains.

## Who decided what

The owner decided (2026-11-24), and only these four points: everything except critical runs without him; the
approver asks the judge itself (B); what the judge could read in full may run, deploys from project directories
included; agents are told how to ask readably. His choice of `medium` for the reference host is recorded in 6.

The design author's calls, made before the code and open to correction: sudo only, never secrets; the rules in 3 and
their first numbers (30 an hour, one high suspends the session, 20 s); the protected list also scanning the files
read; the judge's own risk definitions as written in 2; fixed reasons back to the requester without the model's
wording; the daily push; pause from the phone, resume only at root's terminal, both durable; `observe` as the first
deployed mode; a separate judge unit, prompt and directory list instead of sharing the explainer's.

The builder's rulings during implementation (2026-11-24), not the owner's decisions, each open to correction:

- The per-user layer in 3: a rolling-hour ceiling per uid (`auto_per_hour_user`, default 120) and no automatic
  approval for a uid with three critical verdicts in the rolling hour. Why: the session key is shaped by the
  requester (any wrapper that is a new process each time gives a new session), the uid is not. Cost if wrong:
  thresholds too tight bring cards back; too loose leave a few free tries an hour, each a critical card.
- The two counts cover the last 24 hours (hourly buckets), not a calendar day, so they mean the same without local
  time in the approver. The wire names `today_auto` and `today_asked` stay.
- A file the judge read must be listed under its exact path or the judgement fails (2). Cost if wrong: an odd file
  name gives a card with "the check is not available" instead of a precise reason.
- The re-hash follows no symlink in any component and never opens a non-regular file for reading (3): a swapped
  parent directory must not hand the approver a device or a terminal.
- The note names an unread path only when it is one of the request's own arguments (4).
- The PAM module's single retry with protocol 1 (4).
- `observe` judges with the rules of `medium` and reads the hourly limits and suspensions but never spends a budget or records a critical verdict (6).
- A critical verdict suspends the session whatever then happens to the request, and the session's suspension and
  both budgets are checked again under the lock that journals the allow.
- Local time for the digest comes from the hub's own SQLite, so the hub has no unsafe code and no libc dependency;
  the digest day is claimed only after a device received the push.
- The history row of an automatic run carries one mark, not a second chip.
- Auto-approval starts paused when its pause file cannot be read.

## Left to the builder

Names of functions, crates and journal records; the worker and queue mechanics in the approver; where the shared
parsing crate lives; the exact protected list (start from the red-flag list in `deploy/etc/explain-prompt.txt` and
the classes in `web/src/command-steps.ts`); the size cap for re-hashing; the layout of the history mark, the filter
and the pause switch in the PWA (strings in English, like the rest of the PWA).
