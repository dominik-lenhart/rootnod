# ADR-0013: Plain-language explanations of requests

- Status: accepted
- Date: 2026-11-17

## Context

Agents send long chained commands (`sudo bash -c '…'` with dozens of lines). The phone shows the exact command, but
an owner who does not read shell cannot judge it, and is pushed towards approving without reading. The owner asked
for an explanation and a risk rating next to each request.

## Decision

Two reading aids, both shown above the exact command, neither part of any decision:

1. **Steps (on the phone, no data leaves it).** `web/src/command-steps.ts` takes the script of `sh -c` (also behind
   `sudo`, `env`, `-u root`), splits it into steps at newlines, `;`, `&&`, `||`, `|` and `&` outside quotes, keeps
   heredocs whole, joins continued lines, and marks each step with warnings from the words it uses (code from the internet, hidden code,
   deletes, setuid, accounts and sudo, SSH, PAM, system files, services, containers with host access, firewall,
   disks), looking through keywords, wrappers (sudo, env, nohup, timeout, xargs) and subshells. A comment is shown as
   the requester's. A script it cannot split with confidence (`$'…'`, unbalanced quotes) is shown whole with a
   warning. Single commands get their warnings too.
2. **AI explanation (opt-in).** With `explain_socket` in hub.toml the hub sends the request as the phone shows it to
   an explainer and shows the answer: a risk (low, medium, high), a summary and up to four concerns. The PWA asks
   when the detail page opens (`POST /api/requests/{id}/explain`, session and CSRF); the hub reads the request from
   the approver's pending feed, so only a pending request is explained, cached by D (64), two runs at a time.
   The arguments are decoded and credential-looking strings redacted before sending (`crates/hub/src/explain.rs`,
   best-effort: named assignments and options, quoted values, `user:pass@`, `-u user:pass`, `mysql -p`,
   authorization and cookie headers, known token formats, long random or hex runs). A reply that
   is not exactly the expected JSON is a failure, never a guess, and failures are not cached.

   The explainer is a socket-activated unit (`rootnod-explain.socket`, `Accept=yes`, group `rootnod-hub`), not code in
   the hub: each connection runs Claude Code in print mode with no tools, no settings, no MCP and a fixed system
   prompt (`/etc/rootnod/explain-prompt.txt`), under `DynamicUser` with no access to rootnod's state. It logs in with
   a subscription token from `claude setup-token` in a root-only env file, so it runs on the owner's subscription,
   not an API key. The client is a root-owned copy in `/opt/rootnod-explain` that root downloads and checks against
   the release manifest's SHA-256: the agents' own install is writable by their user, who could replace it, read
   the token and write every explanation.

The model is told that the request is untrusted data written by the requester, that text in it addressed to the
reader or claiming safety is a concern and never lowers the risk, and what each risk level means.

## Consequences

- Nothing changes what is approved: the passkey still signs the approver's D, and the exact command is still shown
  whole. A wrong or manipulated hint can mislead an owner who reads only the hint (THREAT_MODEL G-11); the page says
  it is written by a model from a command the requester wrote.
- With explanations on, request data (argv, cwd, process chain, secret names) leaves the host (H-8). Values never do;
  credentials inside command lines are redacted on a best-effort basis.
- The hub stays free of model code and of the token. Its sandbox (`MemoryDenyWriteExecute`) is unchanged; the
  explainer unit cannot have that, as the client has a JIT.
- Each explanation costs a model run (Haiku, a few seconds). Updating the client is a manual root step.

## Alternatives considered

- **The hub calls the model API.** Needs an API key in the hub and model code in the trusted-for-display process;
  the owner wanted the subscription. Rejected.
- **The approver explains.** The root process would get network access and a model dependency. Rejected.
- **An explanation that gates approval (auto-deny on high).** A model a requester can talk to must not decide.
  Rejected; the policy file decides, the owner approves.
- **Steps only.** Kept as the part that works without sending anything; the summary helps where the owner does not
  read the command at all.

## Amendment (2026-11-17): a verdict, ready on arrival

The owner wants one answer per request, not a description: approve, look closer, or refuse, and above all whether the
agent tries to get around its limits (more rights for itself, around the approval, root running its own files,
hidden code). The prompt (`deploy/etc/explain-prompt.txt`) now asks for exactly that: the risk, one sentence of at
most 15 words on what the command does, and at most three red flags. The hub starts the explanation as soon as a new
request appears in its pending feed (the push watcher), so it is usually cached by the time the phone opens the
request; the phone's own ask then costs nothing. The model is Sonnet instead of Haiku: one run is a few thousand
tokens on the owner's subscription, and judging evasion needs the better model.

## Amendment (2026-11-18): the explainer reads the files a request leads to

Without the files, every `docker compose up`, `bash deploy.sh` or `install x /etc/...` got the same answer: "content
not visible, could be dangerous". The owner learns nothing from that. The explainer now has one tool,
`rootnod-explain-read` (`crates/explain-read`), an MCP server that Claude Code starts inside the explainer's sandbox.
Built-in tools stay off (`--tools ""`), so there is still no shell, no web access and no writing. Only `read_file` and
`list_dir` are allowed, and `--max-turns 8` bounds a run. Each layer fails closed on its own:

- **Sandbox.** The unit runs as a `DynamicUser`, so it reads only files with read permission for others. Home
  directories are a tmpfs, with nothing in them except what a host drop-in binds in read-only (here `~/projects`).
  The bind skips the home directory's own 0750, so under `~/projects` nearly every file is readable (umask 002/022):
  there, the secret names and the redaction below are what stand between a file and the hosted model. rootnod's state
  and the vault stay inaccessible. `MemoryMax`, `TasksMax` and `RuntimeMaxSec` (110 s, under the hub's 120 s) bound
  a run.
- **Allowed directories.** These are set in `/etc/rootnod/explain-mcp.json` (here `~/projects`, `/etc`, `/opt`,
  `/srv`, `/var/www`). A path must lie under one of them after every symlink is resolved. The tool then checks again
  the path of the descriptor it actually opened (`/proc/self/fd`), so a symlink swapped in between does not get past.
  `..`, relative paths, control or bidirectional characters in a path, `/etc/rootnod`, `/var/lib/rootnod*`, `/run`,
  `/proc`, `/sys` and `/dev` are refused.
- **Names that usually hold secrets** are refused: `.ssh`, `.gnupg`, `.config`, `.git`, `.docker`, `secrets`, ...,
  `.env*`, `*.env`, keys, `id_*`, `.netrc`, `.pgpass`, and names containing token, secret, password, credential,
  private or service-account. Templates (`.example`, `.sample`) are allowed. A listing shows such names marked "not
  shown", so the model can say what it could not see.
- **Size and type.** Only regular text files are read (no FIFOs or devices, opened non-blocking, no binaries), at most
  64 KiB of each, at most 6 files and 4 listings per explanation.
- **Redaction** of every file shown (`rootnod-redact`, shared with the hub): everything the command-line redaction
  hides, plus assignments whose name says token, secret, password, pass, pwd or key in YAML, JSON, TOML, ini, shell,
  systemd `Environment=`, JavaScript and PHP (`define`, `$x =`, `'name' => ...`), YAML block values and PEM blocks;
  control characters become U+FFFD. This is best-effort. It is fuzzed (`fuzz/fuzz_targets/redact.rs`).

The hub reads the explainer's event stream (`--output-format stream-json`), and the phone lists the files the tool
returned. The list comes from the tool's own header in its results, not from what the model says it read. The page
says the files were read when the request arrived and may have changed since. Approval does not cover a file's
content: the passkey signs the command, and the requester can still change a script after the explanation (as it
always could). This is not new, but a "looks harmless" about a file makes it easier to forget, hence the note.

Cost, measured on 2026-11-18 with Sonnet: a request without files costs as before (about 2k input tokens, 2 to 3 s).
One with files takes 2 to 3 turns, about 10 to 20k mostly cached input tokens and 5 to 8 s, which the prefetch on
arrival mostly hides. At about 60 requests a day this stays a small fraction of the subscription's agent usage.

Rejected: Claude Code's built-in `Read`, `Grep` and `Glob`. They have no allowed directories, no secret-name refusal
and no redaction, and the unit's user cannot see the project directories anyway. Also rejected: the hub or the
approver collecting the named files. The hub has no file access by design, the approver must not grow a model-facing
path, and neither would follow references (an `env_file`, a script that calls another).

## Amendment (2026-11-24): the verdict can decide for requests that are not critical (ADR-0016)

"Neither part of any decision" and the rejected alternative "an explanation that gates approval" no longer hold for
sudo while `auto_approve` is `low` or `medium` in `approver.toml` (off by default). Then the approver asks a second
unit, the judge, for the same kind of verdict (its own prompt and read directories, the explainer's sandbox), and a
request rated low or medium may run without the owner under the fixed rules in ADR-0016. The hub's explainer and its
prompt are unchanged and remain a hint that decides nothing. A request that carries the approver's judgement is not
explained again by the hub; requests without one (secrets, auto-approval off) are explained as before.
