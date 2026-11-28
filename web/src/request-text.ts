// Words for a request, shared by the inbox, the detail page and the history (pure, so bun can test it).
import type { AutoStatus, HistoryView, RequestView, Usage, UseView } from "./api";
import { commandSteps, undisplay } from "./command-steps";

export function duration(secs: number): string {
  if (secs % 3600 === 0) return `${secs / 3600} h`;
  if (secs >= 60) return `${Math.round(secs / 60)} min`;
  return `${secs} s`;
}

/** One line for a list: the command, or for a secret which secret goes where. */
export function commandLine(r: Pick<RequestView, "kind" | "argv" | "secret" | "env">): string {
  if (r.kind !== "secret") return r.argv.join(" ");
  if (r.env === null) return `secret get ${r.secret ?? "?"}`;
  // Several secrets of one `rootnod run` in one request (P7-02): names and variables are both joined by ", ".
  const envs = r.env.split(", ");
  const names = (r.secret ?? "?").split(", ");
  const pairs = envs.length === names.length ? envs.map((e, i) => `${e}=${names[i]}`).join(", ") : `${r.env}=${r.secret ?? "?"}`;
  return `${pairs} → ${r.argv.join(" ")}`;
}

export function title(r: Pick<RequestView, "kind" | "host" | "secret">): string {
  return r.kind === "secret" ? `Release secret ${r.secret ?? "?"}` : `sudo on ${r.host}`;
}

/** What approving with a grant covers, for the button and the history. `scope` is `command:<secs>`, `rule:<secs>` or
 * `group:<secs>` (P8-05). */
export function grantText(scope: string, r: Pick<RequestView, "kind" | "rule" | "secret" | "session">): string {
  const [kind, secs] = scope.split(":");
  const d = duration(Number(secs));
  if (kind === "command" && r.kind === "secret") {
    return `${r.secret ?? "this secret"} to ${r.session ?? "this agent session"} for ${d}`;
  }
  if (kind === "group" && r.kind === "secret") {
    const name = r.secret ?? "";
    const group = name.includes("/") ? name.slice(0, name.indexOf("/")) : name;
    return `every ask+grant secret of ${group}/ to ${r.session ?? "this agent session"} for ${d}`;
  }
  return kind === "command" ? `this exact command for ${d}` : kind === "rule" ? `rule "${r.rule}" for ${d}` : scope;
}

/** The group grant's button and what it covers (P8-05), or null when the request offers none. Each secret is covered
 * at most for its own grant time, and only while its policy stays ask+grant. */
export function groupGrant(
  r: Pick<RequestView, "kind" | "rule" | "secret" | "session" | "max_group_grant_secs" | "labels" | "too_large">,
): { secs: number; label: string; covers: string } | null {
  const g = r.labels?.group;
  const secs = r.max_group_grant_secs;
  if (r.kind !== "secret" || r.too_large || !g || !secs || g.secrets.length === 0) return null;
  return {
    secs,
    label: `Approve, and release ${grantText(`group:${secs}`, r)}`,
    covers: `Covers ${g.secrets.join(", ")}: each at most for its own grant time, while its policy stays ask+grant. Not other groups, plain ask or another session.`,
  };
}

// ---------- list rows: a short title and a preview (the detail page has the exact command)

/** sudo's options the title looks past: spelled out alone, with any value as the next argument. Anything else (a
 * joined value like -uroot or --user=x, a cluster like -nE, -i, -s, -e, -l) means no short title: the row shows the
 * command line, so a title can never name a program other than the one sudo runs. */
const SUDO_WITH_VALUE = new Set(["-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T"]);
const SUDO_PLAIN = new Set(["-E", "-H", "-n", "-S", "-A", "-k", "-P", "-b"]);

const base = (cmd: string) => cmd.slice(cmd.lastIndexOf("/") + 1) || cmd;

/** The program and its subcommand, without sudo and its options: "systemctl restart", "apt install", "journalctl".
 * The whole command line when sudo's options are not all plain. */
export function commandName(argv: string[]): string {
  const a = argv.map(undisplay);
  let i = 0;
  if (a[0] !== undefined && base(a[0]) === "sudo" && a.length > 1) {
    i = 1;
    while (i < a.length && a[i]!.startsWith("-")) {
      if (a[i] === "--") {
        i++;
        break;
      }
      if (SUDO_WITH_VALUE.has(a[i]!)) i += 2;
      else if (SUDO_PLAIN.has(a[i]!)) i++;
      else return argv.join(" ");
    }
  }
  const cmd = a[i];
  if (!cmd) return argv.join(" ");
  const sub = a[i + 1];
  return sub !== undefined && /^[a-z][a-z0-9-]{0,23}$/.test(sub) ? `${base(cmd)} ${sub}` : base(cmd);
}

/** A list row's headline: what is asked, in a few words. */
export function rowTitle(r: Pick<RequestView, "kind" | "argv" | "host" | "secret">): string {
  if (r.kind === "secret") return title(r);
  const steps = commandSteps(r.argv);
  if (steps) return `Shell script · ${steps.length} ${steps.length === 1 ? "step" : "steps"}`;
  return commandName(r.argv);
}

/** A list row's preview: the command line, or a script's steps on one line (a line break shown as "; "). */
export function preview(r: Pick<RequestView, "kind" | "argv" | "secret" | "env">): string {
  if (r.kind === "secret") return commandLine(r);
  const steps = commandSteps(r.argv);
  if (!steps) return commandLine(r);
  return steps
    .map((s, i) => {
      const text = s.text.replaceAll("\n", " ⏎ ");
      if (i === steps.length - 1) return text;
      return text + (s.join === "\n" ? "; " : s.join === "" ? " " : ` ${s.join} `);
    })
    .join("");
}

// ---------- the secrets of a request (P7-06)

/** One line of the card per secret the signed request names. */
export interface SecretLine {
  name: string;
  env: string | null;
  /** How the value reaches the command, in words. */
  how: string;
  description: string;
  /** Recent use in words, or "" when the hub sent none. */
  use: string;
}

/** "3 h ago", "2 days ago": how long ago `t` was, at `now`. */
export function since(t: number, now: number): string {
  const s = Math.max(0, now - t);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  const d = Math.floor(s / 86400);
  return d === 1 ? "1 day ago" : `${d} days ago`;
}

/** A secret's recent use in words: "released 4× in 7 days, last 2 h ago" or "never released". */
export function usageText(u: Usage | undefined, now: number): string {
  if (!u) return "";
  if (u.last_release === null) return "never released";
  return `released ${u.releases_7d}× in 7 days, last ${since(u.last_release, now)}`;
}

/** How the value reaches the command. The variable (and `secret get`, no variable) is signed; how the CLI delivers it
 * under that variable (a file, a directory, a helper's pipe) is what its command line asks for, not signed, so it
 * says "(requested)". */
export function howText(u: Pick<UseView, "delivery" | "file"> | undefined, env: string | null): string {
  if (env === null) return u?.delivery === "helper" ? "to a program reading a pipe (helper, requested)" : "printed to the agent";
  switch (u?.delivery) {
    case "file":
      return `written to a private file${u.file ? ` ${u.file}` : ""}, its path in $${env} (requested)`;
    case "dir":
      return `written to ${u.file ?? "a file"} in a private directory, its path in $${env} (requested)`;
    default:
      return `in $${env}`;
  }
}

/** The card's "waits" line for `rootnod run --wait`: the signed lifetime (expiry minus creation), never the label's
 * number. `null` without a wait. */
export function waitText(r: Pick<RequestView, "created_at" | "expires_at" | "labels">): string | null {
  if (!r.labels?.wait_secs) return null;
  return `up to ${duration(Math.max(0, r.expires_at - r.created_at))} (rootnod run --wait)`;
}

/** The card's lines: one per secret C names (a batch names several, joined by ", "), in that order. The labels only
 * add how each is delivered, its description and its use; a label for a secret C does not name is never shown. */
export function secretLines(r: Pick<RequestView, "kind" | "secret" | "env" | "labels">, now: number): SecretLine[] {
  if (r.kind !== "secret" || r.secret === null) return [];
  const names = r.secret.split(", ");
  const envs: (string | null)[] = r.env === null ? [null] : r.env.split(", ");
  return names.map((name, i) => {
    const env = envs[i] ?? null;
    const u = r.labels?.uses.find((x) => x.name === name && x.env === env);
    return { name, env, how: howText(u, env), description: u?.description ?? "", use: usageText(u?.usage, now) };
  });
}

/** The rule suffix the approver signs when a bound secret is asked for outside its project directories (P8-04). */
export const OUTSIDE_PROJECT = "(outside its project)";

/** The warning for a secret request from outside the directories the secret is bound to, or null. */
export function outsideProject(r: Pick<RequestView, "kind" | "rule" | "cwd">): string | null {
  if (r.kind !== "secret" || !r.rule.endsWith(` ${OUTSIDE_PROJECT}`)) return null;
  return `Outside its project: this secret is bound to its project directories, and this request comes from ${r.cwd}. Usually released there without asking; check that this is meant.`;
}

// ---------- how a request ended, and automatic approval (ADR-0016)

/** How a request ended, in words. */
export function outcome(h: Pick<HistoryView, "state" | "via" | "reason">): { label: string; tone: "ok" | "danger" | "quiet" } {
  const by: Record<string, string> = {
    approval: "approved with a passkey",
    unlock: "approved with a tap (unlocked)",
    terminal: "approved at the root terminal",
    policy: "allowed by policy",
    grant: "allowed by a grant",
  };
  switch (h.state) {
    case "ran":
      if (h.via === "auto") return { label: "Ran automatically", tone: "ok" };
      return { label: `Ran, ${by[h.via ?? ""] ?? `via ${h.via ?? "unknown"}`}`, tone: "ok" };
    case "approved":
      return { label: h.via === "auto" ? "Approved automatically, not run yet" : "Approved, not run yet", tone: "ok" };
    case "recovered":
      return { label: "Interrupted: the approver restarted", tone: "quiet" };
    case "denied":
      switch (h.via) {
        case "hub":
          return { label: "Denied in the app", tone: "danger" };
        case "terminal":
          return { label: "Denied at the root terminal", tone: "danger" };
        case "policy":
          return { label: "Denied by policy", tone: "danger" };
        case "expired":
          return { label: "Expired: nobody decided in time", tone: "quiet" };
        case "abandoned":
          return { label: "Withdrawn: the requester went away", tone: "quiet" };
        default:
          return { label: `Denied: ${h.reason ?? h.via ?? "unknown"}`, tone: "danger" };
      }
  }
}

/** Approved by the approver itself, after the AI check, without the owner. */
export const isAuto = (h: Pick<HistoryView, "via">): boolean => h.via === "auto";

/** Why a request was not automatic, one line per code of the approver (`CardReason::code`). History keeps the code but
 * not the approver's note, so the words are here. An unknown code (a newer approver) says nothing. */
const REASONS: Record<string, string> = {
  not_plain: "not a plain sudo command",
  too_large: "too large to check",
  protected: "it touches something that always needs you",
  redacted: "the command holds a value the AI check could not see",
  partial: "the AI check could not read a file in full",
  file_changed: "a file changed after it was checked",
  critical: "rated critical by the AI check",
  take_a_look: "the AI check said take a look",
  budget: "this agent session used up its hourly limit",
  budget_user: "the hourly limit for this user is used up",
  suspended: "off for this agent session after a critical request",
  suspended_user: "paused for this user after several critical requests",
  paused: "automatic approval is paused",
  judge_unavailable: "the check is not available right now",
};

/** In `observe` nothing runs by itself, so a reason is what would have sent the request to the owner anyway. */
const OBSERVED = "Would have come to you anyway: ";

export function reasonLine(code: string | null | undefined, observed = false): string | null {
  const why = code ? REASONS[code] : undefined;
  if (why === undefined) return null;
  return observed ? `${OBSERVED}${why}` : `Not automatic: ${why}`;
}

/** The approver's own line on a pending card, as given (fixed text, printable ASCII), with a capital letter. A note
 * judged in `observe` is worded as what would have happened: nothing there is automatic. */
export function noteLine(note: string, observed = false): string {
  const head = "not automatic: ";
  if (observed && note.startsWith(head)) return `${OBSERVED}${note.slice(head.length)}`;
  return note.charAt(0).toUpperCase() + note.slice(1);
}

const RESUME = "rootnod admin auto resume";
export const AUTO_RESUME_COMMAND = RESUME;

/** The Settings section's words, or `null` when automatic approval is off (or the approver does not know it). */
export function autoSummary(st: AutoStatus): { mode: string; today: string; notes: string[]; paused: string | null; canPause: boolean } | null {
  if (st.mode === "off") return null;
  const [a, q] = [st.today_auto ?? 0, st.today_asked ?? 0];
  const observing = st.mode === "observe";
  const mode = observing
    ? "Observing only: nothing runs by itself yet. The counts show what would have run."
    : st.mode === "low"
      ? "Requests the AI check rates harmless run without you. Everything else comes to you."
      : "Requests the AI check rates harmless or take a look run without you. Critical ones always come to you.";
  const today = observing
    ? `In the last 24 hours, ${a} would have run automatically and ${q} would have come to you.`
    : `Last 24 hours: ${a} ran automatically, ${q} came to you.`;
  const [s, u] = [st.suspended ?? 0, st.suspended_users ?? 0];
  const notes: string[] = [];
  if (s > 0) notes.push(s === 1 ? "Automatic approval is off for 1 agent session after a critical request." : `Automatic approval is off for ${s} agent sessions after critical requests.`);
  if (u > 0) notes.push(u === 1 ? "Automatic approval is off for 1 user after several critical requests." : `Automatic approval is off for ${u} users after several critical requests.`);
  if (s > 0 || u > 0) notes.push(`It comes back with ${RESUME} or when the approver restarts.${u > 0 ? " For a user it also ends by itself within the hour." : ""}`);
  return {
    mode,
    today,
    notes,
    paused: st.paused ? `Paused: every request comes to you. Resume at the root terminal with ${RESUME}` : null,
    canPause: !observing && !st.paused,
  };
}
