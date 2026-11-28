import { describe, expect, test } from "bun:test";
import { autoSummary, commandLine, commandName, duration, grantText, groupGrant, isAuto, noteLine, outcome, outsideProject, preview, reasonLine, rowTitle, secretLines, since, title, usageText, waitText } from "./request-text";
import type { UseView } from "./api";

const sudo = { kind: "sudo", host: "box", argv: ["sudo", "apt", "upgrade"], secret: null, env: null, rule: "apt", session: null };
const run = { ...sudo, kind: "secret", argv: ["wrangler", "deploy"], secret: "cloudflare", env: "CF_TOKEN", rule: "secret:ask+grant:60", session: "claude (pid 500)" };
const get = { ...run, argv: [], env: null };

describe("request text", () => {
  test("sudo is its command line", () => {
    expect(commandLine(sudo)).toBe("sudo apt upgrade");
    expect(title(sudo)).toBe("sudo on box");
    expect(grantText("command:3600", sudo)).toBe("this exact command for 1 h");
    expect(grantText("rule:900", sudo)).toBe('rule "apt" for 15 min');
  });
  test("a secret says which secret goes into which variable of which command", () => {
    expect(commandLine(run)).toBe("CF_TOKEN=cloudflare → wrangler deploy");
    expect(commandLine(get)).toBe("secret get cloudflare");
    expect(commandLine({ ...run, secret: "cloudflare, github", env: "CF_TOKEN, GH" })).toBe("CF_TOKEN=cloudflare, GH=github → wrangler deploy");
    expect(title(run)).toBe("Release secret cloudflare");
    expect(grantText("command:3600", run)).toBe("cloudflare to claude (pid 500) for 1 h");
    expect(grantText("command:1800", { ...run, session: null })).toBe("cloudflare to this agent session for 30 min");
  });
  test("durations", () => {
    expect([duration(7200), duration(1800), duration(30)]).toEqual(["2 h", "30 min", "30 s"]);
  });
  test("a list row: a short title and a one-line preview", () => {
    expect(rowTitle(sudo)).toBe("apt upgrade");
    expect(preview(sudo)).toBe("sudo apt upgrade");
    expect(rowTitle(run)).toBe("Release secret cloudflare");
    expect(preview(run)).toBe("CF_TOKEN=cloudflare → wrangler deploy");
    const script = { ...sudo, argv: ["sudo", "bash", "-c", "'set -e\\x0acd /srv && docker compose pull\\x0ainstall -m 0755 /tmp/x /usr/local/bin/x'"] };
    expect(rowTitle(script)).toBe("Shell script · 4 steps");
    expect(preview(script)).toBe("set -e; cd /srv && docker compose pull; install -m 0755 /tmp/x /usr/local/bin/x");
  });
  test("the command name skips sudo and its options", () => {
    expect(commandName(["sudo", "systemctl", "restart", "angie.service"])).toBe("systemctl restart");
    expect(commandName(["sudo", "-u", "postgres", "/usr/bin/psql", "-c", "'select 1'"])).toBe("psql");
    expect(commandName(["sudo", "-E", "--", "journalctl", "-u", "x"])).toBe("journalctl");
    expect(commandName(["sudo", "id"])).toBe("id");
    expect(commandName(["sudo"])).toBe("sudo");
    // Options the title cannot account for: no short title, the whole command line.
    for (const argv of [["sudo", "-uroot", "rm", "-rf", "/"], ["sudo", "--user=root", "rm", "x"], ["sudo", "-nE", "rm", "x"], ["sudo", "-s", "rm", "x"], ["sudo", "--chdir", "/", "rm"]]) {
      expect(commandName(argv)).toBe(argv.join(" "));
    }
  });
  test("one line per secret of a batch, with delivery, description and use (P7-06)", () => {
    const now = 2_000_000;
    const use = (name: string, env: string | null, delivery: UseView["delivery"], extra: Partial<UseView> = {}): UseView => ({
      name,
      env,
      delivery,
      file: null,
      description: "",
      usage: { first_seen: 1, last_release: null, releases_7d: 0, asked_7d: 0, rotate_by: null },
      ...extra,
    });
    const batch = {
      kind: "secret",
      secret: "github, npm/token, extra",
      env: "GH, NPMRC, X",
      labels: {
        session: "T3 thread abc",
        repo: "rootnod",
        wait_secs: 600,
        uses: [
          use("npm/token", "NPMRC", "file", { file: ".npmrc", description: "npm publish", usage: { first_seen: 1, last_release: now - 7200, releases_7d: 4, asked_7d: 4, rotate_by: null } }),
          use("github", "GH", "env"),
          // A label under another variable, or for a secret C does not name, is never shown.
          use("extra", "OTHER", "dir"),
          use("ghost", "G", "env"),
        ],
      },
    };
    const lines = secretLines(batch, now);
    expect(lines.map((l) => [l.name, l.how, l.description, l.use])).toEqual([
      ["github", "in $GH", "", "never released"],
      ["npm/token", "written to a private file .npmrc, its path in $NPMRC (requested)", "npm publish", "released 4× in 7 days, last 2 h ago"],
      ["extra", "in $X", "", ""],
    ]);
    // Without labels (an older hub) the lines still come from the request itself.
    expect(secretLines({ ...batch, labels: null }, now).map((l) => l.how)).toEqual(["in $GH", "in $NPMRC", "in $X"]);
    expect(secretLines({ kind: "secret", secret: "github", env: null, labels: null }, now)[0]!.how).toBe("printed to the agent");
    expect(secretLines({ kind: "sudo", secret: null, env: null }, now)).toEqual([]);
    const dir = { kind: "secret", secret: "docker", env: "DOCKER_CONFIG", labels: { session: null, repo: null, wait_secs: null, uses: [use("docker", "DOCKER_CONFIG", "dir", { file: "config.json" })] } };
    expect(secretLines(dir, now)[0]!.how).toBe("written to config.json in a private directory, its path in $DOCKER_CONFIG (requested)");
    expect([since(now - 30, now), since(now - 90_000, now), since(now - 3 * 86_400, now)]).toEqual(["just now", "1 day ago", "3 days ago"]);
    expect(usageText(undefined, now)).toBe("");
    // The wait shown is the signed lifetime, not the label's number; no wait, no line.
    const labels = { session: null, repo: null, wait_secs: 7200, uses: [] };
    expect(waitText({ created_at: now, expires_at: now + 240, labels })).toBe("up to 4 min (rootnod run --wait)");
    expect(waitText({ created_at: now, expires_at: now + 240, labels: { ...labels, wait_secs: null } })).toBeNull();
    expect(waitText({ created_at: now, expires_at: now + 240, labels: null })).toBeNull();
  });
});

describe("project binding (P8-04)", () => {
  test("a secret asked for outside its project says so; nothing else does", () => {
    const r = { kind: "secret", rule: "secret:ask (outside its project)", cwd: "/home/agent/other" };
    expect(outsideProject(r)).toContain("Outside its project");
    expect(outsideProject(r)).toContain("/home/agent/other");
    expect(outsideProject({ ...r, rule: "secret:ask" })).toBeNull();
    expect(outsideProject({ ...r, rule: "secret:ask+grant:10" })).toBeNull();
    expect(outsideProject({ ...r, kind: "sudo" })).toBeNull();
  });
});

describe("group grant (P8-05)", () => {
  test("offered only with the group on the card, and it names every secret it covers", () => {
    const labels = { session: null, repo: null, wait_secs: null, uses: [], group: { name: "cloud", secrets: ["cloud/a", "cloud/b"] } };
    const r = { kind: "secret", rule: "secret:ask+grant:10", secret: "cloud/a", session: "claude (pid 500)", max_group_grant_secs: 600, labels, too_large: false };
    const g = groupGrant(r)!;
    expect(g.secs).toBe(600);
    expect(g.label).toBe("Approve, and release every ask+grant secret of cloud/ to claude (pid 500) for 10 min");
    expect(g.covers).toContain("cloud/a, cloud/b");
    expect(groupGrant({ ...r, max_group_grant_secs: null })).toBeNull();
    expect(groupGrant({ ...r, labels: { ...labels, group: null } })).toBeNull();
    expect(groupGrant({ ...r, kind: "sudo" })).toBeNull();
    expect(groupGrant({ ...r, too_large: true })).toBeNull();
    expect(grantText("group:600", r)).toBe("every ask+grant secret of cloud/ to claude (pid 500) for 10 min");
  });
});

describe("automatic approval (ADR-0016)", () => {
  const h = (state: string, via: string | null, reason: string | null = null) => ({ state, via, reason }) as Parameters<typeof outcome>[0];
  test("how a request ended: an automatic approval says so, the rest reads as before", () => {
    expect(outcome(h("ran", "auto"))).toEqual({ label: "Ran automatically", tone: "ok" });
    expect(outcome(h("ran", "approval"))).toEqual({ label: "Ran, approved with a passkey", tone: "ok" });
    expect(outcome(h("denied", "hub"))).toEqual({ label: "Denied in the app", tone: "danger" });
    expect(outcome(h("approved", "auto"))).toEqual({ label: "Approved automatically, not run yet", tone: "ok" });
    expect(outcome(h("recovered", null)).tone).toBe("quiet");
    expect(isAuto(h("ran", "auto"))).toBe(true);
    expect(isAuto(h("ran", "policy"))).toBe(false);
  });
  test("the reason a card was needed: one line per code, an unknown code says nothing", () => {
    for (const code of ["not_plain", "too_large", "protected", "redacted", "partial", "file_changed", "critical", "take_a_look", "budget", "budget_user", "suspended", "suspended_user", "paused", "judge_unavailable"]) {
      expect(reasonLine(code)).toMatch(/^Not automatic: .+[^.]$/);
    }
    expect(reasonLine("critical")).toBe("Not automatic: rated critical by the AI check");
    expect(reasonLine("take_a_look")).toBe("Not automatic: the AI check said take a look");
    expect(reasonLine("protected")).toBe("Not automatic: it touches something that always needs you");
    expect(reasonLine("partial")).toBe("Not automatic: the AI check could not read a file in full");
    expect(reasonLine("redacted")).toBe("Not automatic: the command holds a value the AI check could not see");
    expect(reasonLine("judge_unavailable")).toBe("Not automatic: the check is not available right now");
    expect(reasonLine("budget_user")).toBe("Not automatic: the hourly limit for this user is used up");
    expect(reasonLine("suspended_user")).toBe("Not automatic: paused for this user after several critical requests");
    // Every code has a line of its own.
    const all = ["not_plain", "too_large", "protected", "redacted", "partial", "file_changed", "critical", "take_a_look", "budget", "budget_user", "suspended", "suspended_user", "paused", "judge_unavailable"];
    expect(new Set(all.map(reasonLine)).size).toBe(all.length);
    expect(reasonLine("from_the_future")).toBeNull();
    expect(reasonLine(undefined)).toBeNull();
    // The approver's own note is shown as it is, with a capital letter.
    expect(noteLine("not automatic: rated critical")).toBe("Not automatic: rated critical");
    expect(noteLine("not automatic: rated critical", false)).toBe("Not automatic: rated critical");
  });
  test("in observe nothing is automatic: the card and history say what would have happened (M-6)", () => {
    expect(noteLine("not automatic: rated critical", true)).toBe("Would have come to you anyway: rated critical");
    expect(noteLine("not automatic: a file was only partly read: /srv/a.sh", true)).toBe("Would have come to you anyway: a file was only partly read: /srv/a.sh");
    expect(reasonLine("critical", true)).toBe("Would have come to you anyway: rated critical by the AI check");
    expect(reasonLine("redacted", true)).toBe("Would have come to you anyway: the command holds a value the AI check could not see");
    expect(reasonLine("critical", false)).toBe("Not automatic: rated critical by the AI check");
    expect(reasonLine("from_the_future", true)).toBeNull();
    for (const code of ["not_plain", "too_large", "protected", "redacted", "partial", "file_changed", "critical", "take_a_look", "budget", "budget_user", "suspended", "suspended_user", "paused", "judge_unavailable"]) {
      expect(reasonLine(code, true)).not.toMatch(/Not automatic/);
    }
  });
  const st = { mode: "medium", paused: false, suspended: 0, suspended_users: 0, today_auto: 7, today_asked: 3 } as const;
  test("the settings status in words", () => {
    expect(autoSummary({ mode: "off" })).toBeNull();
    const m = autoSummary(st)!;
    expect(m.mode).toBe("Requests the AI check rates harmless or take a look run without you. Critical ones always come to you.");
    expect(m.today).toBe("Last 24 hours: 7 ran automatically, 3 came to you.");
    expect(m.notes).toEqual([]);
    expect(m.canPause).toBe(true);
    // Observe: nothing runs; the counts are what would have happened.
    expect(autoSummary({ ...st, mode: "low" })!.mode).toBe("Requests the AI check rates harmless run without you. Everything else comes to you.");
    const o = autoSummary({ ...st, mode: "observe" })!;
    expect(o.mode).toBe("Observing only: nothing runs by itself yet. The counts show what would have run.");
    expect(o.today).toBe("In the last 24 hours, 7 would have run automatically and 3 would have come to you.");
    expect(o.canPause).toBe(false);
    // Suspensions only when there are some.
    const s = autoSummary({ ...st, suspended: 1, suspended_users: 2 })!;
    expect(s.notes).toEqual([
      "Automatic approval is off for 1 agent session after a critical request.",
      "Automatic approval is off for 2 users after several critical requests.",
      "It comes back with rootnod admin auto resume or when the approver restarts. For a user it also ends by itself within the hour.",
    ]);
    expect(autoSummary({ ...st, suspended: 3 })!.notes).toEqual([
      "Automatic approval is off for 3 agent sessions after critical requests.",
      "It comes back with rootnod admin auto resume or when the approver restarts.",
    ]);
    // Paused: resumed only at the root terminal.
    const p = autoSummary({ ...st, paused: true })!;
    expect(p.paused).toBe("Paused: every request comes to you. Resume at the root terminal with rootnod admin auto resume");
    expect(p.canPause).toBe(false);
  });
});
