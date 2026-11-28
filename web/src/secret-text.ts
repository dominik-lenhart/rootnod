// Words for the vault panel (P3-03): policies and access-log entries. Pure, so it is unit-tested.

import type { SecretLogView } from "./api";

export const GRANT_MINUTES = [15, 60, 240, 720] as const;

/** The name rule of the vault (rootnod_vault::valid_name): `[group/]name`, at most 64 bytes. */
export function validName(name: string): boolean {
  return name.length <= 64 && /^[a-z0-9][a-z0-9._-]*(\/[a-z0-9][a-z0-9._-]*)?$/.test(name);
}

/** The group of a name (`shop` for `shop/crm-admin`), or "" for none. */
export function groupOf(name: string): string {
  const i = name.indexOf("/");
  return i < 0 ? "" : name.slice(0, i);
}

/** The hash route of a secret's page; `/` in the name is encoded. */
export function secretHref(name: string): string {
  return `#/s/${encodeURIComponent(name)}`;
}

/** The secret name in a hash route, or undefined. */
export function secretOfHash(hash: string): string | undefined {
  const m = /^#\/s\/(.+)$/.exec(hash);
  if (!m?.[1]) return undefined;
  let n: string;
  try {
    n = decodeURIComponent(m[1]);
  } catch {
    return undefined;
  }
  return validName(n) ? n : undefined;
}

export function minutes(m: number): string {
  if (m % 60 === 0) return m === 60 ? "1 hour" : `${m / 60} hours`;
  return `${m} min`;
}

/** A canonical policy in words. */
export function policyLabel(p: string): string {
  if (p === "ask") return "Ask every time";
  if (p === "allow") return "Release without asking";
  if (p === "deny") return "Never release";
  const m = /^ask\+grant:(\d+)$/.exec(p);
  if (m) return `Ask, an approval covers the session for ${minutes(Number(m[1]))}`;
  return p;
}

/** The canonical policy from the form's choice: ask, grant (with minutes), allow or deny. */
export function policyOf(choice: string, grantMinutes: number): string {
  if (choice === "grant") {
    if (!Number.isInteger(grantMinutes) || grantMinutes < 1 || grantMinutes > 720) throw new Error("grant minutes out of range");
    return `ask+grant:${grantMinutes}`;
  }
  if (choice === "ask" || choice === "allow" || choice === "deny") return choice;
  throw new Error("unknown policy");
}

/** How much a canonical policy releases without a fresh prompt (rootnod_approver::state::looseness). */
export function looseness(p: string): number {
  if (p === "deny") return 0;
  if (p === "ask") return 1;
  if (p === "allow") return Number.MAX_SAFE_INTEGER;
  const m = /^ask\+grant:(\d+)$/.exec(p);
  if (m) return 1 + Number(m[1]);
  throw new Error("unknown policy");
}

/** The approver refuses a looser policy from the phone; this is where that is done instead. */
export function loosenHint(name: string): string {
  return `From the phone a policy can only get stricter. To release with fewer prompts, run rootnod admin secret policy ${name} <policy> at the root terminal.`;
}

/** The form's choice for a canonical policy. */
export function choiceOf(p: string): { choice: string; minutes: number } {
  const m = /^ask\+grant:(\d+)$/.exec(p);
  return m ? { choice: "grant", minutes: Number(m[1]) } : { choice: p, minutes: 60 };
}

/** Why a typed value cannot be stored as it is, or null. */
export function valueProblem(v: string): string | null {
  if (v.length === 0) return "Enter the value.";
  if (v.trim() !== v) return "The value starts or ends with a space. Remove it, or set the value at the root terminal if it is meant.";
  if (new TextEncoder().encode(v).length > 16 * 1024) return "Longer than 16 KiB. Set it at the root terminal: rootnod admin secret set <name> < file";
  return null;
}

const VIA: Record<string, string> = {
  phone: "in the app",
  terminal: "at the root terminal",
  approval: "approved with a passkey",
  policy: "by policy",
  grant: "by a grant",
  hub: "denied in the app",
  expired: "nobody decided in time",
  abandoned: "the requester went away",
};

/** A hint from the approver (P7-05) in words. Hints never change a policy; loosening stays at the root terminal. */
export function hintText(h: string, s: { name: string; usage?: { asked_7d: number; rotate_by: string | null } }): string {
  switch (h) {
    case "unused":
      return "Unused for 30 days. Delete it if nothing needs it any more.";
    case "asked-often":
      return `Asked ${s.usage?.asked_7d ?? "many"} times in 7 days. Consider ask+grant: rootnod admin secret policy ${s.name} ask+grant:60 at the root terminal.`;
    case "rotate-due":
      return `Rotation due (rotate by ${s.usage?.rotate_by ?? "?"}). Rotate it at its provider, then store the new value.`;
    default:
      return h;
  }
}

/** A hint as a short chip label. */
export function hintChip(h: string): string {
  return h === "unused" ? "unused 30 days" : h === "asked-often" ? "asked often" : h === "rotate-due" ? "rotate now" : h;
}

/** One access-log entry in words. */
export function logLine(i: SecretLogView): { title: string; detail: string; tone: "ok" | "danger" | "quiet" } {
  const via = i.via ? (VIA[i.via] ?? i.via) : "";
  switch (i.kind) {
    case "requested": {
      const who = `uid ${i.uid ?? "?"}${i.env ? ` as ${i.env}` : ""}`;
      const what = i.command ? i.command : "printed with rootnod secret get";
      switch (i.state) {
        case "ran":
          return { title: `Released to ${who}`, detail: `${what} · ${via}`, tone: "ok" };
        case "approved":
          return { title: `Approved for ${who}`, detail: what, tone: "ok" };
        case "denied":
          return { title: `Not released to ${who}`, detail: `${what} · ${via || i.detail || "denied"}`, tone: "danger" };
        case "recovered":
          return { title: `Interrupted for ${who}`, detail: `${what} · the approver restarted`, tone: "quiet" };
        default:
          return { title: `Waiting: ${who}`, detail: what, tone: "quiet" };
      }
    }
    case "stored":
      return { title: "Value stored", detail: via, tone: "quiet" };
    case "deleted":
      return { title: "Deleted", detail: via, tone: "danger" };
    case "policy":
      if (i.detail?.startsWith("rotate-by ")) {
        const d = i.detail.slice("rotate-by ".length);
        return { title: d === "off" ? "Rotation date removed" : `Rotate by ${d}`, detail: via, tone: "quiet" };
      }
      return { title: `Policy: ${policyLabel(i.detail ?? "")}`, detail: via, tone: "quiet" };
    case "refused":
      return { title: `Refused for uid ${i.uid ?? "?"}`, detail: i.detail ?? "", tone: "danger" };
    case "failed":
      return { title: "A change failed", detail: i.detail ?? "", tone: "danger" };
  }
}
