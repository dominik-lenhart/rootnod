// The hub API (crates/hub/src/app.rs). Same origin only; the CSRF token from sign-in goes on every POST.

import type { Scope } from "./challenge";

export interface RequestView {
  id: string;
  code: string;
  d: string;
  host: string;
  created_at: number;
  expires_at: number;
  uid: number;
  kind: string;
  target_user: string;
  argv: string[];
  cwd: string;
  ancestry: string[];
  rule: string;
  max_command_grant_secs: number | null;
  max_rule_grant_secs: number | null;
  /** The longest group grant (P8-05), only with `labels.group` to show; absent from an older hub. */
  max_group_grant_secs?: number | null;
  root_equivalent: boolean;
  /** A secret request (P3-02): the secret, and the variable it goes into (null: `secret get`, printed to the agent). */
  secret: string | null;
  env: string | null;
  /** What a grant on a secret would cover: the agent process, `comm (pid N)`. */
  session: string | null;
  /** Too large to show on the phone: only id, code, d, expiry and rule are set. Deny only; review at the terminal. */
  too_large: boolean;
  /** The AI check, when the hub already has it (it asks as the request arrives). */
  explanation?: Explanation;
  /** A secret request's labels (P7-06), not part of what is signed; null or absent from an older hub. */
  labels?: Labels | null;
  /** Why this request was not automatic, in the approver's fixed words (ADR-0016); absent when it was never a candidate. */
  auto_reason?: string;
  /** The judgement was made in `observe`: `auto_reason` is why it would have come to the owner anyway. */
  auto_observe?: boolean;
}

/** A secret's recent use as the approver counts it (P7-05). Times are Unix seconds. */
export interface Usage {
  first_seen: number | null;
  last_release: number | null;
  releases_7d: number;
  /** Owner approvals in the last 7 days. */
  asked_7d: number;
  /** The owner's date to rotate it by (YYYY-MM-DD), set at the root terminal. */
  rotate_by: string | null;
}

/** One secret of a request: how it reaches the command, what it is for, its recent use. */
export interface UseView {
  name: string;
  env: string | null;
  /** env: the value in the variable; file/dir: in a private file, its (directory's) path in the variable; print:
   * printed to the agent (secret get); helper: to a program reading a pipe. */
  delivery: "env" | "file" | "dir" | "print" | "helper";
  file: string | null;
  description: string;
  usage: Usage;
}

/** What a group grant would cover (P8-05): the group and its ask+grant secrets, as the approver fixed them. */
export interface GroupView {
  name: string;
  secrets: string[];
}

/** Labels of a secret request (P7-06). `session` comes from the agent's environment or terminal: unverified. */
export interface Labels {
  group?: GroupView | null;
  session: string | null;
  repo: string | null;
  wait_secs: number | null;
  uses: UseView[];
}

/** A model's plain-language hint about a pending request (crates/hub/src/explain.rs, ADR-0013). Never a decision. */
export interface Explanation {
  risk: "low" | "medium" | "high";
  summary: string;
  concerns: string[];
  /** Files the explainer's read tool returned to the model, as they were then (absent from older hubs). */
  files?: string[];
}

/** What the approver's judge made of a request and why it needed the owner (crates/hub/src/view.rs JudgementView).
 * The summary and concerns are model output: text only. */
export interface Judgement {
  risk?: Explanation["risk"] | null;
  summary?: string | null;
  concerns: string[];
  files: string[];
  unread: { path: string; why: string }[];
  /** A code of the approver's fixed list (`critical`, `budget`, ...). */
  reason?: string | null;
  /** Judged in `observe`: nothing ran by itself; the reason is why it would have come to the owner anyway. */
  observe?: boolean;
}

/** Automatic approval as the approver reports it; `mode` alone ("off") from an approver without it. */
export interface AutoStatus {
  mode: "off" | "observe" | "low" | "medium";
  paused?: boolean;
  suspended?: number;
  suspended_users?: number;
  today_auto?: number;
  today_asked?: number;
}

/** A decided request (crates/hub/src/view.rs HistoryView). */
export interface HistoryView {
  seq: number;
  state: "approved" | "ran" | "denied" | "recovered";
  via: string | null;
  scope: string | null;
  reason: string | null;
  verdict: string;
  decided_at: number | null;
  /** The judge's verdict, for an automatic approval or a request that came to the phone (ADR-0016). */
  judgement?: Judgement;
  request: RequestView;
}

export interface Credential {
  id: string;
  alg: number;
}

export interface AssertionFields {
  credential_id: string;
  client_data_json: string;
  authenticator_data: string;
  signature: string;
}

/** An HTTP error with the hub's status, so the UI can tell "sign in", "gone" and "network" apart. */
export interface SecretView {
  /** The part of the name before `/` (the project), or "". */
  group: string;
  name: string;
  policy: string;
  /** What the secret is for, set at the root terminal; may be "". */
  description: string;
  /** Marked at the root terminal as a helper secret: with policy allow, `rootnod helper` hands it to a program
   * (git, an MCP client) without a tap. Absent from an older approver. */
  helper?: boolean;
  created_at: number;
  updated_at: number;
  /** Recent use (P7-05); absent from an older approver. */
  usage?: Usage;
  /** "unused", "asked-often", "rotate-due": hints, never a policy change. */
  hints?: string[];
}

/** One entry of a secret's access log. Never a value. */
export interface SecretLogView {
  seq: number;
  at: number;
  kind: "requested" | "stored" | "deleted" | "policy" | "refused" | "failed";
  id?: string;
  uid?: number;
  env?: string;
  command?: string;
  state?: "pending" | "approved" | "ran" | "denied" | "recovered";
  via?: string;
  detail?: string;
}

/** A vault change as sent to the approver: the value base64url, the policy canonical. */
export type ChangeJson =
  | { kind: "add"; name: string; policy: string; value: string }
  | { kind: "rotate"; name: string; value: string }
  | { kind: "delete"; name: string }
  | { kind: "policy"; name: string; policy: string };

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

let csrf = "";

export function setCsrf(token: string): void {
  csrf = token;
}

async function call<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: method === "POST" ? { "content-type": "application/json", "x-csrf-token": csrf } : {},
      body: method === "POST" ? JSON.stringify(body ?? {}) : undefined,
    });
  } catch {
    throw new ApiError(0, "network error");
  }
  const data = (await res.json().catch(() => ({}))) as { error?: string };
  if (!res.ok) throw new ApiError(res.status, data.error ?? res.statusText);
  return data as T;
}

export const api = {
  session: () => call<{ csrf: string; expires_at: number }>("GET", "/api/session"),
  loginBegin: () =>
    call<{ nonce: string; challenge: string; credentials: Credential[]; unlock_secs: number }>("POST", "/api/login/begin"),
  /** With `key`, the assertion is over the unlock challenge and the sign-in also unlocks that device key (ADR-0014). */
  loginFinish: (nonce: string, assertion: AssertionFields, key?: string) =>
    call<{ csrf: string; expires_at: number; unlocked_until: number | null }>("POST", "/api/login/finish", key ? { nonce, assertion, key } : { nonce, assertion }),
  logout: (key?: string) => call<unknown>("POST", "/api/logout", key ? { key } : {}),
  lock: (key: string) => call<unknown>("POST", "/api/lock", { key }),
  approveDevice: (id: string, key: string, signature: string) =>
    call<unknown>("POST", `/api/requests/${encodeURIComponent(id)}/approve`, { device: { key, signature } }),
  requests: () => call<{ requests: RequestView[] }>("GET", "/api/requests"),
  history: (before?: number) =>
    call<{ items: HistoryView[]; more: boolean }>("GET", before === undefined ? "/api/history" : `/api/history?before=${before}`),
  credentials: () => call<{ credentials: Credential[] }>("GET", "/api/credentials"),
  approve: (id: string, scope: Scope, assertion: AssertionFields) =>
    call<unknown>("POST", `/api/requests/${encodeURIComponent(id)}/approve`, { scope, assertion }),
  deny: (id: string) => call<unknown>("POST", `/api/requests/${encodeURIComponent(id)}/deny`),
  auto: () => call<AutoStatus>("GET", "/api/auto"),
  /** Pauses automatic approval for everyone. Resuming is at root's terminal only. */
  autoPause: () => call<unknown>("POST", "/api/auto/pause"),
  explain: (id: string) => call<{ explanation: Explanation }>("POST", `/api/requests/${encodeURIComponent(id)}/explain`),
  secrets: () => call<{ vault: boolean; secrets: SecretView[] }>("GET", "/api/secrets"),
  secretLog: (name: string, before?: number) =>
    call<{ items: SecretLogView[]; more: boolean }>(
      "GET",
      `/api/secrets/${encodeURIComponent(name)}/log${before === undefined ? "" : `?before=${before}`}`,
    ),
  stepUpBegin: () => call<{ nonce: string; credentials: Credential[] }>("POST", "/api/step-up/begin"),
  secretChange: (nonce: string, change: ChangeJson, assertion: AssertionFields) =>
    call<unknown>("POST", "/api/secrets/change", { nonce, change, assertion }),
  pushKey: () => call<{ key: string }>("GET", "/api/push"),
  pushSubscribe: (sub: PushSubscriptionJSON) => call<unknown>("POST", "/api/push/subscribe", sub),
  pushUnsubscribe: (endpoint: string) => call<unknown>("POST", "/api/push/unsubscribe", { endpoint }),
};
