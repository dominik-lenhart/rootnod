// The rootnod PWA (P2-04): sign in, see pending requests, approve with a request-bound passkey assertion, or deny.
// Plain DOM. Every request field is untrusted text and goes in through textContent, never innerHTML.
// Layout: Dove's Keyset shell (style.css): a rail on desktop. On phones it is laid out like a native app: a large title
// per tab, tabs at the bottom, and screens pushed from a list (a request, a secret) get a back bar on top; the request
// screen trades the tabs for its decision bar.

import { AUTO_RESUME_COMMAND, autoSummary, duration, grantText, groupGrant, isAuto, noteLine, outcome, outsideProject, preview, reasonLine, rowTitle, secretLines, title, usageText, waitText } from "./request-text";
import { commandFlags, commandSteps, type Flag } from "./command-steps";
import { ApiError, api, setCsrf, type AutoStatus, type ChangeJson, type Credential, type Explanation, type HistoryView, type Judgement, type RequestView, type SecretLogView, type SecretView } from "./api";
import { b64url, fromB64url, fromHex, secretAdminChallenge, type Scope, type SecretAdminOp } from "./challenge";
import { GRANT_MINUTES, choiceOf, groupOf, hintChip, hintText, logLine, loosenHint, looseness, minutes, policyLabel, policyOf, secretHref, secretOfHash, validName, valueProblem } from "./secret-text";
import { disablePush, enablePush, pushState, registerWorker, type PushState } from "./push";
import { getAssertion } from "./webauthn";
import * as unlock from "./unlock";
import { icon, workspace, type IconName } from "./brand";
import "./style.css";

const app = document.getElementById("app") as HTMLElement;
const POLL_MS = 3000;

type Child = Node | string | null | undefined | false;

function el(tag: string, attrs: Record<string, string> = {}, ...children: Child[]): HTMLElement {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  for (const c of children) if (c) e.append(c);
  return e;
}

/** `cls` is the Keyset variant: "primary", "secondary", "danger", "quiet", or "" (all get `.btn`). */
function button(label: string, cls: string, onClick: (b: HTMLButtonElement) => void | Promise<void>): HTMLButtonElement {
  const b = el("button", { type: "button", class: `btn ${cls}`.trim() }, label) as HTMLButtonElement;
  b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      await onClick(b);
    } finally {
      b.disabled = false;
    }
  });
  return b;
}

const now = () => Math.floor(Date.now() / 1000);

/** Bumped on every navigation and render: an answer that arrives after a newer one started is dropped, never shown. */
let generation = 0;
const fresh = () => ++generation;
const stale = (g: number) => g !== generation;

function left(expires: number): string {
  const s = Math.max(0, expires - now());
  return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s} s`;
}

// ---------- shell

type Nav = "requests" | "history" | "secrets" | "settings";

/** Signed in: pages go into the shell. Signed out (or not known yet): pages stand alone, without navigation. */
let signedIn = false;
let shell:
  | {
      root: HTMLElement;
      page: HTMLElement;
      links: [Nav, HTMLElement][];
      counts: HTMLElement[];
      bar: HTMLElement;
      back: HTMLAnchorElement;
      backLabel: HTMLElement;
      barTitle: HTMLElement;
    }
  | undefined;

const NAV: [Nav, string, string, IconName][] = [
  ["requests", "#/", "Requests", "requests"],
  ["history", "#/h", "History", "history"],
  ["secrets", "#/s", "Secrets", "secrets"],
  ["settings", "#/settings", "Settings", "settings"],
];

function signOutButton(): HTMLButtonElement {
  return button("Sign out", "danger wide", async () => {
    await unlock.signOut().catch(() => undefined);
    stop();
    signIn();
  });
}

/** Phones: the bar on top shows the screen's title once its large title has scrolled under it. */
function onScroll(): void {
  if (!shell) return;
  const h1 = shell.page.querySelector(".page-head h1");
  const under = h1 ? h1.getBoundingClientRect().bottom < shell.bar.getBoundingClientRect().bottom : window.scrollY > 4;
  shell.bar.classList.toggle("scrolled", under);
}
window.addEventListener("scroll", onScroll, { passive: true });

function mountShell(): NonNullable<typeof shell> {
  const links: [Nav, HTMLElement][] = [];
  const counts: HTMLElement[] = [];
  const navLinks = () =>
    NAV.map(([n, href, text, glyph]) => {
      const a = el("a", { href }, icon(glyph), el("span", {}, text));
      if (n === "requests") {
        const c = el("span", { class: "count", "aria-label": "waiting" });
        counts.push(c);
        a.append(c);
      }
      links.push([n, a]);
      return a;
    });
  const page = el("div", { class: "page", "aria-live": "polite" });
  const backLabel = el("span", {});
  const back = el("a", { class: "bar__back", href: "#/" }, icon("back"), backLabel) as HTMLAnchorElement;
  const barTitle = el("span", { class: "bar__title", "aria-hidden": "true" });
  const bar = el("header", { class: "shell__bar" }, back, barTitle);
  const root = el(
    "div",
    { class: "shell", "data-screen": "root" },
    el(
      "nav",
      { class: "shell__nav", "aria-label": "Main" },
      workspace("sudo approvals", "#/"),
      el("div", { class: "shell__links" }, ...navLinks()),
      el(
        "div",
        { class: "shell__foot" },
        el(
          "a",
          { class: "account", href: "#/settings", title: "Signed in with a passkey" },
          el("span", { class: "account__mark" }, icon("secrets")),
          el("span", { class: "account__text" }, el("span", { class: "account__name" }, "Owner"), el("span", { class: "account__sub" }, "Passkey")),
        ),
      ),
    ),
    bar,
    el("main", { id: "main", class: "shell__main" }, page),
    el("nav", { class: "shell__tabs", "aria-label": "Main" }, ...navLinks()),
  );
  app.replaceChildren(root);
  shell = { root, page, links, counts, bar, back, backLabel, barTitle };
  return shell;
}

/**
 * Puts a page up: in the shell with `nav` marked (null keeps the current mark), or alone when signed out. A page whose
 * heading has a crumb is a pushed screen (back bar on phones); one with an action bar hides the tabs for it.
 */
function show(nav: Nav | null, ...nodes: Child[]): void {
  const kids = nodes.filter((n): n is Node | string => !!n);
  if (!signedIn) {
    shell = undefined;
    app.replaceChildren(el("main", { id: "main", class: "bare-main", "aria-live": "polite" }, workspace("sudo approvals"), ...kids));
    return;
  }
  const s = shell ?? mountShell();
  if (nav !== null) for (const [n, a] of s.links) n === nav ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  s.page.replaceChildren(...kids);
  const crumb = s.page.querySelector(".page-head .crumb a");
  s.back.hidden = !crumb;
  if (crumb) {
    s.back.href = crumb.getAttribute("href") ?? "#/";
    s.backLabel.textContent = crumb.textContent;
    s.back.setAttribute("aria-label", `Back to ${crumb.textContent}`);
  }
  s.barTitle.textContent = s.page.querySelector(".page-head h1, .state h1")?.textContent ?? "";
  s.root.dataset["screen"] = crumb ? "pushed" : "root";
  s.root.toggleAttribute("data-decide", !!s.page.querySelector(".actionbar"));
  onScroll();
}

/** The waiting count: on the Requests tab, the app icon (where the browser has a badge) and the tab title. */
function setWaiting(n: number): void {
  for (const c of shell?.counts ?? []) c.textContent = n > 0 ? String(n) : "";
  document.title = n > 0 ? `(${n}) rootnod` : "rootnod";
  const nav = navigator as Navigator & { setAppBadge?: (n: number) => Promise<void>; clearAppBadge?: () => Promise<void> };
  void (n > 0 ? nav.setAppBadge?.(n) : nav.clearAppBadge?.())?.catch(() => undefined);
}

/** Notifications of requests that no longer wait (decided anywhere, expired) are taken off the lock screen. */
async function dropStaleNotifications(waiting: string[]): Promise<void> {
  const reg = await navigator.serviceWorker?.getRegistration().catch(() => undefined);
  const shown = await reg?.getNotifications().catch(() => []);
  for (const n of shown ?? []) if (/^[0-9a-f]{16}$/.test(n.tag) && !waiting.includes(n.tag)) n.close();
}

function head(h1: string | Node, opts: { crumb?: [string, string]; lede?: Child; meta?: Child[]; action?: Child } = {}): HTMLElement {
  const heading = el("h1", {}, h1);
  return el(
    "header",
    { class: opts.crumb ? "page-head sub" : "page-head" },
    opts.crumb && el("p", { class: "crumb" }, el("a", { href: opts.crumb[0] }, opts.crumb[1])),
    opts.action ? el("div", { class: "head-row" }, heading, opts.action) : heading,
    opts.meta && opts.meta.some(Boolean) && el("p", { class: "meta" }, ...opts.meta),
    opts.lede && el("p", { class: "lede" }, opts.lede),
  );
}

function block(heading: string | null, ...children: Child[]): HTMLElement {
  return el("section", { class: "block" }, heading && el("h2", {}, heading), ...children);
}

function chip(text: string, tone = ""): HTMLElement {
  return el("span", { class: `chip ${tone}`.trim() }, text);
}

const TONE = { ok: "done", danger: "bad", quiet: "" } as const;

// ---------- state pages

const STATE_TONE: Record<string, ["ok" | "bad" | "", IconName]> = {
  Approved: ["ok", "check"],
  Added: ["ok", "check"],
  Rotated: ["ok", "check"],
  "Policy saved": ["ok", "check"],
  Deleted: ["ok", "check"],
  Denied: ["bad", "cross"],
  "Not approved": ["bad", "cross"],
  "Not changed": ["bad", "cross"],
  "Sign-in failed": ["bad", "alert"],
  "Can't reach rootnod": ["bad", "alert"],
  "Something went wrong": ["bad", "alert"],
  Expired: ["", "clock"],
  "Already decided": ["", "check"],
};

function statePage(title: string, text: string, action?: HTMLElement): void {
  const [tone, glyph] = STATE_TONE[title] ?? ["", "alert"];
  show(
    null,
    el(
      "section",
      { class: `card state ${tone}`.trim(), "data-state": title },
      el("span", { class: "state__mark" }, icon(glyph)),
      el("h1", {}, title),
      el("p", {}, text),
      action,
    ),
  );
}

// ---------- toasts: the result of a decision or a change, shown over the page the owner goes on to

/** One live region for every toast, outside the app so a page change does not cut it off. */
const toasts = el("div", { class: "toasts", "aria-live": "polite" });
document.body.append(toasts);
let toastTimer: number | undefined;

/** A short note at the bottom (above the tabs on a phone); tapping it or the next toast removes it. */
function toast(title: string, text: string): void {
  const [tone, glyph] = STATE_TONE[title] ?? ["", "alert"];
  window.clearTimeout(toastTimer);
  const t = el(
    "div",
    { class: `toast ${tone}`.trim(), role: "status", "data-state": title },
    el("span", { class: "toast__mark" }, icon(glyph)),
    el("span", { class: "toast__text" }, el("strong", {}, `${title}.`), " ", text),
  );
  const close = () => {
    t.classList.add("leaving");
    window.setTimeout(() => t.remove(), 200);
  };
  t.addEventListener("click", close);
  toasts.replaceChildren(t);
  // Long enough to read: a second per 15 characters, at least 4 s.
  toastTimer = window.setTimeout(close, Math.max(4000, ((title.length + text.length) / 15) * 1000));
}

/**
 * Done with a request (decided here or elsewhere, or expired): back to the inbox, with the result as a toast. When the
 * inbox is right below in the history this goes back to it, so the browser's back does not reopen the request.
 */
function backToInbox(title: string, text: string): void {
  stop();
  toast(title, text);
  if (inboxBelow) window.history.back();
  else {
    window.history.replaceState(null, "", "#/");
    route();
  }
}

/** Set while the next request of the queue opens: its decision buttons wait a moment, so a double tap decides one. */
let queued = false;
/** How long a request opened from the queue ignores taps on Approve and Deny. */
const QUEUE_GUARD_MS = 800;

/**
 * Decided here: the next waiting request opens in place of this one (oldest first, as in the inbox), with the result
 * and how many are left as a toast. With none left, the inbox.
 */
async function nextOrInbox(decided: string, title: string, text: string): Promise<void> {
  stop();
  const g = fresh();
  const rest = await api
    .requests()
    .then((l) => l.requests.filter((x) => x.id !== decided))
    .catch(() => []);
  if (stale(g)) return;
  const next = rest[0];
  if (!next) return backToInbox(title, `${text} All done.`);
  toast(title, `${text} ${rest.length} more waiting.`);
  queued = true;
  replacing = true;
  window.history.replaceState(null, "", `#/r/${next.id}`);
  route();
}

function networkError(retry: () => void): void {
  statePage("Can't reach rootnod", "The hub or the approver is not answering. Nothing was approved.", button("Try again", "primary", retry));
}

function handle(e: unknown, retry: () => void): void {
  if (e instanceof ApiError && e.status === 401) return void signIn();
  if (e instanceof ApiError && (e.status === 0 || e.status === 502)) return networkError(retry);
  statePage("Something went wrong", e instanceof Error ? e.message : String(e), button("Back to inbox", "primary", () => go("")));
}

/** The passkey sheet was dismissed (or timed out): nothing to report. Any other browser error is shown. */
function cancelled(e: unknown): boolean {
  return e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError");
}

// ---------- sign-in

function signIn(): void {
  signedIn = false;
  show(
    null,
    el(
      "section",
      { class: "card signin" },
      el("h1", {}, "Sign in to rootnod"),
      el("p", {}, "Sign in with your passkey to see requests waiting for you."),
      button("Sign in with passkey", "primary wide", async () => {
        try {
          await unlock.signIn();
          signedIn = true;
          route();
        } catch (e) {
          if (e instanceof ApiError && e.status === 401) {
            statePage("Sign-in failed", "Use a passkey enrolled for this host.", button("Try again", "primary", signIn));
          } else if (cancelled(e)) {
            return; // the passkey sheet was cancelled
          } else handle(e, signIn);
        }
      }),
      el("p", { class: "hint" }, "New device? Run ", el("code", {}, "rootnod admin enroll"), " as root on the server and open the link it prints."),
    ),
  );
}

// ---------- inbox

let timer: number | undefined;

function stop(): void {
  if (timer !== undefined) clearInterval(timer);
  timer = undefined;
}

const TOO_LARGE = "Too large to show here";

/** The time left on a row, as on a clock: "1:45". */
function timeLeft(expires: number): HTMLElement {
  const s = Math.max(0, expires - now());
  return el(
    "span",
    { class: s < 30 ? "row-time left soon" : "row-time left", title: `${left(expires)} left` },
    icon("clock"),
    `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`,
  );
}

/** The most serious warning on a command, for its row, with how many more there are. */
function rowFlag(argv: string[]): HTMLElement | null {
  const steps = commandSteps(argv);
  const all = steps ? steps.flatMap((s) => s.flags) : commandFlags(argv);
  const flags = [...new Map(all.map((f) => [f.text, f])).values()].sort((a, b) => Number(b.tone === "danger") - Number(a.tone === "danger"));
  const top = flags[0];
  if (!top) return null;
  return el("span", { class: `flag ${top.tone}` }, top.text, flags.length > 1 ? ` +${flags.length - 1}` : "");
}

/**
 * A pending request in the inbox: what is asked in a few words, the command in two lines at most, the warnings and the
 * time left. The host and the user only when they are not the usual (the detail page has every fact).
 */
function summary(r: RequestView, showHost: boolean): HTMLElement {
  const href = `#/r/${r.id}`;
  if (r.too_large) {
    return el(
      "a",
      { href, class: "item row req", "data-id": r.id },
      el("span", { class: "row-top" }, el("span", { class: "row-title" }, TOO_LARGE), timeLeft(r.expires_at)),
      el("span", { class: "row-tags" }, el("span", { class: "chip bad badge" }, "review at the terminal"), chip(`code ${r.code}`, "plain")),
    );
  }
  const tags = [
    // Warnings only: a row never carries a "harmless" badge, so the owner opens the request and sees the command.
    r.explanation && r.explanation.risk !== "low" && el("span", { class: `risk ${r.explanation.risk}` }, VERDICT[r.explanation.risk]),
    r.root_equivalent && el("span", { class: "chip bad badge" }, "root-equivalent"),
    r.kind !== "secret" && rowFlag(r.argv),
    r.kind !== "secret" && r.target_user && r.target_user !== "root" && chip(`as ${r.target_user}`, "plain"),
    showHost && r.kind !== "secret" && chip(r.host, "plain"),
  ].filter((t): t is HTMLElement => !!t);
  return el(
    "a",
    { href, class: "item row req", "data-id": r.id },
    el("span", { class: "row-top" }, el("span", { class: "row-title" }, rowTitle(r)), timeLeft(r.expires_at)),
    el("code", { class: "cmd" }, preview(r)),
    tags.length > 0 && el("span", { class: "row-tags" }, ...tags),
  );
}

// ---------- history

/** The newest page is refreshed with the inbox; older pages stay as loaded. */
let history: HistoryView[] = [];
let older: HistoryView[] = [];
let moreHistory = false;
/** The history could not be loaded: the inbox still shows what is pending. */
let historyDown = false;
/** How many decided requests the inbox shows under the pending ones; the History tab has them all. */
const RECENT = 5;

/** A time today as the phone shows it (14:05). */
function clock(t: number): string {
  return new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function ago(t: number): string {
  const s = Math.max(0, now() - t);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(t * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

function historyItem(h: HistoryView): HTMLElement {
  const o = outcome(h);
  const r = h.request;
  return el(
    "a",
    { href: `#/h/${r.id}`, class: "item past row req", "data-id": r.id, "data-state": h.state },
    el(
      "span",
      { class: "row-top" },
      el("span", { class: "row-title" }, r.too_large ? TOO_LARGE : rowTitle(r)),
      el("span", { class: "row-time" }, ago(h.decided_at ?? r.created_at)),
    ),
    !r.too_large && el("code", { class: "cmd one" }, preview(r)),
    el("span", { class: `row-outcome outcome ${o.tone}` }, o.label),
    // An automatic approval: the outcome line is its mark; the AI check's verdict sits under it (ADR-0016).
    isAuto(h) && h.judgement?.risk && el("span", { class: "row-tags" }, el("span", { class: `risk ${h.judgement.risk}` }, VERDICT[h.judgement.risk])),
  );
}

const allHistory = () => [...history, ...older.filter((o) => !history.some((h) => h.seq <= o.seq))];

/** Decided requests: the inbox shows the newest few (`limit`), the History tab all of them with "Show older". */
function historySection(heading: string | null, rerender: () => Promise<unknown>, limit?: number, onlyAuto = false): HTMLElement {
  const all = onlyAuto ? allHistory().filter(isAuto) : allHistory();
  const shown = limit === undefined ? all : all.slice(0, limit);
  const cut = limit !== undefined && (all.length > limit || moreHistory);
  return el(
    "section",
    { class: "block history" },
    heading && el("div", { class: "block-head" }, el("h2", {}, heading), cut && el("a", { href: "#/h", class: "see-all" }, "See all")),
    historyDown && el("p", { class: "notice quiet" }, "The history can't be loaded right now."),
    shown.length
      ? el("nav", { class: "rows", "aria-label": "Decided requests" }, ...shown.map(historyItem))
      : el("p", { class: "empty" }, onlyAuto ? (moreHistory ? "Nothing automatic among the newest requests. Show older to look further back." : "Nothing has run automatically yet.") : "Nothing decided yet."),
    limit === undefined &&
      moreHistory &&
      el(
        "p",
        { class: "more" },
        button("Show older", "", async () => {
          const last = allHistory()[allHistory().length - 1];
          const page = await api.history(last?.seq);
          older = [...older, ...page.items];
          moreHistory = page.more;
          await rerender();
        }),
      ),
  );
}

async function historyPage(onlyAuto = false): Promise<void> {
  stop();
  const render = async (): Promise<void> => {
    const g = fresh();
    try {
      const h = await api.history();
      if (stale(g)) return;
      historyDown = false;
      history = h.items;
      if (!older.length) moreHistory = h.more;
    } catch (e) {
      if (stale(g)) return;
      return handle(e, () => void historyPage(onlyAuto));
    }
    show(
      "history",
      head("History", { lede: onlyAuto ? "Requests that ran without you, newest first." : "Decided requests, newest first." }),
      el(
        "nav",
        { class: "filters", "aria-label": "Filter" },
        el("a", { href: "#/h", class: `btn ${onlyAuto ? "quiet" : "secondary"}`, ...(onlyAuto ? {} : { "aria-current": "true" }) }, "All"),
        el("a", { href: "#/h/auto", class: `btn ${onlyAuto ? "secondary" : "quiet"}`, "data-filter": "auto", ...(onlyAuto ? { "aria-current": "true" } : {}) }, "Automatic"),
      ),
      historySection(null, render, undefined, onlyAuto),
    );
  };
  await render();
}

// ---------- notifications (P2-06)

let push: PushState | undefined;

function pushControl(rerender: () => Promise<unknown>): HTMLElement | null {
  const toggle = (label: string, cls: string, f: () => Promise<PushState>) =>
    button(label, cls, async () => {
      push = await f().catch(() => push);
      await rerender();
    });
  switch (push) {
    case "off":
      return el("div", { class: "push" }, el("span", { class: "hint" }, "Get a notification on this device when a request arrives."), toggle("Turn on notifications", "", enablePush));
    case "on":
      return el("div", { class: "push" }, el("span", { class: "hint" }, "Notifications are on."), toggle("Turn off", "quiet", disablePush));
    case "denied":
      return el("p", { class: "hint push" }, "Notifications are blocked for this app in the browser or system settings.");
    case "unsupported":
      return el("p", { class: "hint push" }, "For notifications on iPhone, add rootnod to the Home Screen and open it from there.");
    default:
      return el("p", { class: "hint push" }, "Notifications are not available in this browser.");
  }
}

async function inbox(): Promise<void> {
  stop();
  /** False when it failed (the error page is up) or a newer view took over. */
  const render = async (): Promise<boolean> => {
    const g = fresh();
    try {
      // A history that fails to load never hides what is pending.
      const [{ requests }, h] = await Promise.all([api.requests(), api.history().catch(() => null)]);
      if (stale(g)) return false;
      historyDown = h === null;
      if (h) {
        history = h.items;
        if (!older.length) moreHistory = h.more;
      }
      // One host is the usual case: its name on every row would be noise.
      const showHost = new Set(requests.filter((r) => r.kind !== "secret" && !r.too_large).map((r) => r.host)).size > 1;
      show(
        "requests",
        head("Requests", {
          lede: requests.length ? `${requests.length} waiting for your decision` : "Approvals for sudo and the vault arrive here.",
        }),
        requests.length
          ? el("section", { class: "block" }, el("nav", { class: "list rows", "aria-label": "Waiting" }, ...requests.map((r) => summary(r, showHost))))
          : el(
              "section",
              { class: "card state calm" },
              el("span", { class: "state__mark" }, icon("check")),
              el("p", { class: "empty" }, "Nothing is waiting for you."),
            ),
        // Nothing decided yet: no empty section under the requests (the History tab says so).
        (allHistory().length > 0 || historyDown) && historySection("Recently decided", render, RECENT),
      );
      setWaiting(requests.length);
      void dropStaleNotifications(requests.map((r) => r.id));
      return true;
    } catch (e) {
      if (stale(g)) return false;
      stop();
      handle(e, inbox);
      return false;
    }
  };
  // Poll only an inbox that is up: never behind an error page, which it would replace.
  if ((await render()) && (location.hash === "" || location.hash === "#/")) timer = window.setInterval(render, POLL_MS);
}

// ---------- settings: notifications on this device, the session

async function settings(): Promise<void> {
  stop();
  const g = fresh();
  if (push === undefined) {
    const p = await pushState().catch((): PushState => "unavailable");
    if (stale(g)) return;
    push = p;
  }
  const render = async (): Promise<void> => {
    if (stale(g)) return;
    const u = await unlock.current().catch(() => null);
    // Off, or an approver without it, or no answer: no section, never an error page.
    const auto = await api.auto().catch((): AutoStatus => ({ mode: "off" }));
    if (stale(g)) return;
    show(
      "settings",
      head("Settings"),
      el("section", { class: "block", "data-section": "notifications" }, el("h2", {}, "Notifications"), pushControl(render)),
      autoSection(auto, render),
      el(
        "section",
        { class: "block", "data-section": "account" },
        el("h2", {}, "This device"),
        el("p", { class: "hint", "data-unlock": u ? "on" : "off" }, u ? `Unlocked until ${clock(u.until)}: "Approve once" needs only a tap. Grants and vault changes still ask for the passkey.` : "Signed in with a passkey. Approving asks for the passkey; when unlocking is on, the first approval unlocks this phone for a while."),
        el(
          "div",
          { class: "button-row" },
          u &&
            button("Lock now", "wide", async () => {
              await unlock.lock().catch(() => undefined);
              await render();
            }),
          signOutButton(),
        ),
      ),
      el("p", { class: "footnote" }, "Another phone? Run ", el("code", {}, "rootnod admin enroll"), " as root on the server and open the link it prints there."),
    );
  };
  await render();
}

/** `rootnod admin auto resume` in a sentence as code. */
function withCommand(text: string): Child[] {
  const at = text.indexOf(AUTO_RESUME_COMMAND);
  if (at < 0) return [text];
  return [text.slice(0, at), el("code", {}, AUTO_RESUME_COMMAND), text.slice(at + AUTO_RESUME_COMMAND.length)];
}

/** Settings: automatic approval's mode, today's counts and the pause (ADR-0016). Pausing only tightens, so it needs a
 * confirmation but no passkey; resuming is at root's terminal. `null` when it is off. */
function autoSection(st: AutoStatus, rerender: () => Promise<void>): HTMLElement | null {
  const t = autoSummary(st);
  if (!t) return null;
  const confirm = el("div", { class: "confirm", hidden: "" });
  confirm.append(
    el("p", { class: "notice danger" }, "Every request will come to you until it is resumed at the root terminal."),
    el(
      "div",
      { class: "button-row" },
      button("Pause now", "danger", async () => {
        try {
          await api.autoPause();
        } catch (e) {
          return void handle(e, () => void settings());
        }
        await rerender();
      }),
      button("Cancel", "quiet", () => {
        confirm.hidden = true;
        start.hidden = false;
      }),
    ),
  );
  const start = button("Pause automatic approval", "wide", (b) => {
    b.hidden = true;
    confirm.hidden = false;
  });
  return el(
    "section",
    { class: "block", "data-section": "auto" },
    el("h2", {}, "Automatic approval"),
    el("p", { class: "hint", "data-auto": "mode" }, t.mode),
    el("p", { class: "hint", "data-auto": "today" }, t.today),
    ...t.notes.map((n) => el("p", { class: "hint", "data-auto": "note" }, ...withCommand(n))),
    t.paused && el("p", { class: "notice quiet", "data-auto": "paused" }, ...withCommand(t.paused)),
    t.canPause && el("div", { class: "confirm" }, start, confirm),
  );
}

// ---------- detail

function fact(label: string, value: Child): HTMLElement {
  return el("div", {}, el("dt", {}, label), el("dd", {}, value));
}

/** What releasing a secret means, above the command. */
function secretNotice(r: RequestView): HTMLElement[] {
  if (r.kind !== "secret") return [];
  if (r.env === null) {
    return [el("p", { class: "notice danger" }, "The agent receives the value itself (rootnod secret get): it can print, store or send it on.")];
  }
  const several = (r.secret ?? "").includes(", ");
  return [
    el(
      "p",
      { class: "notice" },
      several
        ? "The values are meant for this command (each as listed below) and stay out of the agent's transcript. The agent's own process receives them first."
        : `The value is meant for this command, ${secretLines(r, now())[0]?.how ?? `as ${r.env}`}, and stays out of the agent's transcript. The agent's own process receives it first.`,
    ),
  ];
}

/** Who asks, as far as the approver could tell (P7-06): the session label is the agent's own, so it is unverified. */
function secretFacts(r: RequestView): HTMLElement[] {
  if (r.kind !== "secret") return [];
  const l = r.labels;
  const wait = waitText(r);
  return [
    l?.session ? fact("session", el("span", {}, l.session, el("span", { class: "hint" }, " (unverified, from the agent's environment)"))) : null,
    wait !== null ? fact("waits", wait) : null,
  ].filter((x): x is HTMLElement => x !== null);
}

/** One line per secret of the request (a batch has several, P7-02): which secret, how it reaches the command (a
 * variable or a file, P7-03), what it is for and how often it was used. Names and variables come from the signed
 * request; the rest are the approver's labels. */
function secretsBlock(r: RequestView): HTMLElement | null {
  const lines = secretLines(r, now());
  if (lines.length === 0) return null;
  return el(
    "section",
    { class: "block", "data-section": "secrets" },
    el("h2", {}, lines.length === 1 ? "Secret" : `${lines.length} secrets, one approval`),
    el(
      "div",
      { class: "rows" },
      ...lines.map((s) =>
        el(
          "div",
          { class: "item row secret-line", "data-secret": s.name },
          el(
            "span",
            { class: "row-main" },
            el("code", { class: "cmd" }, s.name),
            el("span", { class: "detail" }, s.how),
            s.description && el("span", { class: "detail" }, s.description),
            s.use && el("span", { class: "detail hint" }, s.use),
          ),
        ),
      ),
    ),
  );
}

/**
 * The exact command, as the approver shows it: every argument in its own box, exactly as given (quoted and escaped by
 * the approver), so a space inside one argument cannot pass as two. Lines break between arguments; inside one only when
 * it is longer than the line.
 */
function argvBlock(argv: string[]): HTMLElement {
  const pre = el("pre", { class: "argv" });
  argv.forEach((a, i) => {
    if (i > 0) pre.append(" ");
    pre.append(el("span", { class: "arg" }, a));
  });
  return pre;
}

/** The exact command with the warnings for a single command (a script has its steps right under it). */
function commandBlock(argv: string[], flags: Flag[]): HTMLElement | null {
  if (argv.length === 0 && flags.length === 0) return null;
  return el("section", { class: "block command" }, el("h2", {}, "Exact command"), argv.length > 0 && argvBlock(argv), flagChips(flags));
}

async function detail(id: string): Promise<void> {
  stop();
  const g = fresh();
  let r: RequestView | undefined;
  let creds: Credential[];
  try {
    const [list, c] = await Promise.all([api.requests(), api.credentials()]);
    if (stale(g)) return;
    r = list.requests.find((x) => x.id === id);
    creds = c.credentials;
    setWaiting(list.requests.length);
  } catch (e) {
    if (stale(g)) return;
    return handle(e, () => void detail(id));
  }
  if (!r) return gone();
  const req = r;
  const countdown = el("span", { class: "left" }, left(req.expires_at));
  const tick = () => {
    countdown.textContent = left(req.expires_at);
    countdown.classList.toggle("soon", req.expires_at - now() < 30);
  };
  tick();
  timer = window.setInterval(() => {
    tick();
    if (req.expires_at <= now()) {
      stop();
      void nextOrInbox(req.id, "Expired", "Nobody decided in time. The command did not run.");
    }
  }, 1000);

  const approve = (scope: Scope) => async () => {
    try {
      await unlock.approve(req.id, fromHex(req.d), scope, creds);
      void nextOrInbox(req.id, "Approved", req.kind === "secret" ? "The secret is released to the requester now." : "The command runs now.");
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        if (req.expires_at <= now()) return void nextOrInbox(req.id, "Expired", "This request timed out. The command did not run.");
        return void nextOrInbox(req.id, "Not approved", e.message);
      }
      if (cancelled(e)) return; // the passkey sheet was cancelled
      handle(e, () => void detail(id));
    }
  };

  const grants: HTMLElement[] = [];
  if (req.max_command_grant_secs && !req.too_large) {
    // A secret's grant length is the owner's own policy setting; a sudo command grant is capped at an hour here.
    const secs = req.kind === "secret" ? req.max_command_grant_secs : Math.min(req.max_command_grant_secs, 3600);
    const what = grantText(`command:${secs}`, req);
    grants.push(button(req.kind === "secret" ? `Approve, and release ${what}` : `Approve, and allow ${what}`, "secondary", approve({ kind: "grant_command", secs })));
  }
  const group = groupGrant(req);
  if (group) {
    grants.push(button(group.label, "secondary", approve({ kind: "grant_group", secs: group.secs })));
    grants.push(el("p", { class: "hint" }, group.covers));
  }
  if (req.max_rule_grant_secs && !req.too_large) {
    const secs = Math.min(req.max_rule_grant_secs, 900);
    grants.push(button(`Approve, and allow rule "${req.rule}" for ${duration(secs)}`, "secondary", approve({ kind: "grant_rule", secs })));
  }
  const deny = button("Deny", "danger", async () => {
    try {
      await api.deny(req.id);
      void nextOrInbox(req.id, "Denied", req.kind === "secret" ? "The secret was not released." : "The command will not run.");
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) return gone();
      handle(e, () => void detail(id));
    }
  });
  // Sticky at the bottom of the screen (above the tabs on a phone): the decision is always one tap away.
  const actionbar = el(
    "div",
    { class: "actionbar actions" },
    el("p", { class: "status" }, "Expires in ", countdown),
    deny,
    !req.too_large && button("Approve once", "primary", approve({ kind: "once" })),
  );
  if (queued) {
    // Opened from the queue right after a decision: a second tap of that decision must not land here.
    queued = false;
    const buttons = [...actionbar.querySelectorAll("button"), ...grants] as HTMLButtonElement[];
    for (const b of buttons) b.disabled = true;
    actionbar.classList.add("arming");
    window.setTimeout(() => {
      if (stale(g)) return;
      for (const b of buttons) b.disabled = false;
      actionbar.classList.remove("arming");
    }, QUEUE_GUARD_MS);
  }
  const code = el("span", { class: "code", title: "Also shown by rootnod admin pending" }, req.code);

  if (req.too_large) {
    return show(
      "requests",
      head(TOO_LARGE, { crumb: ["#/", "Requests"], meta: [code] }),
      el(
        "p",
        { class: "notice danger" },
        `This request is too large to review on the phone, so it can only be denied here. To approve it, read it in full with rootnod admin pending at the root terminal (code ${req.code}).`,
      ),
      block(null, el("dl", { class: "facts" }, fact("rule", req.rule))),
      actionbar,
    );
  }
  const steps = commandSteps(req.argv);
  // What is signed comes first: the exact command (and a script's steps), then the reading aids and the facts.
  show(
    "requests",
    // The title says what happens (as the inbox row does); who runs it where is right under it.
    head(rowTitle(req), { crumb: ["#/", "Requests"], meta: [code, chip(req.kind === "secret" ? "vault" : `${req.target_user || "root"} on ${req.host}`, "plain")] }),
    req.root_equivalent && el("p", { class: "notice danger" }, "Root-equivalent: approving this gives full control of the host."),
    outsideProject(req) !== null && el("p", { class: "notice danger" }, outsideProject(req)),
    ...secretNotice(req),
    req.auto_reason && el("p", { class: "notice quiet", "data-auto-reason": "" }, noteLine(req.auto_reason, req.auto_observe === true)),
    explainBox(req, g),
    secretsBlock(req),
    commandBlock(req.argv, steps === null ? commandFlags(req.argv) : []),
    steps && stepsBlock(steps),
    block(
      "Details",
      el(
        "dl",
        { class: "facts" },
        ...secretFacts(req),
        req.kind !== "secret" && fact("as user", req.target_user || "root"),
        fact("requested by", `uid ${req.uid}`),
        fact(
          "in",
          el(
            "span",
            {},
            el("code", {}, req.cwd),
            req.kind === "secret" && req.labels?.repo
              ? el("span", { class: "hint" }, ` (repository ${req.labels.repo}, unverified: a .git above it)`)
              : null,
          ),
        ),
        fact("via", el("span", { class: "hint" }, req.ancestry.length ? req.ancestry.join(" ‹ ") : "unknown", " (unverified)")),
        fact("rule", req.rule),
      ),
    ),
    grants.length > 0 && block("Approve for longer", el("div", { class: "grants" }, ...grants)),
    actionbar,
  );
}

// ---------- reading aids (ADR-0013): neither decides anything; the exact command stays on the page

function flagChips(flags: Flag[]): HTMLElement | null {
  if (flags.length === 0) return null;
  return el("p", { class: "flags" }, ...flags.map((f) => el("span", { class: `flag ${f.tone}` }, f.text)));
}

/** A shell-script request as numbered steps with warnings. */
function stepsBlock(steps: NonNullable<ReturnType<typeof commandSteps>>): HTMLElement {
  const flagged = steps.filter((s) => s.flags.length > 0).length;
  return el(
    "section",
    { class: "block steps" },
    el("h2", {}, `Shell script, ${steps.length} ${steps.length === 1 ? "step" : "steps"}`, flagged ? `, ${flagged} flagged` : ""),
    el(
      "ol",
      {},
      ...steps.map((s) =>
        el(
          "li",
          { class: s.comment ? "comment" : s.flags.some((f) => f.tone === "danger") ? "danger" : "" },
          el("span", { class: "line" }, el("code", {}, s.text), s.join && s.join !== "\n" && el("span", { class: "join", title: "joins the next step" }, s.join)),
          flagChips(s.flags),
        ),
      ),
    ),
    el("p", { class: "hint" }, "Split on this phone from the exact command above. A script can hide what it does; the exact command is what you approve."),
  );
}

/** The model's verdict in the owner's terms, marked as the model's: the requester wrote what it read. */
export const VERDICT: Record<Explanation["risk"], string> = { low: "AI: looks harmless", medium: "AI: take a look", high: "AI: critical, check or deny" };

/**
 * The explainer's verdict, usually ready when the page opens (the hub asks as the request arrives); gone when
 * explanations are off. The verdict, one line on what the command does, and the red flags, if any.
 */
function verdictContent(x: Explanation): Node[] {
  return [
    el("h2", {}, el("span", { class: `risk ${x.risk}` }, VERDICT[x.risk] ?? x.risk), el("span", { class: "explain__by" }, "AI check")),
    // Model output: text only, the same as everything else on this page.
    el("p", { class: "explain__summary" }, x.summary),
    ...(x.concerns.length > 0 ? [el("ul", { class: "explain__flags" }, ...x.concerns.map((c) => el("li", {}, c)))] : []),
    ...(x.files && x.files.length > 0
      ? [el("p", { class: "hint explain__files" }, "Read ", ...x.files.flatMap((f, i) => [i > 0 ? ", " : "", el("code", {}, f)]), " as they were when the request came in.")]
      : []),
    el("p", { class: "hint explain__note" }, "A model's hint from the command and files the requester wrote. Not a check."),
  ];
}

function explainBox(req: RequestView, g: number): HTMLElement {
  const waiting = () => el("p", { class: "hint" }, "AI check running…");
  const box = el("section", { class: "block explain", "aria-live": "polite" }, waiting());
  const show1 = (x: Explanation) => box.replaceChildren(...verdictContent(x));
  if (req.explanation) {
    show1(req.explanation);
    return box;
  }
  const load = async () => {
    try {
      const { explanation: x } = await api.explain(req.id);
      if (stale(g)) return;
      show1(x);
    } catch (e) {
      if (stale(g)) return;
      if (e instanceof ApiError && (e.status === 404 || e.status === 422 || e.status === 401)) return box.remove();
      const again = button("Try again", "quiet small", () => {
        box.replaceChildren(waiting());
        return load();
      });
      box.replaceChildren(el("p", { class: "hint" }, "No AI check right now. ", again));
    }
  };
  void load();
  return box;
}

/** A decided request's judgement: the same box as on the card, and why it was not automatic, if it was not. */
function pastVerdict(h: HistoryView): Child[] {
  const j: Judgement | undefined = h.judgement;
  if (!j) return [];
  const reason = reasonLine(j.reason, j.observe === true);
  const risk = j.risk && j.summary ? j.risk : null;
  return [
    reason && el("p", { class: "notice quiet", "data-auto-reason": "" }, reason),
    risk && el("section", { class: "block explain" }, ...verdictContent({ risk, summary: j.summary ?? "", concerns: j.concerns, files: j.files })),
  ];
}

async function past(id: string): Promise<void> {
  stop();
  const g = fresh();
  let h = [...history, ...older].find((x) => x.request.id === id);
  if (!h) {
    try {
      h = (await api.history()).items.find((x) => x.request.id === id);
    } catch (e) {
      if (!stale(g)) handle(e, () => void past(id));
      return;
    }
    if (stale(g)) return;
  }
  if (!h) return statePage("Not in the history", "Only the most recent requests are kept here.", button("Back to inbox", "primary", () => go("")));
  const r = h.request;
  const o = outcome(h);
  const result = el("span", { class: `chip ${TONE[o.tone]}`.trim(), "data-outcome": h.state }, o.label);
  if (r.too_large) {
    return show(
      "history",
      head(TOO_LARGE, { crumb: ["#/h", "History"], meta: [result] }),
      el("p", { class: "notice quiet" }, "The approver's journal on the server has it in full."),
      block(
        null,
        el("dl", { class: "facts" }, fact("rule", `${r.rule} (${h.verdict})`), h.decided_at !== null && fact("decided", new Date(h.decided_at * 1000).toLocaleString())),
      ),
    );
  }
  show(
    "history",
    head(rowTitle(r), { crumb: ["#/h", "History"], meta: [result] }),
    r.root_equivalent && el("p", { class: "notice danger" }, "Root-equivalent command."),
    ...pastVerdict(h),
    r.argv.length > 0 && el("section", { class: "block command" }, el("h2", {}, "Exact command"), argvBlock(r.argv)),
    block(
      "Details",
      el(
        "dl",
        { class: "facts" },
        ...secretFacts(r),
        r.kind !== "secret" && fact("as user", r.target_user || "root"),
        fact("requested by", `uid ${r.uid}`),
        fact("in", el("code", {}, r.cwd)),
        // An automatic approval was journaled by the approver itself: nothing unverified about who decided.
        isAuto(h)
          ? fact("via", el("span", { class: "hint" }, "the AI check"))
          : fact("via", el("span", { class: "hint" }, r.ancestry.length ? r.ancestry.join(" ‹ ") : "unknown", " (unverified)")),
        fact("rule", `${r.rule} (${h.verdict})`),
        fact("requested", new Date(r.created_at * 1000).toLocaleString()),
        h.decided_at !== null && fact("decided", new Date(h.decided_at * 1000).toLocaleString()),
        h.scope !== null && h.scope !== "once" && fact("granted", grantText(h.scope, r)),
        h.reason !== null && fact("reason", h.reason),
      ),
    ),
  );
}

function gone(): void {
  backToInbox("Already decided", "Approved, denied or withdrawn elsewhere, or it expired.");
}

// ---------- vault panel (P3-03)
//
// Names, policies and the access log; never a value (the approver sends none). Every change is signed on its own:
// the phone computes the step-up challenge from the change the owner made (kind, name, policy, SHA-256 of a new value)
// over the approver's single-use nonce, and the approver verifies it. A typed value leaves the page only in that one
// request, and the field is cleared right after.

/** One vault change: step-up nonce, passkey over exactly this change, send. Throws ApiError or DOMException. */
async function stepUp(op: SecretAdminOp): Promise<void> {
  const begin = await api.stepUpBegin();
  const challenge = await secretAdminChallenge(fromB64url(begin.nonce), op);
  const assertion = await getAssertion(challenge, begin.credentials);
  let change: ChangeJson;
  switch (op.kind) {
    case "add":
      change = { kind: "add", name: op.name, policy: op.policy, value: b64url(op.value) };
      break;
    case "rotate":
      change = { kind: "rotate", name: op.name, value: b64url(op.value) };
      break;
    case "delete":
      change = { kind: "delete", name: op.name };
      break;
    case "policy":
      change = { kind: "policy", name: op.name, policy: op.policy };
      break;
  }
  await api.secretChange(begin.nonce, change, assertion);
}

/** Runs a change; on success shows `done`. A cancelled passkey sheet changes nothing and stays on the page. */
async function change(op: SecretAdminOp, done: () => void, retry: () => void, fields: HTMLInputElement[] = []): Promise<void> {
  try {
    await stepUp(op);
    for (const f of fields) f.value = "";
    done();
  } catch (e) {
    if (e instanceof DOMException) return;
    for (const f of fields) f.value = "";
    if (e instanceof ApiError && e.status === 409) {
      return statePage("Not changed", e.message, button("Back", "primary", retry));
    }
    handle(e, retry);
  }
}

/** A policy choice no looser than `limit`: the approver refuses a looser one from the phone (ADR-0012, Admin panel). */
function policyPicker(current: string, limit: string, label = true): { node: HTMLElement; value: () => string } {
  const c = choiceOf(current);
  const max = looseness(limit);
  const choice = el("select", { name: "policy", "aria-label": "Policy" }) as HTMLSelectElement;
  const mins = el("select", { name: "minutes", "aria-label": "Grant length" }) as HTMLSelectElement;
  const lengths = [...new Set<number>([...GRANT_MINUTES, c.minutes])].filter((m) => 1 + m <= max).sort((a, b) => a - b);
  for (const [v, label] of [
    ["deny", "Never release"],
    ["ask", "Ask every time"],
    ["grant", "Ask, an approval covers the session for a while"],
    ["allow", "Release without asking (still logged)"],
  ] as const) {
    const ok = v === "grant" ? lengths.length > 0 : looseness(v) <= max;
    if (ok) choice.append(el("option", { value: v }, label));
  }
  choice.value = c.choice;
  for (const m of lengths) mins.append(el("option", { value: String(m) }, minutes(m)));
  mins.value = String(c.minutes);
  const sync = () => (mins.hidden = choice.value !== "grant");
  choice.addEventListener("change", sync);
  sync();
  return { node: el("div", { class: "field" }, label && el("span", {}, "Policy"), el("div", { class: "picker" }, choice, mins)), value: () => policyOf(choice.value, Number(mins.value)) };
}

function valueField(label: string): HTMLInputElement {
  return el("input", {
    type: "password",
    name: "value",
    autocomplete: "off",
    autocapitalize: "off",
    spellcheck: "false",
    "aria-label": label,
    placeholder: label,
  }) as HTMLInputElement;
}

function labelled(text: string, input: HTMLElement): HTMLElement {
  return el("label", { class: "field" }, el("span", {}, text), input);
}

function problem(text: string): HTMLElement {
  return el("p", { class: "notice danger", role: "alert" }, text);
}

/** The vault's policies as chips: releasing without asking is the one to notice. */
function policyChip(p: string): HTMLElement {
  return chip(policyLabel(p), p === "allow" ? "wait" : p === "deny" ? "" : "go");
}

async function secrets(): Promise<void> {
  stop();
  const g = fresh();
  let list: { vault: boolean; secrets: SecretView[] };
  try {
    list = await api.secrets();
  } catch (e) {
    if (stale(g)) return;
    return handle(e, () => void secrets());
  }
  if (stale(g)) return;
  if (!list.vault) {
    return show(
      "secrets",
      head("Secrets"),
      el("section", { class: "card state calm" }, el("p", { class: "empty" }, "The vault is off on this host. rootnod admin vault status at the root terminal says why.")),
    );
  }
  const add = el("a", { href: "#/add", class: "btn primary" }, icon("plus"), el("span", {}, "Add secret"));
  show(
    "secrets",
    head("Secrets", { action: add, lede: "Values are never shown here. Agents use a secret with rootnod run --secret ENV=name -- <command>." }),
    ...(list.secrets.length
      ? groupsOf(list.secrets).map(([group, items]) =>
          el(
            "section",
            { class: "block", "data-group": group },
            el("h2", {}, group || "No group"),
            el(
              "nav",
              { class: "list rows", "aria-label": group ? `Secrets of ${group}` : "Secrets without a group" },
              ...items.map((x) =>
                el(
                  "a",
                  { href: secretHref(x.name), class: "item row", "data-name": x.name },
                  el(
                    "span",
                    { class: "row-main" },
                    el("code", { class: "cmd" }, group ? x.name.slice(group.length + 1) : x.name),
                    el("span", { class: "detail" }, [x.description, usageText(x.usage, now()) || `changed ${ago(x.updated_at)}`].filter(Boolean).join(" · ")),
                  ),
                  el(
                    "span",
                    { class: "row-meta" },
                    policyChip(x.policy),
                    ...(x.helper ? [chip("helper", "wait")] : []),
                    ...(x.hints ?? []).map((h) => chip(hintChip(h), "plain")),
                  ),
                ),
              ),
            ),
          ),
        )
      : [el("section", { class: "card state calm" }, el("p", { class: "empty" }, "No secrets yet."))]),
  );
}

/** Secrets by group, groups sorted, the ungrouped last. */
function groupsOf(all: SecretView[]): [string, SecretView[]][] {
  const by = new Map<string, SecretView[]>();
  for (const x of all) {
    const g = x.group ?? groupOf(x.name);
    by.set(g, [...(by.get(g) ?? []), x]);
  }
  return [...by.entries()].sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b)));
}

function addSecret(): void {
  stop();
  fresh();
  const name = el("input", { type: "text", name: "name", autocomplete: "off", autocapitalize: "off", spellcheck: "false", "aria-label": "Name", placeholder: "e.g. github-token" }) as HTMLInputElement;
  const value = valueField("Value");
  const policy = policyPicker("ask", "ask");
  const msg = el("div", {});
  show(
    "secrets",
    head("Add a secret", {
      crumb: ["#/s", "Secrets"],
      lede: "The passkey confirms exactly this name, policy and value. A new secret starts at ask or never; release with fewer prompts is set at the root terminal (rootnod admin secret policy <name> <policy>).",
    }),
    el(
      "section",
      { class: "block" },
      el(
        "div",
        { class: "form" },
        labelled("Name", name),
        labelled("Value", value),
        policy.node,
        msg,
        button("Add with passkey", "primary", async () => {
          const n = name.value;
          const why = !validName(n) ? "A name is 1 to 64 of a-z, 0-9, dot, dash and underscore, starting with a letter or digit." : valueProblem(value.value);
          if (why) return void msg.replaceChildren(problem(why));
          msg.replaceChildren();
          const v = new TextEncoder().encode(value.value);
          await change(
            { kind: "add", name: n, policy: policy.value(), value: v },
            () => {
              toast("Added", `${n} is in the vault. Agents use it with rootnod run --secret ENV=${n} -- <command>.`);
              window.history.replaceState(null, "", "#/s");
              go(secretHref(n));
            },
            () => go("#/add"),
            [value],
          );
        }),
      ),
    ),
  );
}

/** Older log pages loaded for the secret named `logOlderOf`. */
let logOlder: SecretLogView[] = [];
let logOlderOf = "";

async function secretPage(name: string): Promise<void> {
  stop();
  const g = fresh();
  let x: SecretView | undefined;
  let log: { items: SecretLogView[]; more: boolean };
  try {
    const [list, l] = await Promise.all([api.secrets(), api.secretLog(name)]);
    x = list.secrets.find((s) => s.name === name);
    log = l;
  } catch (e) {
    if (stale(g)) return;
    return handle(e, () => void secretPage(name));
  }
  if (stale(g)) return;
  if (!x) {
    return statePage("Not in the vault", `There is no secret called ${name}.`, button("Back to secrets", "primary", () => go("#/s")));
  }
  const s = x;
  const here = () => go(secretHref(name));
  const policy = policyPicker(s.policy, s.policy, false);
  const value = valueField("New value");
  const msg = el("div", {});
  const entries = [...log.items, ...logOlder.filter((o) => !log.items.some((i) => i.seq <= o.seq))];
  let more = log.more;
  const logList = el("nav", { class: "rows", "aria-label": "Access log" });
  const drawLog = () =>
    logList.replaceChildren(
      ...entries.map((i) => {
        const t = logLine(i);
        return el(
          "div",
          { class: "item past row", "data-kind": i.kind },
          el("span", { class: "row-main" }, el("span", { class: "cmd" }, t.title), t.detail && el("span", { class: `detail outcome ${t.tone}` }, t.detail)),
          el("span", { class: "row-meta" }, ago(i.at)),
        );
      }),
    );
  drawLog();
  const olderButton =
    more &&
    el(
      "p",
      { class: "more" },
      button("Show older", "", async (b) => {
        const page = await api.secretLog(name, entries[entries.length - 1]?.seq);
        logOlder = [...logOlder, ...page.items];
        entries.push(...page.items);
        more = page.more;
        drawLog();
        if (!more) b.remove();
      }),
    );
  const confirmDelete = el("div", { class: "confirm", hidden: "" });
  confirmDelete.append(
    el("p", { class: "notice danger" }, `Delete ${name} for good? Commands that use it stop getting it. This cannot be undone.`),
    button(`Delete ${name} with passkey`, "danger", () =>
      change(
        { kind: "delete", name },
        () => {
          toast("Deleted", `${name} is no longer in the vault.`);
          window.history.replaceState(null, "", "#/s");
          route();
        },
        here,
      ),
    ),
  );
  const startDelete = button("Delete…", "danger", (b) => {
    b.hidden = true;
    confirmDelete.hidden = false;
  });
  show(
    "secrets",
    head(el("code", {}, name), {
      crumb: ["#/s", "Secrets"],
      lede: s.description || undefined,
      meta: [policyChip(s.policy), ...(s.helper ? [chip("helper", "wait")] : []), el("span", {}, `changed ${ago(s.updated_at)}`), el("span", {}, `added ${ago(s.created_at)}`)],
    }),
    s.usage &&
      el(
        "section",
        { class: "block", "data-section": "usage" },
        el("h2", {}, "Use"),
        el(
          "dl",
          { class: "facts" },
          fact("released", usageText(s.usage, now())),
          fact("asked", `${s.usage.asked_7d} approvals in 7 days`),
          s.usage.first_seen !== null && fact("first seen", ago(s.usage.first_seen)),
          fact("rotate by", s.usage.rotate_by ?? el("span", { class: "hint" }, `not set (rootnod admin secret rotate-by ${name} <YYYY-MM-DD> at the root terminal)`)),
        ),
        ...(s.hints ?? []).map((h) => el("p", { class: "notice", "data-hint": h }, hintText(h, s))),
      ),
    el(
      "section",
      { class: "block", "data-section": "policy" },
      el("h2", {}, "Policy"),
      el(
        "div",
        { class: "form" },
        policy.node,
        el("p", { class: "hint" }, loosenHint(name)),
        button("Save policy with passkey", "secondary", async () => {
          const p = policy.value();
          if (p === s.policy) return void msg.replaceChildren(problem("That is the current policy."));
          await change(
            { kind: "policy", name, policy: p },
            () => {
              toast("Policy saved", `${name}: ${policyLabel(p)}.`);
              here();
            },
            here,
          );
        }),
      ),
    ),
    el(
      "section",
      { class: "block", "data-section": "rotate" },
      el("h2", {}, "Rotate"),
      el(
        "div",
        { class: "form" },
        labelled("New value", value),
        msg,
        button("Rotate with passkey", "secondary", async () => {
          const why = valueProblem(value.value);
          if (why) return void msg.replaceChildren(problem(why));
          msg.replaceChildren();
          const v = new TextEncoder().encode(value.value);
          await change(
            { kind: "rotate", name, value: v },
            () => {
              toast("Rotated", `${name} has its new value. The policy stays as it was.`);
              here();
            },
            here,
            [value],
          );
        }),
      ),
    ),
    el("section", { class: "block history" }, el("h2", {}, "Access log"), entries.length ? logList : el("p", { class: "empty" }, "Nothing logged yet."), olderButton),
    el(
      "section",
      { class: "block", "data-section": "delete" },
      el("h2", {}, "Delete"),
      el("div", { class: "confirm" }, el("p", { class: "hint" }, "Removes the secret and its value from the vault."), startDelete),
      confirmDelete,
    ),
  );
}

// ---------- routing

function go(hash: string): void {
  if (location.hash === hash || (hash === "" && location.hash === "")) route();
  else location.hash = hash;
}

/** The route shown last, and whether the history entry below the current one is the inbox (a request opened from it). */
let currentRoute: string | null = null;
let inboxBelow = false;
/** The next request of the queue replaces the current history entry: what is below it stays as it was. */
let replacing = false;

function route(): void {
  if (!replacing) inboxBelow = currentRoute === "#/" || currentRoute === "";
  replacing = false;
  currentRoute = location.hash;
  window.scrollTo(0, 0);
  const m = /^#\/r\/([0-9a-f]{16})$/.exec(location.hash);
  const p = /^#\/h\/([0-9a-f]{16})$/.exec(location.hash);
  const secName = secretOfHash(location.hash);
  if (secName !== logOlderOf) {
    logOlder = [];
    logOlderOf = secName ?? "";
  }
  if (m?.[1]) void detail(m[1]);
  else if (p?.[1]) void past(p[1]);
  else if (location.hash === "#/h") void historyPage();
  else if (location.hash === "#/h/auto") void historyPage(true);
  else if (location.hash === "#/s") void secrets();
  else if (location.hash === "#/settings") void settings();
  else if (location.hash === "#/add") addSecret();
  else if (secName) void secretPage(secName);
  else void inbox();
}

window.addEventListener("hashchange", route);
registerWorker();

api
  .session()
  .then((s) => {
    setCsrf(s.csrf);
    signedIn = true;
    route();
  })
  .catch((e) => (e instanceof ApiError && e.status === 401 ? signIn() : handle(e, () => location.reload())));
