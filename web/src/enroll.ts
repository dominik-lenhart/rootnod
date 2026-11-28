// Root's enrolment page (P2-05). Served by `rootnod admin enroll` itself (crates/cli, root, for the length of one
// enrolment), never by the hub, so a compromised hub cannot substitute the key or the fingerprint shown here. The
// token comes in the URL fragment, which never reaches a server log. Untrusted text only via textContent.

import { ApiError, type AssertionFields, type Credential } from "./api";
import { enrollConfirmChallenge, fromB64url } from "./challenge";
import { createCredential, getAssertion, type EnrollBegin, type Registration } from "./webauthn";
import { workspace } from "./brand";
import "./style.css";

const app = document.getElementById("app") as HTMLElement;

function el(tag: string, attrs: Record<string, string> = {}, ...children: (Node | string | null)[]): HTMLElement {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  for (const c of children) if (c) e.append(c);
  return e;
}

function page(title: string, text: string, ...rest: (Node | null)[]): void {
  app.replaceChildren(
    workspace("enrolment"),
    el("section", { class: "card signin", "data-state": title }, el("h1", {}, title), el("p", {}, text), ...rest),
  );
}

function action(label: string, run: () => Promise<void>): HTMLButtonElement {
  const b = el("button", { type: "button", class: "btn primary wide" }, label) as HTMLButtonElement;
  b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      await run();
    } catch (e) {
      failed(e);
    } finally {
      b.disabled = false;
    }
  });
  return b;
}

async function post<T>(path: string, body: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method: "POST",
      credentials: "omit",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "network error");
  }
  const data = (await res.json().catch(() => ({}))) as { error?: string };
  if (!res.ok) throw new ApiError(res.status, data.error ?? res.statusText);
  return data as T;
}

function failed(e: unknown): void {
  if (e instanceof DOMException) {
    return page("Enrolment cancelled", "No passkey was enrolled. Run rootnod admin enroll again for a new link.");
  }
  if (e instanceof ApiError && e.status === 0) {
    return page("Can't reach the server", "The enrolment link only works while rootnod admin enroll is running.");
  }
  const why = e instanceof Error ? e.message : String(e);
  page("Enrolment failed", `${why}. Run rootnod admin enroll again for a new link.`);
}

function start(token: string): void {
  page(
    "Set up this device",
    "This creates a passkey for rootnod on this device. Root confirms it on the server afterwards.",
    action("Create passkey", async () => {
      const begin = await post<EnrollBegin>("/api/begin", { token });
      const reg = await createCredential(begin);
      if (!begin.existing.length) return finish(begin.nonce, reg);
      vouch(begin.nonce, reg, begin.existing);
    }),
  );
}

/** A further passkey: one that is already enrolled confirms it, with its own tap (a user gesture for Safari). */
function vouch(nonce: string, reg: Registration, existing: Credential[]): void {
  page(
    "Confirm with an enrolled passkey",
    "A passkey for rootnod already exists. Use it (on this or another device) to confirm the new one.",
    action("Confirm", async () => {
      const challenge = await enrollConfirmChallenge(fromB64url(nonce), fromB64url(reg.attestation_object));
      await finish(nonce, reg, await getAssertion(challenge, existing));
    }),
  );
}

async function finish(nonce: string, reg: Registration, assertion?: AssertionFields): Promise<void> {
  const { fingerprint } = await post<{ fingerprint: string }>("/api/finish", { nonce, ...reg, assertion });
  page(
    "Compare the fingerprint",
    "The server terminal shows a fingerprint. If it is exactly this one, type its last four characters there:",
    el("p", { class: "fingerprint" }, fingerprint),
    el("p", { class: "hint" }, "Until root confirms, this passkey cannot sign in or approve. You can close this page then."),
  );
}

function load(): void {
  const token = /^#([0-9a-f]{32})$/.exec(location.hash)?.[1];
  // The token leaves the address bar and history as soon as the page has it.
  history.replaceState(null, "", location.pathname);
  if (token) start(token);
  else page("No enrolment link", "Open the link that rootnod admin enroll prints on the server.");
}

// A new link pasted into the same tab changes only the fragment, which does not reload the page.
window.addEventListener("hashchange", load);
load();
