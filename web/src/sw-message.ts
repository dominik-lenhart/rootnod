// What a push shows and where a tap leads (P2-06). Pure, so it is unit-tested; the service worker (sw.ts) only wires it
// up. The payload is {"id","kind","host"} from the hub (crates/hub/src/push.rs): never command text, which the push
// service and the lock screen would see. Anything malformed still shows a notification (iOS revokes the subscription
// of a worker that shows none), just a generic one that opens the inbox. A reminder (P8-01, the hub's second push for a
// request still pending after `remind_after_secs`) carries `"again":true` and replaces the first notification loudly.

export interface Shown {
  title: string;
  body: string;
  tag: string;
  url: string;
  /** The hub's reminder: the worker closes the first notification and alerts again. */
  again: boolean;
}

const GENERIC: Shown = { title: "rootnod", body: "Something is waiting for you.", tag: "rootnod", url: "/", again: false };

export function notificationFor(text: string | null | undefined): Shown {
  let p: { id?: unknown; kind?: unknown; host?: unknown; again?: unknown; auto?: unknown; asked?: unknown } = {};
  try {
    p = JSON.parse(text ?? "") as typeof p;
  } catch {
    // generic below
  }
  // The daily digest (ADR-0016): two counts, no request. It opens the history of what ran automatically.
  if (p.kind === "digest") {
    const count = (n: unknown): n is number => typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= 99999;
    if (!count(p.auto) || !count(p.asked)) return { ...GENERIC };
    return { title: `rootnod: ${p.auto} ran automatically in the last 24 hours, ${p.asked} came to you`, body: "Tap to see what ran.", tag: "digest", url: "/#/h/auto", again: false };
  }
  const id = typeof p.id === "string" && /^[0-9a-f]{16}$/.test(p.id) ? p.id : undefined;
  const host = typeof p.host === "string" ? p.host.replace(/[^\w.:-]/g, "").slice(0, 64) : "";
  const kind = p.kind === "sudo" || p.kind === "secret" ? p.kind : "approval";
  if (!id) return { ...GENERIC };
  const again = p.again === true;
  const what = host ? `${kind} request on ${host}` : `${kind} request`;
  return {
    title: again ? `Still waiting: ${what}` : what,
    body: "Tap to review it.",
    tag: id,
    url: `/#/r/${id}`,
    again,
  };
}
