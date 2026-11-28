// Turning notifications on and off on this device (P2-06). Push is a convenience: the inbox works without it, and a
// push can never approve anything. iOS only offers push to the app added to the Home Screen.
import { ApiError, api } from "./api";

export type PushState = "unsupported" | "unavailable" | "denied" | "off" | "on";

const supported = () => "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

/** Registers the service worker; harmless where push is unsupported. */
export function registerWorker(): void {
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => undefined);
}

/** The active worker, or an error after 10 s (a worker that failed to install never becomes ready). */
async function registration(): Promise<ServiceWorkerRegistration> {
  registerWorker();
  let timeout: number | undefined;
  const failed = new Promise<never>((_, reject) => {
    timeout = window.setTimeout(() => reject(new Error("the service worker did not start")), 10_000);
  });
  try {
    return await Promise.race([navigator.serviceWorker.ready, failed]);
  } finally {
    window.clearTimeout(timeout);
  }
}

let resynced = false;

export async function pushState(): Promise<PushState> {
  if (!supported()) return "unsupported";
  if (Notification.permission === "denied") return "denied";
  try {
    await api.pushKey();
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return "unavailable";
    throw e;
  }
  const sub = await (await registration()).pushManager.getSubscription();
  if (!sub || Notification.permission !== "granted") return "off";
  // Once per page load the hub learns the subscription again, so a hub that lost it heals itself.
  if (!resynced) {
    resynced = true;
    await api.pushSubscribe(sub.toJSON()).catch(() => undefined);
  }
  return "on";
}

/** Needs a user gesture (Safari). A subscription made with another hub key is replaced. */
export async function enablePush(): Promise<PushState> {
  if ((await Notification.requestPermission()) !== "granted") return "denied";
  const { key } = await api.pushKey();
  const reg = await registration();
  await (await reg.pushManager.getSubscription())?.unsubscribe();
  const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
  await api.pushSubscribe(sub.toJSON());
  return "on";
}

export async function disablePush(): Promise<PushState> {
  const sub = await (await registration()).pushManager.getSubscription();
  if (sub) {
    await api.pushUnsubscribe(sub.endpoint).catch(() => undefined);
    await sub.unsubscribe();
  }
  return "off";
}
