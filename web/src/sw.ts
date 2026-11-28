// The service worker (P2-06): shows a notification for each push and opens the request on a tap. Built as a classic
// script (sw.js, no imports at run time), served by the hub at the root so its scope is the whole app.
import { notificationFor } from "./sw-message";

// Worker types by hand: the webworker lib cannot share a program with the DOM lib.
interface Extendable {
  waitUntil(p: Promise<unknown>): void;
}
interface PushEvt extends Extendable {
  data: { text(): string } | null;
}
interface ClickEvt extends Extendable {
  notification: Notification;
}
interface WindowClientLike {
  url: string;
  focus(): Promise<unknown>;
  navigate(url: string): Promise<unknown>;
}
interface SwScope {
  addEventListener(type: "install" | "activate", f: (e: Extendable) => void): void;
  addEventListener(type: "push", f: (e: PushEvt) => void): void;
  addEventListener(type: "notificationclick", f: (e: ClickEvt) => void): void;
  skipWaiting(): Promise<void>;
  registration: ServiceWorkerRegistration;
  clients: {
    claim(): Promise<void>;
    matchAll(o: { type: "window"; includeUncontrolled: boolean }): Promise<WindowClientLike[]>;
    openWindow(url: string): Promise<unknown>;
  };
}
declare const self: SwScope;

self.addEventListener("install", () => void self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  const n = notificationFor(e.data?.text());
  e.waitUntil(
    (async () => {
      // A reminder (P8-01): a notification with the same tag would only be replaced silently, so close the first one
      // and show a new one, which alerts (renotify where the browser knows it).
      if (n.again) for (const old of await self.registration.getNotifications({ tag: n.tag })) old.close();
      const opts: NotificationOptions & { renotify?: boolean } = { body: n.body, tag: n.tag, data: { url: n.url }, icon: "/icon.svg" };
      if (n.again) opts.renotify = true;
      await self.registration.showNotification(n.title, opts);
    })(),
  );
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const data = e.notification.data as { url?: unknown } | null;
  const url = typeof data?.url === "string" && data.url.startsWith("/") ? data.url : "/";
  e.waitUntil(
    (async () => {
      const open = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      const c = open[0];
      if (c) {
        await c.navigate(url);
        await c.focus();
      } else {
        await self.clients.openWindow(url);
      }
    })(),
  );
});
