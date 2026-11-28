import { expect, test } from "bun:test";
import { notificationFor } from "./sw-message";

test("a request push names the host and opens the request", () => {
  const n = notificationFor(JSON.stringify({ id: "0011223344556677", kind: "sudo", host: "box" }) + "   ");
  expect(n).toEqual({ title: "sudo request on box", body: "Tap to review it.", tag: "0011223344556677", url: "/#/r/0011223344556677", again: false });
});

test("the hub's reminder says it is still waiting, for the same request", () => {
  const n = notificationFor(JSON.stringify({ id: "0011223344556677", kind: "secret", host: "box", again: true }) + "  ");
  expect(n).toEqual({
    title: "Still waiting: secret request on box",
    body: "Tap to review it.",
    tag: "0011223344556677",
    url: "/#/r/0011223344556677",
    again: true,
  });
  // Only a literal true counts.
  expect(notificationFor(JSON.stringify({ id: "0011223344556677", kind: "sudo", host: "box", again: "yes" })).again).toBe(false);
});

test("anything malformed still shows a generic notification that opens the inbox", () => {
  for (const bad of [undefined, null, "", "{", "[]", JSON.stringify({ id: "../x", host: "h" }), JSON.stringify({ id: 5 })]) {
    expect(notificationFor(bad)).toEqual({ title: "rootnod", body: "Something is waiting for you.", tag: "rootnod", url: "/", again: false });
  }
});

test("host and kind are sanitized", () => {
  const n = notificationFor(JSON.stringify({ id: "0011223344556677", kind: "<b>", host: "a<script>b" + "x".repeat(100) }));
  expect(n.title.startsWith("approval request on ascriptbx")).toBe(true);
  expect(n.title.length).toBeLessThanOrEqual("approval request on ".length + 64);
});

test("the daily digest says the two counts and opens the automatic history", () => {
  const n = notificationFor(JSON.stringify({ kind: "digest", auto: 7, asked: 3 }) + "   ");
  expect(n).toEqual({ title: "rootnod: 7 ran automatically in the last 24 hours, 3 came to you", body: "Tap to see what ran.", tag: "digest", url: "/#/h/auto", again: false });
});

test("a digest with anything but two small counts is a generic notification", () => {
  const generic = { title: "rootnod", body: "Something is waiting for you.", tag: "rootnod", url: "/", again: false };
  for (const bad of [{ kind: "digest" }, { kind: "digest", auto: "7", asked: 3 }, { kind: "digest", auto: -1, asked: 3 }, { kind: "digest", auto: 1.5, asked: 3 }, { kind: "digest", auto: 1e9, asked: 3 }]) {
    expect(notificationFor(JSON.stringify(bad))).toEqual(generic);
  }
});

test("each notification is its own object", () => {
  const a = notificationFor("{");
  a.title = "changed";
  expect(notificationFor("{").title).toBe("rootnod");
});
