// Cross-checks the TypeScript challenge against the Rust golden vectors (crates/core/tests/golden.txt).
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { approvalChallenge, b64url, deviceApprovalMessage, enrollConfirmChallenge, fromB64url, fromHex, secretAdminChallenge, toHex, unlockChallenge } from "./challenge";

const golden = Object.fromEntries(
  readFileSync(new URL("../../crates/core/tests/golden.txt", import.meta.url), "utf8")
    .trim()
    .split("\n")
    .map((l) => l.split(" = ") as [string, string]),
);

test("approval challenges match the Rust golden vectors", async () => {
  const d = fromHex(golden["D"]!);
  expect(toHex(await approvalChallenge(d, { kind: "once" }))).toBe(golden["A(once)"]!);
  expect(toHex(await approvalChallenge(d, { kind: "grant_command", secs: 3600 }))).toBe(golden["A(command 3600)"]!);
  expect(toHex(await approvalChallenge(d, { kind: "grant_rule", secs: 900 }))).toBe(golden["A(rule 900)"]!);
  expect(toHex(await approvalChallenge(d, { kind: "grant_group", secs: 600 }))).toBe(golden["A(group 600)"]!);
});

test("the enrolment confirm challenge matches the Rust golden vector", async () => {
  const k = await enrollConfirmChallenge(new Uint8Array(32).fill(0x5a), new TextEncoder().encode("abc"));
  expect(toHex(k)).toBe(golden["K(5a..,abc)"]!);
});

test("vault change challenges match the Rust golden vectors", async () => {
  const n = new Uint8Array(32).fill(0x5a);
  const value = new TextEncoder().encode("abc");
  const name = "gh-token";
  expect(toHex(await secretAdminChallenge(n, { kind: "add", name, policy: "ask+grant:60", value }))).toBe(golden["S(add)"]!);
  expect(toHex(await secretAdminChallenge(n, { kind: "rotate", name, value }))).toBe(golden["S(rotate)"]!);
  expect(toHex(await secretAdminChallenge(n, { kind: "delete", name }))).toBe(golden["S(delete)"]!);
  expect(toHex(await secretAdminChallenge(n, { kind: "policy", name, policy: "allow" }))).toBe(golden["S(policy)"]!);
});

test("bad input is refused", async () => {
  expect(() => fromHex("abc")).toThrow();
  expect(() => fromHex("ZZ")).toThrow();
  await expect(approvalChallenge(new Uint8Array(31), { kind: "once" })).rejects.toThrow();
  await expect(approvalChallenge(new Uint8Array(32), { kind: "grant_rule", secs: -1 })).rejects.toThrow();
});

test("base64url round trip", () => {
  const b = Uint8Array.from({ length: 70 }, (_, i) => (i * 37) & 0xff);
  expect(fromB64url(b64url(b))).toEqual(b);
  expect(b64url(Uint8Array.of(0xfb, 0xff))).toBe("-_8");
});

test("the unlock challenge and the device approval message match the Rust golden vectors", async () => {
  const key = Uint8Array.from([4, ...Array.from({ length: 64 }, (_, i) => i + 1)]);
  expect(toHex(await unlockChallenge(new Uint8Array(32).fill(0x5a), key, 1800))).toBe(golden["U(5a..,key,1800)"]!);
  expect(toHex(deviceApprovalMessage(fromHex(golden["D"]!)))).toBe(golden["M(D)"]!);
});
