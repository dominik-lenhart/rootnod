import { expect, test } from "bun:test";
import { choiceOf, groupOf, hintChip, hintText, logLine, looseness, policyLabel, policyOf, secretHref, secretOfHash, validName, valueProblem } from "./secret-text";

test("names follow the vault's rule", () => {
  for (const n of ["github", "gh-token", "a.b_c", "0x", "a/b", "shop/crm-admin"]) expect(validName(n)).toBe(true);
  for (const n of ["", "GitHub", "-x", "a b", "/a", "a/", "a/b/c", "a/.b", "a+b", "x".repeat(65), `${"a".repeat(32)}/${"b".repeat(32)}`])
    expect(validName(n)).toBe(false);
  expect(groupOf("shop/crm-admin")).toBe("shop");
  expect(groupOf("github")).toBe("");
  expect(secretHref("shop/crm-admin")).toBe("#/s/shop%2Fcrm-admin");
  expect(secretOfHash(secretHref("shop/crm-admin"))).toBe("shop/crm-admin");
  expect(secretOfHash("#/s/github")).toBe("github");
  for (const h of ["#/s/", "#/s/A", "#/s/%E0%A4%A", "#/s/a%2Fb%2Fc", "#/x/github"]) expect(secretOfHash(h)).toBeUndefined();
});

test("policies round-trip through the form in canonical form", () => {
  expect(policyOf("grant", 60)).toBe("ask+grant:60");
  expect(policyOf("ask", 0)).toBe("ask");
  expect(() => policyOf("grant", 0)).toThrow();
  expect(() => policyOf("grant", 721)).toThrow();
  expect(() => policyOf("sometimes", 1)).toThrow();
  expect(choiceOf("ask+grant:240")).toEqual({ choice: "grant", minutes: 240 });
  expect(choiceOf("deny").choice).toBe("deny");
  expect(policyLabel("ask+grant:60")).toBe("Ask, an approval covers the session for 1 hour");
  expect(policyLabel("allow")).toBe("Release without asking");
});

test("a value with surrounding spaces or over 16 KiB is refused, never altered", () => {
  expect(valueProblem("tok")).toBeNull();
  expect(valueProblem("")).not.toBeNull();
  expect(valueProblem(" tok")).not.toBeNull();
  expect(valueProblem("tok ")).not.toBeNull();
  expect(valueProblem("x".repeat(16 * 1024 + 1))).not.toBeNull();
});

test("log entries in words", () => {
  const ran = logLine({ seq: 1, at: 0, kind: "requested", uid: 1000, env: "GH", command: "gh pr list", state: "ran", via: "approval" });
  expect(ran).toEqual({ title: "Released to uid 1000 as GH", detail: "gh pr list · approved with a passkey", tone: "ok" });
  expect(logLine({ seq: 2, at: 0, kind: "requested", uid: 1000, state: "denied", via: "expired" }).title).toBe("Not released to uid 1000");
  expect(logLine({ seq: 3, at: 0, kind: "policy", detail: "deny", via: "phone" })).toEqual({ title: "Policy: Never release", detail: "in the app", tone: "quiet" });
  expect(logLine({ seq: 4, at: 0, kind: "refused", uid: 7, detail: "policy deny" }).tone).toBe("danger");
});

test("hints are words, and only point at the root terminal for a looser policy (P7-05)", () => {
  const s = { name: "github", usage: { asked_7d: 14, rotate_by: "2027-01-31" } };
  expect(hintText("asked-often", s)).toBe("Asked 14 times in 7 days. Consider ask+grant: rootnod admin secret policy github ask+grant:60 at the root terminal.");
  expect(hintText("rotate-due", s)).toContain("rotate by 2027-01-31");
  expect(hintText("unused", s)).toContain("Unused for 30 days");
  expect(["unused", "asked-often", "rotate-due", "x"].map(hintChip)).toEqual(["unused 30 days", "asked often", "rotate now", "x"]);
  expect(logLine({ seq: 1, at: 1, kind: "policy", via: "terminal", detail: "rotate-by 2027-01-31" }).title).toBe("Rotate by 2027-01-31");
  expect(logLine({ seq: 1, at: 1, kind: "policy", via: "terminal", detail: "rotate-by off" }).title).toBe("Rotation date removed");
});

test("looseness orders policies as the approver does", () => {
  const order = ["deny", "ask", "ask+grant:5", "ask+grant:60", "ask+grant:720", "allow"];
  for (let i = 1; i < order.length; i++) expect(looseness(order[i]!)).toBeGreaterThan(looseness(order[i - 1]!));
  expect(() => looseness("sometimes")).toThrow();
});
