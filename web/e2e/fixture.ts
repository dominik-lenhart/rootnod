// The rig fixture for the PWA browser tests: the real approver and hub (crates/hub/examples/pwa_rig.rs), a virtual
// passkey per page, and the rig's control API.
import { spawn, type ChildProcess } from "node:child_process";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { expect, test as base, type Page } from "@playwright/test";

export interface Rig {
  hub: string;
  hub_direct: string;
  enroll: string;
  push: { endpoint: string; p256dh: string; auth: string };
  control: string;
  credential_id_std: string;
  private_key: string;
}

const RIG = fileURLToPath(new URL("../../target/debug/examples/pwa_rig", import.meta.url));

// One phone across the whole worker: the approver rejects a sign count that does not increase (clone check), so each
// test's fresh virtual authenticator resumes at the count the previous one reached.
let signCount = 0;
/** The owner's passkey's sign count now, and a bump for a test that used it on a device of its own (enrolment). */
export const ownerSignCount = () => signCount;
export const bumpOwnerSignCount = () => void (signCount += 1);

export const test = base.extend<{ page: Page }, { rig: Rig; rigAuto: string }>({
  // Automatic approval (ADR-0016) of the rig: off, observe, low or medium. A worker option, so a spec that sets it
  // gets a worker (and a rig) of its own and the previous one is gone first.
  rigAuto: ["off", { option: true, scope: "worker" }],
  rig: [
    async ({ rigAuto }, use) => {
      const child: ChildProcess = spawn(RIG, [], { stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, RIG_AUTO: rigAuto } });
      const line = await new Promise<string>((resolve, reject) => {
        createInterface({ input: child.stdout! }).once("line", resolve);
        child.once("exit", (c) => reject(new Error(`rig exited with ${c}`)));
      });
      await use(JSON.parse(line) as Rig);
      child.kill();
    },
    { scope: "worker" },
  ],
  page: async ({ browser, rig }, use) => {
    const context = await browser.newContext({
      baseURL: rig.hub,
    });
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    await cdp.send("WebAuthn.addCredential", {
      authenticatorId,
      credential: {
        credentialId: rig.credential_id_std,
        isResidentCredential: false,
        rpId: "localhost",
        privateKey: rig.private_key,
        signCount,
      },
    });
    const violations: string[] = [];
    page.on("console", (m) => {
      if (m.type() === "error" && /Content Security Policy|Refused to/i.test(m.text())) violations.push(m.text());
    });
    await use(page);
    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    signCount = Math.max(signCount, ...credentials.filter((c) => c.credentialId === rig.credential_id_std).map((c) => c.signCount));
    expect(violations, "CSP violations").toEqual([]);
    await context.close();
  },
});

export async function ctl(rig: Rig, path: string, body?: unknown): Promise<Record<string, string>> {
  const res = await fetch(rig.control + path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return (await res.json()) as Record<string, string>;
}

export const ask = async (rig: Rig, cmd: string) => (await ctl(rig, "/ask", { cmd }))["id"]!;
export const result = async (rig: Rig, id: string) => (await ctl(rig, `/result/${id}`))["state"];

export async function signIn(page: Page) {
  await page.goto("/");
  await page.getByRole("button", { name: "Sign in with passkey" }).click();
  await expect(page.getByRole("heading", { name: "Requests" })).toBeVisible();
}

export { expect };
