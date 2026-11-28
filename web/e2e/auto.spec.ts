// ADR-0016: automatic approval on the phone. The rig runs the approver with it on (medium) and a judge these tests set
// (POST /judge). A file of its own: the rig option is per worker, so this file gets a rig of its own and the one of the
// other specs is gone before it starts. Every test starts from a clean state (root's terminal resumes a pause and the
// suspension a critical request leaves) and looks only at its own requests, so each passes alone and in any order.
// Set M9_SHOTS_DIR to a directory to also save screenshots of the screens there.
import type { Page } from "@playwright/test";
import { ask, ctl, expect, result, signIn, test, type Rig } from "./fixture";

test.use({ rigAuto: "medium" });

const SHOTS = process.env["M9_SHOTS_DIR"];
const shot = async (page: Page, name: string, fullPage = true) => {
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage });
};

/** What root's terminal does between the tests: end a pause and the suspension a critical request leaves. */
const resume = (rig: Rig) => ctl(rig, "/auto_resume", {});
const autoCount = async (rig: Rig) => Number((await ctl(rig, "/auto_status"))["today_auto"]);

test("a low request runs and shows in history as automatic", async ({ page, rig }) => {
  await resume(rig);
  const before = await autoCount(rig);
  await ctl(rig, "/judge", { risk: "low", summary: "Restarts a service. <b>not bold</b> <img src=x onerror=alert(1)>" });
  const r = await ctl(rig, "/ask", { cmd: "sudo systemctl restart low-runs" });
  expect(r["allowed"]).toBe("auto");
  expect(r["id"]).toBeUndefined();
  // A second request that comes to the phone, to tell the filter apart.
  await ctl(rig, "/judge", { risk: "high", summary: "Rig: critical." });
  const id = await ask(rig, "sudo systemctl restart came-to-me");
  await ctl(rig, "/deny/" + id, {});
  await signIn(page);
  await page.getByRole("link", { name: "History" }).click();
  const row = page.locator("a.past", { hasText: "restart low-runs" });
  await expect(row).toContainText("Ran automatically");
  await expect(row.locator(".risk.low")).toContainText("AI: looks harmless");
  await expect(page.locator("a.past", { hasText: "restart came-to-me" })).toBeVisible();
  await shot(page, "history-auto", false);
  // The filter shows the automatic one and not the one that came to the phone.
  await page.getByRole("link", { name: "Automatic", exact: true }).click();
  await expect(page).toHaveURL(/#\/h\/auto$/);
  await expect(page.locator("a.past", { hasText: "restart low-runs" })).toBeVisible();
  await expect(page.locator("a.past", { hasText: "restart came-to-me" })).toHaveCount(0);
  // The detail: the verdict in the same box as on a card, as text only; who decided is the AI check.
  await row.click();
  const box = page.locator("section.explain");
  await expect(box).toContainText("AI: looks harmless");
  await expect(box.locator(".explain__summary")).toHaveText("Restarts a service. <b>not bold</b> <img src=x onerror=alert(1)>");
  await expect(box.locator("b, img")).toHaveCount(0);
  await expect(page.locator("[data-outcome]")).toHaveText("Ran automatically");
  await expect(page.locator(".facts div", { hasText: "via" })).toContainText("the AI check");
  await expect(page.locator(".facts div", { hasText: "via" })).not.toContainText("unverified");
  await shot(page, "detail-auto");
  // Settings counts it: one more than before.
  await page.getByRole("link", { name: "Settings" }).click();
  await expect(page.locator('[data-section="auto"] [data-auto="today"]')).toContainText(`Last 24 hours: ${before + 1} ran automatically`);
});

test("a high request arrives as a card with its verdict", async ({ page, rig }) => {
  await resume(rig);
  await ctl(rig, "/judge", { risk: "high", summary: "Runs a script that was not read.", concerns: ["Keeps running after this command"], files: ["/srv/app/deploy.sh"] });
  const id = await ask(rig, "sudo systemctl restart payments");
  expect(id).toBeTruthy();
  await signIn(page);
  const item = page.locator(`[data-id="${id}"]`);
  await expect(item).toContainText("AI: critical, check or deny");
  await item.click();
  await expect(page.locator("[data-auto-reason]")).toHaveText("Not automatic: rated critical");
  const box = page.locator("section.explain");
  await expect(box).toContainText("Runs a script that was not read.");
  await expect(box.locator(".explain__flags li")).toHaveText(["Keeps running after this command"]);
  await expect(box.locator(".explain__files code")).toHaveText("/srv/app/deploy.sh");
  // The reason sits above the verdict.
  const [reasonY, boxY] = await Promise.all([page.locator("[data-auto-reason]").boundingBox(), box.boundingBox()]);
  expect(reasonY!.y).toBeLessThan(boxY!.y);
  await shot(page, "card-high");
  await page.getByRole("button", { name: "Deny" }).click();
  await expect.poll(() => result(rig, id)).toContain("deny");
});

test("a check that is not available says why the card came", async ({ page, rig }) => {
  await resume(rig);
  await ctl(rig, "/judge", { fail: true });
  const id = await ask(rig, "sudo systemctl restart billing");
  await signIn(page);
  await page.locator(`[data-id="${id}"]`).click();
  await expect(page.locator("[data-auto-reason]")).toHaveText("Not automatic: the check is not available right now");
  await page.getByRole("button", { name: "Deny" }).click();
  await expect.poll(() => result(rig, id)).toContain("deny");
});

test("pausing in settings sends the next request to the phone", async ({ page, rig }) => {
  await resume(rig);
  await ctl(rig, "/judge", { risk: "low", summary: "Restarts a service." });
  await signIn(page);
  await page.getByRole("link", { name: "Settings" }).click();
  const section = page.locator('[data-section="auto"]');
  await expect(section).toContainText("Requests the AI check rates harmless or take a look run without you. Critical ones always come to you.");
  await shot(page, "settings-auto");
  // A confirm step first: cancelling changes nothing.
  await section.getByRole("button", { name: "Pause automatic approval" }).click();
  await expect(section.getByText("Every request will come to you until it is resumed at the root terminal.")).toBeVisible();
  await shot(page, "settings-auto-confirm");
  await section.getByRole("button", { name: "Cancel" }).click();
  await expect(section.getByRole("button", { name: "Pause automatic approval" })).toBeVisible();
  expect((await ctl(rig, "/auto_status"))["paused"]).toBe(false);
  await section.getByRole("button", { name: "Pause automatic approval" }).click();
  await section.getByRole("button", { name: "Pause now" }).click();
  await expect(section.locator('[data-auto="paused"]')).toContainText("Resume at the root terminal with rootnod admin auto resume");
  await expect(section.locator('[data-auto="paused"]')).not.toContainText("resume.");
  await expect(section.getByRole("button", { name: /Pause/ })).toHaveCount(0);
  await shot(page, "settings-auto-paused");
  expect((await ctl(rig, "/auto_status"))["paused"]).toBe(true);
  // The next low request would have run; now it waits for the owner.
  const r = await ctl(rig, "/ask", { cmd: "sudo systemctl restart after-pause" });
  expect(r["allowed"]).toBeUndefined();
  const id = r["id"]!;
  await page.getByRole("link", { name: "Requests" }).click();
  await page.locator(`[data-id="${id}"]`).click();
  await expect(page.locator("[data-auto-reason]")).toHaveText("Not automatic: automatic approval is paused");
  await page.getByRole("button", { name: "Deny" }).click();
  await expect.poll(() => result(rig, id)).toContain("deny");
});
