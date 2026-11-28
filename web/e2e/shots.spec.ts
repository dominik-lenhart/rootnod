// Screenshots of the main screens on a phone, light and dark, for design review. Skipped unless SHOTS names an output
// directory: `SHOTS=/tmp/shots heavy bunx playwright test shots`. Each screen is also checked for sideways scrolling
// at 375 px (the narrowest current iPhone), and the desktop layout gets a shot of its own.
import { ask, ctl, expect, signIn, test } from "./fixture";
import type { Page } from "@playwright/test";

const out = process.env["SHOTS"];
test.skip(!out, "set SHOTS to a directory to take screenshots");

/** No screen may scroll sideways on the narrowest phone. */
async function fitsNarrow(page: Page, name: string): Promise<void> {
  const size = page.viewportSize()!;
  await page.setViewportSize({ width: 375, height: size.height });
  await page.waitForTimeout(100);
  const wide = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(wide, `${name} scrolls sideways at 375 px`).toBeLessThanOrEqual(0);
  await page.setViewportSize(size);
}

for (const scheme of ["light", "dark"] as const) {
  test(`phone screens, ${scheme}`, async ({ page, rig }) => {
    await page.emulateMedia({ colorScheme: scheme });
    // What the phone shows: the viewport at the top, then scrolled to the end.
    const shot = async (name: string) => {
      await page.screenshot({ path: `${out}/${scheme}-${name}.png` });
      await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
      await page.waitForTimeout(250);
      await page.screenshot({ path: `${out}/${scheme}-${name}-end.png` });
      await page.evaluate(() => window.scrollTo(0, 0));
      await fitsNarrow(page, name);
    };
    await page.goto("/");
    await page.getByRole("button", { name: "Sign in with passkey" }).waitFor();
    await shot("0-signin");
    const id = await ask(rig, "sudo systemctl restart angie.service");
    const script = (await ctl(rig, "/ask", { argv: ["sudo", "bash", "-c", "set -e\ncd /srv && docker compose pull\ninstall -m 0755 /tmp/x /usr/local/bin/x"] }))["id"]!;
    await ctl(rig, "/ask_secret", { args: "run --secret DEPLOY_TOKEN=deploy -- wrangler deploy", shell: 4300 });
    await signIn(page);
    await page.waitForTimeout(500);
    await shot("1-inbox");
    await page.locator(`[data-id="${id}"]`).click();
    await page.getByRole("button", { name: "Approve once" }).waitFor();
    await page.waitForTimeout(500);
    await shot("2-detail");
    await page.goto("/#/");
    await page.locator(`[data-id="${script}"]`).click();
    await page.waitForTimeout(800);
    await shot("3-script");
    await page.goto("/#/h");
    await page.waitForTimeout(500);
    await shot("4-history");
    await page.goto("/#/s");
    await page.waitForTimeout(500);
    await shot("5-secrets");
    await page.goto("/#/s/deploy");
    await page.waitForTimeout(500);
    await shot("6-secret");
    await page.goto("/#/settings");
    await page.getByRole("button", { name: "Sign out" }).waitFor();
    await shot("7-settings");
    // Approving goes straight back to the inbox, with the result as a toast.
    await page.goto("/#/");
    await page.locator(`[data-id="${id}"]`).click();
    await page.getByRole("button", { name: "Approve once" }).click();
    await page.locator(".toast").waitFor();
    await page.waitForTimeout(300);
    await page.screenshot({ path: `${out}/${scheme}-7b-decided-toast.png` });
    // Decide the rest, so the inbox is empty and the history has them.
    await ctl(rig, `/deny/${script}`, {});
    await page.goto("/#/");
    await page.waitForTimeout(500);
    await page.screenshot({ path: `${out}/${scheme}-8-inbox-decided.png` });

    // The desktop layout: the rail on the left, no phone bars.
    await page.setViewportSize({ width: 1280, height: 800 });
    const wide = await ask(rig, "sudo apt install desktop-check");
    await page.goto(`/#/r/${wide}`);
    await page.getByRole("button", { name: "Approve once" }).waitFor();
    await page.waitForTimeout(500);
    await page.screenshot({ path: `${out}/${scheme}-9-desktop-detail.png` });
    await page.goto("/#/");
    await page.waitForTimeout(500);
    await page.screenshot({ path: `${out}/${scheme}-9-desktop-inbox.png` });
    await ctl(rig, `/deny/${wide}`, {});
  });
}
