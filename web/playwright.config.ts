// Browser tests for every PWA state against the real hub and approver (crates/hub/examples/pwa_rig.rs). Run through
// `heavy` on the shared host: `heavy bun run e2e` after `cargo build -p rootnod-hub --example pwa_rig`.
import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "e2e",
  workers: 1,
  fullyParallel: false,
  retries: 0,
  reporter: [["list"]],
  timeout: 30_000,
  // Full Chromium in its new headless mode, not the headless shell: the shell denies notifications, which the push
  // test needs (P2-06).
  use: { ...devices["iPhone 15"], browserName: "chromium", channel: "chromium", trace: "off" },
});
