// Two pages with fixed output names: the PWA (index.html, app.js), embedded by the hub (crates/hub/build.rs), and root's
// enrolment page (enroll.html, enroll.js), embedded by the CLI (crates/cli/build.rs), plus the PWA's service worker
// (sw.js, P2-06). Shared code goes to shared.js.
// No inline scripts or styles, so both CSPs can stay at default-src 'self' without 'unsafe-inline'.
import { defineConfig } from "vite";

export default defineConfig({
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
    rollupOptions: {
      input: { app: "index.html", enroll: "enroll.html", sw: "src/sw.ts" },
      output: {
        entryFileNames: "[name].js",
        chunkFileNames: "shared.js",
        // The service worker and its one module stay out of shared.js: a classic worker cannot import.
        manualChunks: (id) =>
          id.includes("/src/") && !/\/src\/(main|enroll|sw|sw-message)\.ts$/.test(id) ? "shared" : undefined,
        assetFileNames: "app[extname]",
      },
    },
  },
});
