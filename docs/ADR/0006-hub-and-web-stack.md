# ADR-0006: Hub stack: axum, an embedded Vite+TS PWA, Web Push without OpenSSL

- Status: proposed
- Date: 2026-11-15

## Amendment (2026-11-16, P2-06): Web Push without a push crate
`web-push-native` 0.5 was dropped while implementing P2-06: it pulls in RustCrypto `p256` 0.13, whose `crypto-bigint` 0.5 has RUSTSEC-2026-0387 (secret-dependent timing), and its VAPID feature pulls in `jwt-simple` with a second crypto stack. The hub instead does both with aws-lc-rs, which the passkey verifier already uses: RFC 8291 `aes128gcm` encryption (`crates/hub/src/ece.rs`, checked against the RFC's Appendix A example) and the RFC 8292 VAPID JWT (ES256). Delivery is `reqwest` with rustls (no redirects, no proxy, https only, 10 s). The VAPID key (PKCS#8) and the subscriptions (SQLite) live in the hub's `state_dir` (default `/var/lib/rootnod-hub`, owned by the hub user, 0700; the hub refuses anything else). Subscriptions must point at a known push service (`push_services`: Apple, FCM, Mozilla, Windows), at most 16 devices. The payload is `{"id","kind","host"}` padded to 256 bytes, sent with TTL 300 s and `Urgency: high`; 404 and 410 drop the subscription. A watcher polls the approver's pending list every second and pushes once per new request. The `CDLA-Permissive-2.0` license (the Mozilla CA list, via rustls-platform-verifier) is allowed in `deny.toml`.

## Decision
- **Hub crates:** axum 0.8, tokio ≥ 1.54.1, rusqlite (bundled), rust-embed, the shared passkey verifier from ADR-0010 (no webauthn-rs), `web-push-native` 0.5 with `reqwest` and rustls, and tracing.
- **No OpenSSL in any crate.** CI enforces this with `cargo tree -i openssl-sys` returning empty.
- **Rejected crate:** `web-push` 0.11. It pulls in OpenSSL and libcurl by default, and its release cadence is slow.
- **PWA:** Vite + TypeScript, Preact or plain DOM, no Next.js. The build output is embedded in the hub binary, and no Node is needed at runtime.
  - Assets are self-hosted only; no CDN.
  - Strict CSP: `default-src 'self'`, no `unsafe-inline`.
- **Sessions:** a short-lived HttpOnly, Secure, `SameSite=Strict` cookie created from a passkey login, together with a CSRF token. A session only allows *viewing* and *denying*. **Approving always requires a fresh request-bound assertion** (ADR-0003).
- **Push messages** carry only `{request_id, action_kind, host_label}` and stay under 3 KB. On iOS, notification action buttons are not supported, so tapping a notification deep-links to the request page, and that page is the only place to approve.
- **Network exposure:** the hub binds `127.0.0.1` only and is published through Tailscale Serve, never Funnel. It additionally requires the `Tailscale-User-Login` header to match a configured owner login. This is defense in depth, not the security boundary.
- Declarative Web Push (iOS ≥ 18.4) is considered; the service-worker path is the baseline.
