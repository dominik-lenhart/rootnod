# ADR-0014: Unlock: one passkey assertion, then approve with a tap for a while

- Status: accepted (off by default)
- Date: 2026-11-17

## Context

Every approval is a passkey assertion (ADR-0003). On an iPhone that means a system sheet ("use your passkey for
rootnod?"), then Face ID, for each request. An agent session asks dozens of times an hour, and the owner asked for
what banking apps do: sign in once with Face ID, then approve each request with a tap, for about half an hour. A PWA
cannot reach the Secure Enclave or Face ID directly; WebAuthn is the only way to the biometric, and its sheet cannot
be skipped. Sessions alone cannot help: a hub session grants no approval power (H-6), by design.

## Decision

1. **Device key.** At sign-in the PWA makes a fresh P-256 key pair with WebCrypto; the private key is not
   extractable. The passkey signs
   `unlock_challenge = SHA-256(TLV("rootnod/v1/unlock") ‖ TLV(nonce) ‖ TLV(device key) ‖ TLV(secs))` over a sign-in
   nonce from the approver. One assertion, so one sheet and one Face ID, both signs in and unlocks. The approver
   verifies it against the pinned keys like any assertion, journals `unlocked` (credential, public key, expiry) and
   from then on accepts that key until the expiry.
2. **Approving with it.** "Approve once" signs `device_approval_message = TLV("rootnod/v1/device-approve") ‖ TLV(D)`
   with the device key (ECDSA P-256, SHA-256). The approver verifies the signature against the unlocked key, under
   the same lock and with the same pending, expiry and single-use checks as a passkey approval, and journals
   `allowed via unlock` with the credential that unlocked it. D is still the approver's own digest of the exact
   request, so the hub can neither alter nor replay an approval.
3. **Bounds.** `unlock_secs` in `approver.toml`, **0 (off) by default**, at most 3600. Scope "once" only: grants
   ("approve for longer") and vault changes always need the passkey, since they outlive the request. An unlock ends
   at its expiry, at sign-out (the PWA sends its key to `lock`), when the passkey that made it is revoked, and for
   every key when `unlock_secs` is set to 0 (the approver journals `locked` for each at its next start, so turning
   unlocking on again brings none back; a shorter `unlock_secs` shortens old unlocks the same way). At most 8 keys are
   unlocked at once; the one that runs out first makes room, journaled as `locked`. Unlocks are journaled and survive
   an approver restart. When an unlock has run out, the next "Approve once" unlocks again (one passkey
   sheet) and then approves with the new key.
4. **Hub sessions** last 7 days and are kept in SQLite (token hashes only), so updating the hub no longer signs the
   phone out. They still grant viewing and denying only, and end when the passkey they were signed in with is revoked
   (the hub checks the approver's credential list at most 30 s old). To end every session at once, stop the hub,
   delete `/var/lib/rootnod-hub/sessions.db` and start it again.

## Consequences

- **The trade-off (THREAT_MODEL H-9).** The device key is used by the PWA's code, which the hub serves. While an
  unlock lasts, a compromised hub can approve pending requests without a tap, by serving code that signs with the
  stored key. Without an unlock it needs the owner to tap the passkey for something (H-3). The exposure is bounded by
  the unlock (at most an hour, usually 30 minutes), by policy (only requests the agent actually made that policy marks
  `ask`), by "once" (no grants), and every such approval is journaled as `via unlock`. The owner accepts this for
  fewer prompts; with `unlock_secs = 0` the old guarantee holds unchanged.
- Someone holding the unlocked phone can approve with a tap until the unlock ends, as with any banking app that is
  signed in. Sign out (or lock) ends it at once.
- A native app could keep the key in the Secure Enclave behind Face ID, with code the hub does not serve. That
  removes H-9; it is out of scope for v1 (M6).

## Alternatives considered

- **Longer grants instead.** Rule grants exist (ADR-0011) but cover a rule, not a request the owner looked at.
- **A hub-side "approved for 30 minutes".** Rejected: it trusts the hub's decision (ADR-0003).
- **A device key that needs a gesture.** The web has no API that ties a WebCrypto signature to a user gesture.
