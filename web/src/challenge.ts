// The WebAuthn challenge for an approval, computed on the phone from the D it shows: SHA-256 of
// TLV(DOMAIN, "rootnod/v1/approve") || TLV(DIGEST, D) || TLV(SCOPE, TLV(KIND, k) [|| TLV(SECS, u32)]).
// Must match rootnod_core::approval_challenge byte for byte (golden vectors in challenge.test.ts). The approver
// recomputes it and never trusts this copy; computing it here means the phone signs exactly the scope the owner chose.

export type Scope =
  | { kind: "once" }
  | { kind: "grant_command"; secs: number }
  | { kind: "grant_rule"; secs: number }
  | { kind: "grant_group"; secs: number };

const TAG_DOMAIN = 0x01;
const TAG_KIND = 0x20;
const TAG_DIGEST = 0x40;
const TAG_SCOPE = 0x41;
const TAG_SECS = 0x42;
const TAG_NONCE = 0x07;
const TAG_REGISTRATION = 0x51;
const TAG_DEVICE_KEY = 0x52;
const TAG_NAME = 0x25;
const TAG_SECRET_OP = 0x60;
const TAG_VALUE_DIGEST = 0x61;
const TAG_POLICY = 0x62;

function tlv(tag: number, value: Uint8Array): Uint8Array {
  const out = new Uint8Array(6 + value.length);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, tag);
  dv.setUint32(2, value.length);
  out.set(value, 6);
  return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function u32(v: number): Uint8Array {
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new Error("secs out of range");
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v);
  return b;
}

export function approvalPreimage(d: Uint8Array, scope: Scope): Uint8Array {
  if (d.length !== 32) throw new Error("D must be 32 bytes");
  const kind = { once: 1, grant_command: 2, grant_rule: 3, grant_group: 4 }[scope.kind];
  let inner = tlv(TAG_KIND, Uint8Array.of(kind));
  if (scope.kind !== "once") inner = concat(inner, tlv(TAG_SECS, u32(scope.secs)));
  return concat(tlv(TAG_DOMAIN, new TextEncoder().encode("rootnod/v1/approve")), tlv(TAG_DIGEST, d), tlv(TAG_SCOPE, inner));
}

export async function approvalChallenge(d: Uint8Array, scope: Scope): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", approvalPreimage(d, scope) as BufferSource));
}

/** The challenge of an unlock (ADR-0014): the passkey vouches that this phone's device key may approve requests once
 * each for `secs` seconds. SHA-256(TLV(DOMAIN, "rootnod/v1/unlock") || TLV(NONCE, nonce) || TLV(DEVICE_KEY, key) ||
 * TLV(SECS, secs)). Must match rootnod_core::unlock_challenge. */
export async function unlockChallenge(nonce: Uint8Array, key: Uint8Array, secs: number): Promise<Uint8Array> {
  if (nonce.length !== 32) throw new Error("nonce must be 32 bytes");
  if (key.length !== 65) throw new Error("device key must be 65 bytes");
  const pre = concat(tlv(TAG_DOMAIN, new TextEncoder().encode("rootnod/v1/unlock")), tlv(TAG_NONCE, nonce), tlv(TAG_DEVICE_KEY, key), tlv(TAG_SECS, u32(secs)));
  return new Uint8Array(await crypto.subtle.digest("SHA-256", pre as BufferSource));
}

/** What an unlocked device key signs to approve the request with digest D once: TLV(DOMAIN, "rootnod/v1/device-approve")
 * || TLV(DIGEST, D). Must match rootnod_core::device_approval_message. */
export function deviceApprovalMessage(d: Uint8Array): Uint8Array {
  if (d.length !== 32) throw new Error("D must be 32 bytes");
  return concat(tlv(TAG_DOMAIN, new TextEncoder().encode("rootnod/v1/device-approve")), tlv(TAG_DIGEST, d));
}

/** The challenge an enrolled passkey signs to vouch for a new one: SHA-256(TLV(DOMAIN, "rootnod/v1/enroll-confirm") ||
 * TLV(NONCE, nonce) || TLV(REGISTRATION, SHA-256(attestationObject))). Must match rootnod_core::enroll_confirm_challenge. */
export async function enrollConfirmChallenge(nonce: Uint8Array, attestationObject: Uint8Array): Promise<Uint8Array> {
  if (nonce.length !== 32) throw new Error("nonce must be 32 bytes");
  const att = new Uint8Array(await crypto.subtle.digest("SHA-256", attestationObject as BufferSource));
  const pre = concat(tlv(TAG_DOMAIN, new TextEncoder().encode("rootnod/v1/enroll-confirm")), tlv(TAG_NONCE, nonce), tlv(TAG_REGISTRATION, att));
  return new Uint8Array(await crypto.subtle.digest("SHA-256", pre as BufferSource));
}

/** A change to the vault made from the phone. `policy` is canonical (ask, ask+grant:N, allow, deny). */
export type SecretAdminOp =
  | { kind: "add"; name: string; policy: string; value: Uint8Array }
  | { kind: "rotate"; name: string; value: Uint8Array }
  | { kind: "delete"; name: string }
  | { kind: "policy"; name: string; policy: string };

/** The challenge of a vault change: SHA-256(TLV(DOMAIN, "rootnod/v1/secret-admin") || TLV(NONCE, nonce) ||
 * TLV(SECRET_OP, TLV(KIND, k) || TLV(NAME, name) [|| TLV(POLICY, p)] [|| TLV(VALUE_DIGEST, SHA-256(value))])).
 * Must match rootnod_core::secret_admin_challenge. The value itself is never part of it, only its digest. */
export async function secretAdminChallenge(nonce: Uint8Array, op: SecretAdminOp): Promise<Uint8Array> {
  if (nonce.length !== 32) throw new Error("nonce must be 32 bytes");
  const enc = (s: string) => new TextEncoder().encode(s);
  const digest = async (v: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", v as BufferSource));
  const k = { add: 1, rotate: 2, delete: 3, policy: 4 }[op.kind];
  const parts = [tlv(TAG_KIND, Uint8Array.of(k)), tlv(TAG_NAME, enc(op.name))];
  if (op.kind === "add" || op.kind === "policy") parts.push(tlv(TAG_POLICY, enc(op.policy)));
  if (op.kind === "add" || op.kind === "rotate") parts.push(tlv(TAG_VALUE_DIGEST, await digest(op.value)));
  const pre = concat(tlv(TAG_DOMAIN, enc("rootnod/v1/secret-admin")), tlv(TAG_NONCE, nonce), tlv(TAG_SECRET_OP, concat(...parts)));
  return digest(pre);
}

export function fromHex(s: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) throw new Error("bad hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function b64url(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64url(s: string): Uint8Array {
  const std = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(std + "=".repeat((4 - (std.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
