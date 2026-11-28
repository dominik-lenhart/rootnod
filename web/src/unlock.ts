// Unlock (ADR-0014): one passkey assertion lets this phone approve requests with a tap for a while. At sign-in, or at
// the first approval after an unlock ran out, the app makes a fresh P-256 key with WebCrypto (the private half cannot
// be exported) and the passkey signs unlock_challenge(nonce, public key, secs). Until the approver's unlock runs out,
// "Approve once" signs device_approval_message(D) with that key: no passkey sheet, no Face ID. Grants ("approve for
// longer") and vault changes always use the passkey. Off unless the approver sets unlock_secs.
//
// The key lives in IndexedDB so it survives the app being closed; where IndexedDB fails it lives in memory only and
// the next app start needs the passkey again.

import { ApiError, api, setCsrf, type Credential } from "./api";
import { approvalChallenge, b64url, deviceApprovalMessage, fromB64url, type Scope, unlockChallenge } from "./challenge";
import { getAssertion } from "./webauthn";

interface Unlocked {
  key: CryptoKey;
  pub: Uint8Array;
  /** Unix seconds when the approver's unlock runs out. */
  until: number;
}

const DB = "rootnod";
const STORE = "unlock";
let memory: Unlocked | null = null;

function idb<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction(STORE, mode);
      const req = f(tx.objectStore(STORE));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => open.result.close();
    };
  });
}

const now = () => Math.floor(Date.now() / 1000);

/** The live unlock of this phone, if any (a few seconds of margin, so a tap never races its end). */
export async function current(): Promise<Unlocked | null> {
  if (!memory) {
    try {
      memory = ((await idb("readonly", (s) => s.get("current"))) as Unlocked | undefined) ?? null;
    } catch {
      memory = null;
    }
  }
  return memory && memory.until > now() + 5 ? memory : null;
}

async function save(u: Unlocked | null): Promise<void> {
  memory = u;
  try {
    if (u) await idb("readwrite", (s) => s.put(u, "current"));
    else await idb("readwrite", (s) => s.delete("current"));
  } catch {
    // memory only
  }
}

/** Forgets this phone's key (sign-out, or the approver says it is locked). Returns its public half, to lock it there too. */
export async function forget(): Promise<string | undefined> {
  const u = memory ?? (await current().catch(() => null));
  await save(null);
  return u ? b64url(u.pub) : undefined;
}

const supported = () => typeof crypto?.subtle?.generateKey === "function";

/**
 * Signs in with the passkey, unlocking a fresh device key in the same assertion when the approver allows unlocking.
 * One passkey sheet either way. Sets the CSRF token of the new session.
 */
export async function signIn(): Promise<void> {
  const begin = await api.loginBegin();
  if (begin.unlock_secs > 0 && supported()) return signInWith(begin);
  const assertion = await getAssertion(fromB64url(begin.challenge), begin.credentials);
  const s = await api.loginFinish(begin.nonce, assertion);
  setCsrf(s.csrf);
}

async function deviceApprove(id: string, d: Uint8Array, u: Unlocked): Promise<void> {
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, u.key, deviceApprovalMessage(d) as BufferSource));
  await api.approveDevice(id, b64url(u.pub), b64url(sig));
}

/**
 * Approves a request. "Once" goes through the device key: right away while unlocked, otherwise after one passkey
 * unlock (which also renews the session). Grants, and phones where unlocking is off, sign with the passkey.
 * Returns whether the passkey was used.
 */
export async function approve(id: string, d: Uint8Array, scope: Scope, creds: Credential[]): Promise<{ passkey: boolean }> {
  if (scope.kind === "once" && supported()) {
    const u = await current();
    if (u) {
      try {
        await deviceApprove(id, d, u);
        return { passkey: false };
      } catch (e) {
        // Locked there (signed out elsewhere, revoked, the approver restarted with unlocking off): unlock again below.
        if (!(e instanceof ApiError && e.status === 409 && /locked|unlocking is off/.test(e.message))) throw e;
        await save(null);
      }
    }
    const before = await api.loginBegin();
    if (before.unlock_secs > 0) {
      await signInWith(before);
      const fresh = await current();
      if (fresh) {
        await deviceApprove(id, d, fresh);
        return { passkey: true };
      }
    }
  }
  const assertion = await getAssertion(await approvalChallenge(d, scope), creds);
  await api.approve(id, scope, assertion);
  return { passkey: true };
}

/** A sign-in that unlocks a fresh device key: one passkey assertion over the unlock challenge. */
async function signInWith(begin: Awaited<ReturnType<typeof api.loginBegin>>): Promise<void> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"])) as CryptoKeyPair;
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const assertion = await getAssertion(await unlockChallenge(fromB64url(begin.nonce), pub, begin.unlock_secs), begin.credentials);
  const s = await api.loginFinish(begin.nonce, assertion, b64url(pub));
  setCsrf(s.csrf);
  if (s.unlocked_until) await save({ key: pair.privateKey, pub, until: s.unlocked_until });
}

/** Locks this phone now: approving needs the passkey again. */
export async function lock(): Promise<void> {
  const key = await forget();
  if (key) await api.lock(key);
}

/** Signs out and locks this phone. */
export async function signOut(): Promise<void> {
  const key = await forget();
  await api.logout(key);
}
