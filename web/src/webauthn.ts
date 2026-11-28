// navigator.credentials.get with a challenge the caller computed, returning the raw fields the approver verifies.

import type { AssertionFields, Credential } from "./api";

export interface EnrollBegin {
  nonce: string;
  challenge: string;
  rp_id: string;
  user_id: string;
  exclude: string[];
  existing: Credential[];
}

export interface Registration {
  client_data_json: string;
  attestation_object: string;
}

import { b64url, fromB64url } from "./challenge";

export async function getAssertion(challenge: Uint8Array, credentials: Credential[]): Promise<AssertionFields> {
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: challenge as BufferSource,
      rpId: location.hostname,
      allowCredentials: credentials.map((c) => ({ type: "public-key", id: fromB64url(c.id) as BufferSource })),
      userVerification: "required",
      timeout: 110_000,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("no passkey was used");
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    credential_id: b64url(new Uint8Array(cred.rawId)),
    client_data_json: b64url(new Uint8Array(r.clientDataJSON)),
    authenticator_data: b64url(new Uint8Array(r.authenticatorData)),
    signature: b64url(new Uint8Array(r.signature)),
  };
}

/** navigator.credentials.create for an enrolment the approver started (challenge, user handle and exclusions are its). */
export async function createCredential(b: EnrollBegin): Promise<Registration> {
  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: { id: b.rp_id, name: "rootnod" },
      user: { id: fromB64url(b.user_id) as BufferSource, name: "rootnod", displayName: "rootnod owner" },
      challenge: fromB64url(b.challenge) as BufferSource,
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -8 },
      ],
      excludeCredentials: b.exclude.map((id) => ({ type: "public-key", id: fromB64url(id) as BufferSource })),
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      attestation: "none",
      timeout: 110_000,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("no passkey was created");
  const r = cred.response as AuthenticatorAttestationResponse;
  return {
    client_data_json: b64url(new Uint8Array(r.clientDataJSON)),
    attestation_object: b64url(new Uint8Array(r.attestationObject)),
  };
}
