/**
 * WebAuthn / FIDO2 Level 2 Ceremony Wrapper (SAD §4.8, §5.2, §6.2.3; ADR-0128, ADR-0129).
 *
 * Enforces `userVerification: "required"` and checks the authenticatorData UV flag (`0x04`)
 * before submitting assertions to `/v1/b/vt/events`.
 */

export interface Fido2AssertionWire {
  readonly credentialId: Uint8Array;
  readonly authenticatorData: Uint8Array;
  readonly clientDataJson: Uint8Array;
  readonly signature: Uint8Array;
}

export interface Fido2RegistrationWire {
  readonly credentialId: Uint8Array;
  readonly rpId: string;
  readonly cosePubkey: Uint8Array;
}

const AUTH_DATA_UV_FLAG = 0x04;
const AUTH_DATA_MIN_LEN = 37;
const COSE_ALG_ES256 = -7;
const COSE_ALG_EDDSA = -8;

function toExactArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/**
 * Registers a hardware/platform FIDO2 credential for `POST /v1/b/webauthn/register`.
 */
export async function registerFido2Passkey(
  rpId: string,
  rpName: string,
  userId: Uint8Array,
  userName: string,
  challenge: Uint8Array,
): Promise<Fido2RegistrationWire> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error("WEBAUTHN_UNAVAILABLE");
  }

  const created = await navigator.credentials.create({
    publicKey: {
      rp: { id: rpId, name: rpName },
      user: {
        id: toExactArrayBuffer(userId),
        name: userName,
        displayName: userName,
      },
      challenge: toExactArrayBuffer(challenge),
      pubKeyCredParams: [
        { type: "public-key", alg: COSE_ALG_ES256 },
        { type: "public-key", alg: COSE_ALG_EDDSA },
      ],
      authenticatorSelection: {
        userVerification: "required",
        residentKey: "preferred",
      },
      attestation: "none",
      timeout: 60_000,
    },
  });

  if (!(created instanceof PublicKeyCredential)) {
    throw new Error("WEBAUTHN_REGISTRATION_ABORTED");
  }

  const response = created.response;
  if (!(response instanceof AuthenticatorAttestationResponse)) {
    throw new Error("WEBAUTHN_INVALID_ATTESTATION_RESPONSE");
  }

  const spkiOrCose = response.getPublicKey();
  if (spkiOrCose === null || spkiOrCose.byteLength === 0) {
    throw new Error("WEBAUTHN_MISSING_PUBLIC_KEY");
  }

  return {
    credentialId: new Uint8Array(created.rawId),
    rpId,
    cosePubkey: new Uint8Array(spkiOrCose),
  };
}

/**
 * Requests a FIDO2 assertion with mandatory `userVerification: "required"` and verifies
 * that the authenticator set the UV bit (`0x04`) in `authenticatorData`.
 */
export async function requestFido2AssertionRequiredUV(
  rpId: string,
  challenge: Uint8Array,
  allowCredentialIds: readonly Uint8Array[],
): Promise<Fido2AssertionWire> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error("WEBAUTHN_UNAVAILABLE");
  }

  const allowCredentials: PublicKeyCredentialDescriptor[] = allowCredentialIds.map((id) => ({
    type: "public-key",
    id: toExactArrayBuffer(id),
  }));

  const credential = await navigator.credentials.get({
    publicKey: {
      rpId,
      challenge: toExactArrayBuffer(challenge),
      allowCredentials,
      userVerification: "required",
      timeout: 60_000,
    },
  });

  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error("WEBAUTHN_ASSERTION_ABORTED");
  }

  const response = credential.response;
  if (!(response instanceof AuthenticatorAssertionResponse)) {
    throw new Error("WEBAUTHN_INVALID_ASSERTION_RESPONSE");
  }

  const authenticatorData = new Uint8Array(response.authenticatorData);
  const flagsByte = authenticatorData[32];
  if (
    authenticatorData.length < AUTH_DATA_MIN_LEN ||
    flagsByte === undefined ||
    (flagsByte & AUTH_DATA_UV_FLAG) === 0
  ) {
    throw new Error("FIDO2_USER_VERIFICATION_REQUIRED");
  }

  return {
    credentialId: new Uint8Array(credential.rawId),
    authenticatorData,
    clientDataJson: new Uint8Array(response.clientDataJSON),
    signature: new Uint8Array(response.signature),
  };
}
