/**
 * Online-Only Jalur B & `WEB_VIRTUAL_TERMINAL` HTTP/CBOR Client (ADR-0125, ADR-0128, ADR-0129).
 *
 * Uses `credentials: "include"` (`HttpOnly; Secure; SameSite=Strict` session cookie)
 * and fails closed on any offline or HTTP error without queuing data locally.
 */

import {
  CborScalar,
  decodeDeterministicCbor,
  encodeDeterministicCbor,
} from "./cbor_deterministic.js";
import { assertOnlineFailClosed } from "./security_guard.js";
import { Fido2AssertionWire, Fido2RegistrationWire } from "./webauthn_fido2.js";

const WIRE_SCHEMA_V1 = 1n;

export interface TenantVtPolicyWire {
  readonly tenantId: Uint8Array;
  readonly vaultTierPolicy: string;
  readonly webVirtualTerminalEnabled: boolean;
  readonly serverNowMicros: bigint;
}

export interface VtChallengeWire {
  readonly tenantId: Uint8Array;
  readonly deviceId: Uint8Array;
  readonly actorId: Uint8Array;
  readonly challengeId: Uint8Array;
  readonly challenge: Uint8Array;
  readonly expiresAtMicros: bigint;
  readonly serverNowMicros: bigint;
}

export interface VtEventReceiptWire {
  readonly tenantId: Uint8Array;
  readonly deviceId: Uint8Array;
  readonly eventId: Uint8Array;
  readonly devicePrevHash: Uint8Array;
  readonly deviceHeadHash: Uint8Array;
  readonly occurredAtMicros: bigint;
  readonly actorWitnessId: Uint8Array;
  readonly approverWitnessId: Uint8Array | null;
  readonly serverNowMicros: bigint;
}

export interface VtEventSubmitParams {
  readonly tenantId: Uint8Array;
  readonly deviceId: Uint8Array;
  readonly eventId: Uint8Array;
  readonly actorId: Uint8Array;
  readonly payloadCbor: Uint8Array;
  readonly actorChallengeId: Uint8Array;
  readonly actorAssertion: Fido2AssertionWire;
  readonly approver?: {
    readonly approverActorId: Uint8Array;
    readonly approverChallengeId: Uint8Array;
    readonly approverAssertion: Fido2AssertionWire;
  };
}

function expectMap(node: CborScalar): ReadonlyMap<string, CborScalar> {
  if (node.kind !== "map") {
    throw new Error("MALFORMED_CBOR_ROOT");
  }
  const schema = node.entries.get("schema");
  if (!schema || schema.kind !== "uint" || schema.value !== WIRE_SCHEMA_V1) {
    throw new Error("INVALID_WIRE_SCHEMA");
  }
  return node.entries;
}

function readBytes(map: ReadonlyMap<string, CborScalar>, key: string): Uint8Array {
  const item = map.get(key);
  if (!item || item.kind !== "bytes") {
    throw new Error(`MISSING_BYTES_${key}`);
  }
  return item.value;
}

function readText(map: ReadonlyMap<string, CborScalar>, key: string): string {
  const item = map.get(key);
  if (!item || item.kind !== "text") {
    throw new Error(`MISSING_TEXT_${key}`);
  }
  return item.value;
}

function readUint(map: ReadonlyMap<string, CborScalar>, key: string): bigint {
  const item = map.get(key);
  if (!item || item.kind !== "uint") {
    throw new Error(`MISSING_UINT_${key}`);
  }
  return item.value;
}

export class LaneBWebClient {
  private readonly baseOrigin: string;

  constructor(baseOrigin: string) {
    this.baseOrigin = baseOrigin;
  }

  private async postCbor(path: string, requestBytes: Uint8Array): Promise<ReadonlyMap<string, CborScalar>> {
    assertOnlineFailClosed(navigator);
    const bodyCopy = new Uint8Array(requestBytes.byteLength);
    bodyCopy.set(requestBytes);

    const response = await fetch(`${this.baseOrigin}${path}`, {
      method: "POST",
      credentials: "include",
      cache: "no-store",
      headers: {
        "Content-Type": "application/cbor",
        Accept: "application/cbor",
      },
      body: bodyCopy.buffer,
    });

    const replyBuf = new Uint8Array(await response.arrayBuffer());
    if (!response.ok) {
      throw new Error(`LANE_B_HTTP_${response.status}`);
    }
    return expectMap(decodeDeterministicCbor(replyBuf));
  }

  async setTenantVtPolicy(enabled: boolean): Promise<TenantVtPolicyWire> {
    const req = encodeDeterministicCbor({
      kind: "map",
      entries: new Map<string, CborScalar>([
        ["schema", { kind: "uint", value: WIRE_SCHEMA_V1 }],
        ["enabled", { kind: "uint", value: enabled ? 1n : 0n }],
      ]),
    });
    const map = await this.postCbor("/v1/b/vt/policy", req);
    const flag = readUint(map, "web_virtual_terminal_enabled");
    return {
      tenantId: readBytes(map, "tenant_id"),
      vaultTierPolicy: readText(map, "vault_tier_policy"),
      webVirtualTerminalEnabled: flag === 1n,
      serverNowMicros: readUint(map, "server_now_micros"),
    };
  }

  async registerWebAuthnCredential(
    actorId: Uint8Array,
    reg: Fido2RegistrationWire,
  ): Promise<void> {
    const req = encodeDeterministicCbor({
      kind: "map",
      entries: new Map<string, CborScalar>([
        ["schema", { kind: "uint", value: WIRE_SCHEMA_V1 }],
        ["actor_id", { kind: "bytes", value: actorId }],
        ["credential_id", { kind: "bytes", value: reg.credentialId }],
        ["rp_id", { kind: "text", value: reg.rpId }],
        ["cose_pubkey", { kind: "bytes", value: reg.cosePubkey }],
      ]),
    });
    await this.postCbor("/v1/b/webauthn/register", req);
  }

  async requestVtChallenge(
    tenantId: Uint8Array,
    deviceId: Uint8Array,
    actorId: Uint8Array,
  ): Promise<VtChallengeWire> {
    const req = encodeDeterministicCbor({
      kind: "map",
      entries: new Map<string, CborScalar>([
        ["schema", { kind: "uint", value: WIRE_SCHEMA_V1 }],
        ["tenant_id", { kind: "bytes", value: tenantId }],
        ["device_id", { kind: "bytes", value: deviceId }],
        ["actor_id", { kind: "bytes", value: actorId }],
      ]),
    });
    const map = await this.postCbor("/v1/b/vt/challenge", req);
    return {
      tenantId: readBytes(map, "tenant_id"),
      deviceId: readBytes(map, "device_id"),
      actorId: readBytes(map, "actor_id"),
      challengeId: readBytes(map, "challenge_id"),
      challenge: readBytes(map, "challenge"),
      expiresAtMicros: readUint(map, "expires_at_us"),
      serverNowMicros: readUint(map, "server_now_micros"),
    };
  }

  async submitVtEvent(params: VtEventSubmitParams): Promise<VtEventReceiptWire> {
    const entries = new Map<string, CborScalar>([
      ["schema", { kind: "uint", value: WIRE_SCHEMA_V1 }],
      ["tenant_id", { kind: "bytes", value: params.tenantId }],
      ["device_id", { kind: "bytes", value: params.deviceId }],
      ["event_id", { kind: "bytes", value: params.eventId }],
      ["actor_id", { kind: "bytes", value: params.actorId }],
      ["payload", { kind: "bytes", value: params.payloadCbor }],
      ["actor_challenge_id", { kind: "bytes", value: params.actorChallengeId }],
      ["actor_credential_id", { kind: "bytes", value: params.actorAssertion.credentialId }],
      ["actor_authenticator_data", { kind: "bytes", value: params.actorAssertion.authenticatorData }],
      ["actor_client_data_json", { kind: "bytes", value: params.actorAssertion.clientDataJson }],
      ["actor_signature", { kind: "bytes", value: params.actorAssertion.signature }],
    ]);

    if (params.approver !== undefined) {
      entries.set("approver_actor_id", { kind: "bytes", value: params.approver.approverActorId });
      entries.set("approver_challenge_id", {
        kind: "bytes",
        value: params.approver.approverChallengeId,
      });
      entries.set("approver_credential_id", {
        kind: "bytes",
        value: params.approver.approverAssertion.credentialId,
      });
      entries.set("approver_authenticator_data", {
        kind: "bytes",
        value: params.approver.approverAssertion.authenticatorData,
      });
      entries.set("approver_client_data_json", {
        kind: "bytes",
        value: params.approver.approverAssertion.clientDataJson,
      });
      entries.set("approver_signature", {
        kind: "bytes",
        value: params.approver.approverAssertion.signature,
      });
    }

    const req = encodeDeterministicCbor({ kind: "map", entries });
    const map = await this.postCbor("/v1/b/vt/events", req);
    const appWitnessRaw = map.get("approver_witness_id");
    const approverWitnessId =
      appWitnessRaw && appWitnessRaw.kind === "bytes" ? appWitnessRaw.value : null;

    return {
      tenantId: readBytes(map, "tenant_id"),
      deviceId: readBytes(map, "device_id"),
      eventId: readBytes(map, "event_id"),
      devicePrevHash: readBytes(map, "device_prev_hash"),
      deviceHeadHash: readBytes(map, "device_head_hash"),
      occurredAtMicros: readUint(map, "occurred_at_us"),
      actorWitnessId: readBytes(map, "actor_witness_id"),
      approverWitnessId,
      serverNowMicros: readUint(map, "server_now_micros"),
    };
  }
}
