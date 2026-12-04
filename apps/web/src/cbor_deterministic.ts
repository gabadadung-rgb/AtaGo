/**
 * Deterministic CBOR encoder/decoder (RFC 8949 §4.2.1) & read-only `atago-wasm` bridge.
 *
 * Uses `bigint` for all unsigned integers and `Uint8Array` for all byte strings.
 * Zero floating-point numbers are accepted or emitted (`CLAUDE.md §5.1`).
 */

export type CborScalar =
  | { readonly kind: "uint"; readonly value: bigint }
  | { readonly kind: "bytes"; readonly value: Uint8Array }
  | { readonly kind: "text"; readonly value: string }
  | { readonly kind: "array"; readonly items: readonly CborScalar[] }
  | { readonly kind: "map"; readonly entries: ReadonlyMap<string, CborScalar> };

const MAJOR_UINT = 0;
const MAJOR_BYTES = 2;
const MAJOR_TEXT = 3;
const MAJOR_ARRAY = 4;
const MAJOR_MAP = 5;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

function encodeHead(major: number, value: bigint): Uint8Array {
  if (value < 0n) {
    throw new Error("CBOR_NEGATIVE_INTEGER_FORBIDDEN");
  }
  const base = major << 5;
  if (value <= 23n) {
    return Uint8Array.of(base | Number(value));
  }
  if (value <= 0xffn) {
    return Uint8Array.of(base | 24, Number(value));
  }
  if (value <= 0xffffn) {
    const out = new Uint8Array(3);
    out[0] = base | 25;
    new DataView(out.buffer).setUint16(1, Number(value), false);
    return out;
  }
  if (value <= 0xffff_ffffn) {
    const out = new Uint8Array(5);
    out[0] = base | 26;
    new DataView(out.buffer).setUint32(1, Number(value), false);
    return out;
  }
  if (value <= 0xffff_ffff_ffff_ffffn) {
    const out = new Uint8Array(9);
    out[0] = base | 27;
    new DataView(out.buffer).setBigUint64(1, value, false);
    return out;
  }
  throw new Error("CBOR_INTEGER_OVERFLOW");
}

function concatBytes(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) {
    total += c.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function compareBytesLex(a: Uint8Array, b: Uint8Array): number {
  const minLen = a.length < b.length ? a.length : b.length;
  for (let i = 0; i < minLen; i += 1) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    if (av !== bv) {
      return av < bv ? -1 : 1;
    }
  }
  if (a.length === b.length) {
    return 0;
  }
  return a.length < b.length ? -1 : 1;
}

export function encodeDeterministicCbor(node: CborScalar): Uint8Array {
  switch (node.kind) {
    case "uint":
      return encodeHead(MAJOR_UINT, node.value);
    case "bytes":
      return concatBytes([encodeHead(MAJOR_BYTES, BigInt(node.value.length)), node.value]);
    case "text": {
      const utf8 = TEXT_ENCODER.encode(node.value);
      return concatBytes([encodeHead(MAJOR_TEXT, BigInt(utf8.length)), utf8]);
    }
    case "array": {
      const chunks: Uint8Array[] = [encodeHead(MAJOR_ARRAY, BigInt(node.items.length))];
      for (const item of node.items) {
        chunks.push(encodeDeterministicCbor(item));
      }
      return concatBytes(chunks);
    }
    case "map": {
      const pairs: Array<{ keyBytes: Uint8Array; valBytes: Uint8Array }> = [];
      for (const [k, v] of node.entries.entries()) {
        const utf8 = TEXT_ENCODER.encode(k);
        const keyBytes = concatBytes([encodeHead(MAJOR_TEXT, BigInt(utf8.length)), utf8]);
        const valBytes = encodeDeterministicCbor(v);
        pairs.push({ keyBytes, valBytes });
      }
      pairs.sort((a, b) => compareBytesLex(a.keyBytes, b.keyBytes));
      for (let i = 1; i < pairs.length; i += 1) {
        const prev = pairs[i - 1];
        const curr = pairs[i];
        if (prev && curr && compareBytesLex(prev.keyBytes, curr.keyBytes) === 0) {
          throw new Error("CBOR_DUPLICATE_MAP_KEY");
        }
      }
      const chunks: Uint8Array[] = [encodeHead(MAJOR_MAP, BigInt(pairs.length))];
      for (const p of pairs) {
        chunks.push(p.keyBytes, p.valBytes);
      }
      return concatBytes(chunks);
    }
  }
}

interface Cursor {
  readonly buf: Uint8Array;
  offset: number;
}

function readUintArg(cur: Cursor, ai: number): bigint {
  if (ai <= 23) {
    return BigInt(ai);
  }
  if (ai === 24) {
    const b = cur.buf[cur.offset];
    if (b === undefined || b < 24) {
      throw new Error("CBOR_NON_CANONICAL_UINT8");
    }
    cur.offset += 1;
    return BigInt(b);
  }
  if (ai === 25) {
    if (cur.offset + 2 > cur.buf.length) {
      throw new Error("CBOR_TRUNCATED");
    }
    const v = new DataView(cur.buf.buffer, cur.buf.byteOffset + cur.offset, 2).getUint16(0, false);
    if (v <= 0xff) {
      throw new Error("CBOR_NON_CANONICAL_UINT16");
    }
    cur.offset += 2;
    return BigInt(v);
  }
  if (ai === 26) {
    if (cur.offset + 4 > cur.buf.length) {
      throw new Error("CBOR_TRUNCATED");
    }
    const v = new DataView(cur.buf.buffer, cur.buf.byteOffset + cur.offset, 4).getUint32(0, false);
    if (v <= 0xffff) {
      throw new Error("CBOR_NON_CANONICAL_UINT32");
    }
    cur.offset += 4;
    return BigInt(v);
  }
  if (ai === 27) {
    if (cur.offset + 8 > cur.buf.length) {
      throw new Error("CBOR_TRUNCATED");
    }
    const v = new DataView(cur.buf.buffer, cur.buf.byteOffset + cur.offset, 8).getBigUint64(0, false);
    if (v <= 0xffff_ffffn) {
      throw new Error("CBOR_NON_CANONICAL_UINT64");
    }
    cur.offset += 8;
    return v;
  }
  throw new Error("CBOR_UNSUPPORTED_ADDITIONAL_INFO");
}

function decodeNode(cur: Cursor, depth: number): CborScalar {
  if (depth > 16 || cur.offset >= cur.buf.length) {
    throw new Error("CBOR_DEPTH_OR_EOF");
  }
  const initial = cur.buf[cur.offset];
  if (initial === undefined) {
    throw new Error("CBOR_EOF");
  }
  cur.offset += 1;
  const major = initial >> 5;
  const ai = initial & 0x1f;
  const arg = readUintArg(cur, ai);

  if (major === MAJOR_UINT) {
    return { kind: "uint", value: arg };
  }
  if (major === MAJOR_BYTES) {
    const len = Number(arg);
    if (cur.offset + len > cur.buf.length) {
      throw new Error("CBOR_BYTES_TRUNCATED");
    }
    const slice = cur.buf.slice(cur.offset, cur.offset + len);
    cur.offset += len;
    return { kind: "bytes", value: slice };
  }
  if (major === MAJOR_TEXT) {
    const len = Number(arg);
    if (cur.offset + len > cur.buf.length) {
      throw new Error("CBOR_TEXT_TRUNCATED");
    }
    const slice = cur.buf.slice(cur.offset, cur.offset + len);
    cur.offset += len;
    return { kind: "text", value: TEXT_DECODER.decode(slice) };
  }
  if (major === MAJOR_ARRAY) {
    const count = Number(arg);
    const items: CborScalar[] = [];
    for (let i = 0; i < count; i += 1) {
      items.push(decodeNode(cur, depth + 1));
    }
    return { kind: "array", items };
  }
  if (major === MAJOR_MAP) {
    const count = Number(arg);
    const map = new Map<string, CborScalar>();
    let prevKeyBytes: Uint8Array | null = null;
    for (let i = 0; i < count; i += 1) {
      const keyStart = cur.offset;
      const keyNode = decodeNode(cur, depth + 1);
      if (keyNode.kind !== "text") {
        throw new Error("CBOR_NON_TEXT_MAP_KEY");
      }
      const keyEncoded = cur.buf.slice(keyStart, cur.offset);
      if (prevKeyBytes !== null && compareBytesLex(prevKeyBytes, keyEncoded) >= 0) {
        throw new Error("CBOR_MAP_KEYS_NOT_CANONICAL");
      }
      prevKeyBytes = keyEncoded;
      const valNode = decodeNode(cur, depth + 1);
      map.set(keyNode.value, valNode);
    }
    return { kind: "map", entries: map };
  }
  throw new Error("CBOR_UNSUPPORTED_MAJOR_TYPE");
}

export function decodeDeterministicCbor(bytes: Uint8Array): CborScalar {
  const cur: Cursor = { buf: bytes, offset: 0 };
  const root = decodeNode(cur, 0);
  if (cur.offset !== bytes.length) {
    throw new Error("CBOR_TRAILING_BYTES");
  }
  return root;
}

/**
 * Thin host wrapper over `atago_wasm` read-only C-ABI exports (`crates/atago-wasm/src/lib.rs`).
 */
export interface AtagoWasmExports {
  readonly atago_wasm_abi_version: () => number;
  readonly atago_wasm_reset_buffers: () => number;
  readonly atago_wasm_push_cert_byte: (b: number) => number;
  readonly atago_wasm_push_sig_byte: (b: number) => number;
  readonly atago_wasm_push_pub_byte: (b: number) => number;
  readonly atago_wasm_push_tenant_byte: (b: number) => number;
  readonly atago_wasm_verify_loaded_sale_cert: (atOccurredUs: bigint, isRevoked: number) => number;
}

export function verifySaleCertificateViaWasm(
  wasm: AtagoWasmExports,
  certCbor: Uint8Array,
  ownerSigEd25519: Uint8Array,
  ownerPubEd25519: Uint8Array,
  tenantId: Uint8Array,
  atOccurredUs: bigint,
  isRevoked: boolean,
): boolean {
  if (wasm.atago_wasm_abi_version() !== 1) {
    return false;
  }
  if (wasm.atago_wasm_reset_buffers() !== 0) {
    return false;
  }
  for (const b of certCbor) {
    if (wasm.atago_wasm_push_cert_byte(b) !== 0) {
      return false;
    }
  }
  for (const b of ownerSigEd25519) {
    if (wasm.atago_wasm_push_sig_byte(b) !== 0) {
      return false;
    }
  }
  for (const b of ownerPubEd25519) {
    if (wasm.atago_wasm_push_pub_byte(b) !== 0) {
      return false;
    }
  }
  for (const b of tenantId) {
    if (wasm.atago_wasm_push_tenant_byte(b) !== 0) {
      return false;
    }
  }
  return wasm.atago_wasm_verify_loaded_sale_cert(atOccurredUs, isRevoked ? 1 : 0) === 0;
}
