/** Bounded KDBX4 framing primitives; no key derivation or cipher implementation. */
import { type Kdbx4Header, readKdbx4Header } from "../mod.ts";
export type FramingErrorCode =
  | "MALFORMED"
  | "TRUNCATED"
  | "LIMIT"
  | "AUTHENTICATION"
  | "UNSUPPORTED"
  | "RUNTIME"
  | "CANCELLED";
export class FramingError extends Error {
  readonly code: FramingErrorCode;
  constructor(
    code: FramingErrorCode,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(message, options);
    this.name = "FramingError";
    this.code = code;
  }
}
export interface Limits {
  /** Called between authenticated block operations for cooperative cancellation. */
  checkpoint?: () => void;
  maxBytes?: number;
  maxBlocks?: number;
  /** Maximum size of each authenticated payload block. */
  maxBlockBytes?: number;
  /** Writer chunk size; must not exceed `maxBlockBytes`. */
  blockSize?: number;
}
function checkSignal(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new FramingError("CANCELLED", "KDBX framing operation cancelled.");
  }
}
const DEFAULT_MAX = 64 * 1024 * 1024;
const DEFAULT_HEADER_MAX = 1024 * 1024;
function copyBytes(bytes: Uint8Array): Uint8Array {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}
function wipe(...values: Uint8Array[]): void {
  for (const value of values) value.fill(0);
}
function copyRange(bytes: Uint8Array, start: number, end: number): Uint8Array {
  const copy = new Uint8Array(end - start);
  copy.set(bytes.subarray(start, end));
  return copy;
}
const cat = (...xs: Uint8Array[]) => {
  const out = new Uint8Array(xs.reduce((n, x) => n + x.length, 0));
  let p = 0;
  for (const x of xs) {
    out.set(x, p);
    p += x.length;
  }
  return out;
};
function concatParts(parts: readonly Uint8Array[]): Uint8Array {
  let size = 0;
  for (const part of parts) {
    if (part.length > Number.MAX_SAFE_INTEGER - size) {
      throw new FramingError(
        "LIMIT",
        "Framed byte length exceeds safe bounds.",
      );
    }
    size += part.length;
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
const u32 = (n: number) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
};
const u64 = (n: bigint) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
};
const get32 = (b: Uint8Array, p: number) =>
  new DataView(b.buffer, b.byteOffset + p, 4).getUint32(0, true);
const equal = (a: Uint8Array, b: Uint8Array) => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
};
const digest = async (algorithm: "SHA-256" | "SHA-512", data: Uint8Array) => {
  if (!globalThis.crypto?.subtle) {
    throw new FramingError("UNSUPPORTED", "WebCrypto is unavailable.");
  }
  try {
    return new Uint8Array(
      await crypto.subtle.digest(algorithm, data as unknown as BufferSource),
    );
  } catch (cause) {
    throw new FramingError("RUNTIME", "WebCrypto digest failed.", { cause });
  }
};
const hmac = async (keyBytes: Uint8Array, data: Uint8Array) => {
  if (!globalThis.crypto?.subtle) {
    throw new FramingError("UNSUPPORTED", "WebCrypto is unavailable.");
  }
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      keyBytes as unknown as BufferSource,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    return new Uint8Array(
      await crypto.subtle.sign("HMAC", key, data as unknown as BufferSource),
    );
  } catch (cause) {
    throw new FramingError("RUNTIME", "WebCrypto HMAC failed.", { cause });
  }
};
/** Parse a serialized KDBX4 header; the existing bounded header parser validates field/KDF metadata. */
export function parseOuterHeader(bytes: Uint8Array): Kdbx4Header {
  let header: Kdbx4Header;
  try {
    header = readKdbx4Header(bytes);
  } catch (cause) {
    const code = cause instanceof Error && "code" in cause
      ? String((cause as { code: unknown }).code)
      : "";
    const mapped: FramingErrorCode = code === "TRUNCATED_HEADER"
      ? "TRUNCATED"
      : code === "HEADER_LIMIT"
      ? "LIMIT"
      : code === "UNSUPPORTED_HEADER"
      ? "UNSUPPORTED"
      : "MALFORMED";
    throw new FramingError(mapped, "Invalid KDBX4 outer header.", { cause });
  }
  if (header.bytesRead !== bytes.length) {
    throw new FramingError("MALFORMED", "Trailing bytes after outer header.");
  }
  return header;
}
export interface OuterHeaderFields {
  readonly header: Kdbx4Header;
  readonly masterSeed: Uint8Array;
  readonly encryptionIv: Uint8Array;
  readonly kdfDictionary: Uint8Array;
  readonly rawHeader: Uint8Array;
  /** Unknown and obsolete fields are retained byte-for-byte; callers must not drop these when saving. */
  readonly preservedFields: readonly {
    readonly id: number;
    readonly value: Uint8Array;
  }[];
  /** Offset immediately after the outer-header terminator in a larger KDBX file buffer. */
  readonly bytesRead: number;
}
/**
 * Extract authenticated-header inputs from a complete or partial KDBX4 buffer.
 * Returns independent copies, rejects duplicate IDs, and preserves unknown or obsolete
 * fields byte-for-byte. `bytesRead` points just after the outer header, before KDBX4
 * header hash/HMAC and payload. Inputs are capped at the 1 MiB header limit.
 */
export function extractOuterHeaderFields(
  fileBytes: Uint8Array,
): OuterHeaderFields {
  if (!(fileBytes instanceof Uint8Array) || fileBytes.length < 12) {
    throw new FramingError("TRUNCATED", "Outer header prefix is truncated.");
  }
  const maxHeader = 1024 * 1024;
  const fields = new Map<number, Uint8Array>();
  let offset = 12;
  while (true) {
    if (offset + 5 > fileBytes.length) {
      throw new FramingError("TRUNCATED", "Outer header field is truncated.");
    }
    const id = fileBytes[offset++];
    const signedLength = new DataView(
      fileBytes.buffer,
      fileBytes.byteOffset + offset,
      4,
    ).getInt32(0, true);
    offset += 4;
    if (signedLength < 0) {
      throw new FramingError(
        "MALFORMED",
        "Negative outer-header field length.",
      );
    }
    const length = signedLength;
    if (
      length > maxHeader || offset + length > fileBytes.length ||
      offset + length > maxHeader
    ) {
      throw new FramingError(
        length > maxHeader || offset + length > maxHeader
          ? "LIMIT"
          : "TRUNCATED",
        "Invalid outer-header field length.",
      );
    }
    if (id !== 0 && fields.has(id)) {
      throw new FramingError("MALFORMED", "Duplicate outer-header field.");
    }
    const value = copyRange(fileBytes, offset, offset + length);
    offset += length;
    if (id === 0) {
      if (!equal(value, Uint8Array.of(13, 10, 13, 10))) {
        throw new FramingError("MALFORMED", "Invalid outer-header terminator.");
      }
      break;
    }
    fields.set(id, value);
    if (offset > maxHeader) {
      throw new FramingError("LIMIT", "Outer header exceeds limit.");
    }
  }
  const rawHeader = copyRange(fileBytes, 0, offset);
  const header = parseOuterHeader(rawHeader);
  const required = (id: number, label: string) => {
    const value = fields.get(id);
    if (!value) throw new FramingError("MALFORMED", `Missing ${label} field.`);
    return copyBytes(value);
  };
  const known = new Set([2, 3, 4, 7, 11]);
  const preservedFields = [...fields].filter(([id]) => !known.has(id)).map((
    [id, value],
  ) => ({
    id,
    value: copyBytes(value),
  }));
  return {
    header,
    masterSeed: required(4, "master seed"),
    encryptionIv: required(7, "encryption IV"),
    kdfDictionary: required(11, "KDF dictionary"),
    rawHeader,
    preservedFields,
    bytesRead: offset,
  };
}
/**
 * Serialize required KDBX4 fields and optionally retained unknown fields.
 * Omitting `preservedFields` is an explicit choice to discard unknown/obsolete metadata.
 * `kdfDictionary` is already encoded VariantDictionary data; total header size is capped at 1 MiB.
 */
export function serializeOuterHeader(
  input: {
    version: "4.0" | "4.1";
    cipher: "aes-256-cbc" | "chacha20";
    compression: "none" | "gzip";
    masterSeed: Uint8Array;
    encryptionIv: Uint8Array;
    kdfDictionary: Uint8Array;
    /** Preserved unknown/obsolete fields from extraction; omitting them explicitly accepts loss. */
    preservedFields?: readonly {
      readonly id: number;
      readonly value: Uint8Array;
    }[];
  },
): Uint8Array {
  if (!input || typeof input !== "object") {
    throw new FramingError("MALFORMED", "Outer header options are required.");
  }
  if (
    !["4.0", "4.1"].includes(input.version) ||
    !["aes-256-cbc", "chacha20"].includes(input.cipher) ||
    !["none", "gzip"].includes(input.compression)
  ) {
    throw new FramingError("UNSUPPORTED", "Unsupported outer header option.");
  }
  if (
    !(input.masterSeed instanceof Uint8Array) ||
    !(input.encryptionIv instanceof Uint8Array) ||
    !(input.kdfDictionary instanceof Uint8Array)
  ) {
    throw new FramingError("MALFORMED", "Outer header fields must be bytes.");
  }
  const aes = Uint8Array.of(
      0x31,
      0xc1,
      0xf2,
      0xe6,
      0xbf,
      0x71,
      0x43,
      0x50,
      0xbe,
      0x58,
      0x05,
      0x21,
      0x6a,
      0xfc,
      0x5a,
      0xff,
    ),
    chacha = Uint8Array.of(
      0xd6,
      0x03,
      0x8a,
      0x2b,
      0x8b,
      0x6f,
      0x4c,
      0xb5,
      0xa5,
      0x24,
      0x33,
      0x9a,
      0x31,
      0xdb,
      0xb5,
      0x9a,
    );
  if (
    input.masterSeed.length !== 32 ||
    input.encryptionIv.length !== (input.cipher === "aes-256-cbc" ? 16 : 12)
  ) {
    throw new FramingError(
      "MALFORMED",
      "Invalid outer header seed or IV length.",
    );
  }
  const preserved = input.preservedFields ?? [];
  if (!Array.isArray(preserved)) {
    throw new FramingError("MALFORMED", "Preserved fields must be an array.");
  }
  const usedIds = new Set([0, 2, 3, 4, 7, 11]);
  let preservedLength = 0;
  for (const field of preserved) {
    if (
      !Number.isInteger(field.id) || field.id < 1 || field.id > 255 ||
      usedIds.has(field.id)
    ) {
      throw new FramingError(
        "MALFORMED",
        "Invalid or duplicate preserved outer-header field.",
      );
    }
    if (
      !(field.value instanceof Uint8Array) ||
      field.value.length > DEFAULT_HEADER_MAX
    ) {
      throw new FramingError(
        "LIMIT",
        "Preserved outer-header field exceeds limit.",
      );
    }
    usedIds.add(field.id);
    preservedLength += 5 + field.value.length;
    if (preservedLength > DEFAULT_HEADER_MAX) {
      throw new FramingError("LIMIT", "Outer header exceeds limit.");
    }
  }
  const totalLength = 12 + 5 * 5 + 16 + 4 + 9 + input.masterSeed.length +
    input.encryptionIv.length + input.kdfDictionary.length +
    preservedLength;
  if (
    input.kdfDictionary.length > DEFAULT_HEADER_MAX ||
    totalLength > DEFAULT_HEADER_MAX
  ) {
    throw new FramingError("LIMIT", "Outer header exceeds limit.");
  }
  const head = new Uint8Array(12), view = new DataView(head.buffer);
  view.setUint32(0, 0x9aa2d903, true);
  view.setUint32(4, 0xb54bfb67, true);
  view.setUint32(8, input.version === "4.0" ? 0x40000 : 0x40001, true);
  const fields = [
    [2, input.cipher === "aes-256-cbc" ? aes : chacha],
    [3, u32(input.compression === "none" ? 0 : 1)],
    [4, input.masterSeed],
    [7, input.encryptionIv],
    [11, input.kdfDictionary],
  ] as const;
  const parts = [head];
  for (const [id, value] of fields) {
    parts.push(cat(Uint8Array.of(id), u32(value.length), value));
  }
  for (const field of preserved) {
    parts.push(
      cat(Uint8Array.of(field.id), u32(field.value.length), field.value),
    );
  }
  parts.push(Uint8Array.of(0, 4, 0, 0, 0, 13, 10, 13, 10));
  const out = concatParts(parts);
  parseOuterHeader(out);
  return out;
}
/** Add the KDBX4 header SHA-256 and keyed HMAC. Key is 64-byte derived HMAC base material. */
export async function authenticateHeader(
  header: Uint8Array,
  hmacBaseKey: Uint8Array,
): Promise<Uint8Array> {
  if (!(header instanceof Uint8Array) || header.length > DEFAULT_HEADER_MAX) {
    throw new FramingError("LIMIT", "Outer header exceeds limit.");
  }
  if (!(hmacBaseKey instanceof Uint8Array) || hmacBaseKey.length !== 64) {
    throw new FramingError("MALFORMED", "HMAC base key must contain 64 bytes.");
  }
  parseOuterHeader(header);
  header = copyBytes(header);
  hmacBaseKey = copyBytes(hmacBaseKey);
  const key = await digest(
    "SHA-512",
    cat(new Uint8Array(8).fill(255), hmacBaseKey),
  );
  return cat(header, await digest("SHA-256", header), await hmac(key, header));
}
/** Verify both KDBX4 header authenticators before parsing and returning the header. */
export async function verifyAuthenticatedHeader(
  framed: Uint8Array,
  hmacBaseKey: Uint8Array,
): Promise<{ header: Kdbx4Header; bytes: Uint8Array }> {
  if (!(framed instanceof Uint8Array)) {
    throw new FramingError("MALFORMED", "Expected KDBX bytes.");
  }
  if (framed.length < 76) {
    throw new FramingError("TRUNCATED", "Authenticated header is truncated.");
  }
  if (!(hmacBaseKey instanceof Uint8Array) || hmacBaseKey.length !== 64) {
    throw new FramingError("MALFORMED", "HMAC base key must contain 64 bytes.");
  }
  const extracted = extractOuterHeaderFields(framed);
  const bytes = extracted.rawHeader;
  const headerHashOffset = extracted.bytesRead;
  if (framed.length < headerHashOffset + 64) {
    throw new FramingError("TRUNCATED", "Authenticated header is truncated.");
  }
  const suppliedHash = copyRange(
    framed,
    headerHashOffset,
    headerHashOffset + 32,
  );
  const suppliedMac = copyRange(
    framed,
    headerHashOffset + 32,
    headerHashOffset + 64,
  );
  hmacBaseKey = copyBytes(hmacBaseKey);
  const header = extracted.header;
  if (
    !equal(
      suppliedHash,
      await digest("SHA-256", bytes),
    )
  ) {
    throw new FramingError("AUTHENTICATION", "Header hash validation failed.");
  }
  const expected = await authenticateHeader(bytes, hmacBaseKey);
  if (
    !equal(
      suppliedMac,
      expected.subarray(bytes.length + 32, bytes.length + 64),
    )
  ) {
    throw new FramingError("AUTHENTICATION", "Header HMAC validation failed.");
  }
  return { header, bytes: copyBytes(bytes) };
}
async function blockTag(
  index: bigint,
  block: Uint8Array,
  base: Uint8Array,
): Promise<Uint8Array> {
  if (base.length !== 64) {
    throw new FramingError("MALFORMED", "HMAC base key must contain 64 bytes.");
  }
  return hmac(
    await digest("SHA-512", cat(u64(index), base)),
    cat(u64(index), u32(block.length), block),
  );
}
/** Serialize sequential indexed KDBX HMAC blocks, including a tagged empty end block. */
export async function writeHmacBlocks(
  data: Uint8Array,
  base: Uint8Array,
  limits: Limits = {},
): Promise<Uint8Array> {
  if (!(data instanceof Uint8Array) || !(base instanceof Uint8Array)) {
    throw new FramingError("MALFORMED", "Expected byte arrays.");
  }
  const max = limits.maxBytes ?? DEFAULT_MAX,
    size = limits.blockSize ?? 1024 * 1024,
    maxBlock = limits.maxBlockBytes ?? 1024 * 1024,
    count = limits.maxBlocks ?? 65536;
  if (
    !Number.isSafeInteger(max) || max < 0 || !Number.isSafeInteger(count) ||
    count < 0 || !Number.isSafeInteger(max + 36 * (count + 1)) ||
    data.length > max
  ) {
    throw new FramingError("LIMIT", "Payload limit exceeded.");
  }
  if (
    !Number.isSafeInteger(size) || size < 1 || size > 0xffffffff ||
    !Number.isSafeInteger(maxBlock) || maxBlock < 1 || size > maxBlock
  ) {
    throw new FramingError("LIMIT", "Invalid block size.");
  }
  if (base.length !== 64) {
    throw new FramingError("MALFORMED", "HMAC base key must contain 64 bytes.");
  }
  const blockCount = Math.ceil(data.length / size);
  if (blockCount > count) {
    throw new FramingError("LIMIT", "Block count exceeded.");
  }
  data = copyBytes(data);
  base = copyBytes(base);
  const parts: Uint8Array[] = [];
  try {
    let i = 0n;
    for (let p = 0; p < data.length; p += size) {
      limits.checkpoint?.();
      if (Number(i) >= count) {
        throw new FramingError("LIMIT", "Block count exceeded.");
      }
      const b = data.subarray(p, Math.min(p + size, data.length));
      parts.push(await blockTag(i++, b, base), u32(b.length), b);
      limits.checkpoint?.();
    }
    limits.checkpoint?.();
    parts.push(await blockTag(i, new Uint8Array(), base), u32(0));
    return concatParts(parts);
  } finally {
    wipe(data, base);
    for (const part of parts) {
      if (part.buffer !== data.buffer) wipe(part);
    }
  }
}
/** Verify every tag/length and required terminal block before yielding payload bytes. */
export async function readHmacBlocks(
  data: Uint8Array,
  base: Uint8Array,
  limits: Limits = {},
): Promise<Uint8Array> {
  if (!(data instanceof Uint8Array) || !(base instanceof Uint8Array)) {
    throw new FramingError("MALFORMED", "Expected byte arrays.");
  }
  const max = limits.maxBytes ?? DEFAULT_MAX,
    maxBlock = limits.maxBlockBytes ?? 1024 * 1024,
    count = limits.maxBlocks ?? 65536;
  if (
    !Number.isSafeInteger(max) || max < 0 || !Number.isSafeInteger(count) ||
    count < 0 || !Number.isSafeInteger(max + 36 * (count + 1)) ||
    !Number.isSafeInteger(maxBlock) || maxBlock < 1
  ) {
    throw new FramingError("LIMIT", "Invalid HMAC block limits.");
  }
  if (data.length > max + 36 * (count + 1)) {
    throw new FramingError("LIMIT", "Framed payload limit exceeded.");
  }
  if (base.length !== 64) {
    throw new FramingError("MALFORMED", "HMAC base key must contain 64 bytes.");
  }
  data = copyBytes(data);
  base = copyBytes(base);
  const parts: Uint8Array[] = [];
  try {
    let p = 0, i = 0, total = 0;
    while (p < data.length) {
      limits.checkpoint?.();
      if (p + 36 > data.length) {
        throw new FramingError("TRUNCATED", "HMAC block header truncated.");
      }
      const tag = data.subarray(p, p + 32), n = get32(data, p + 32);
      p += 36;
      if (n > maxBlock) {
        throw new FramingError("LIMIT", "HMAC block exceeds limit.");
      }
      if (n > data.length - p) {
        throw new FramingError("TRUNCATED", "HMAC block truncated.");
      }
      const b = data.subarray(p, p + n);
      p += n;
      if (!equal(tag, await blockTag(BigInt(i), b, base))) {
        throw new FramingError(
          "AUTHENTICATION",
          "Payload HMAC validation failed.",
        );
      }
      limits.checkpoint?.();
      if (n === 0) {
        if (p !== data.length) {
          throw new FramingError(
            "MALFORMED",
            "Trailing bytes after terminal block.",
          );
        }
        return concatParts(parts);
      }
      if (i++ >= count || n > max - total) {
        throw new FramingError("LIMIT", "Payload bounds exceeded.");
      }
      total += n;
      parts.push(b);
    }
    throw new FramingError("TRUNCATED", "Missing HMAC end block.");
  } finally {
    wipe(data, base);
  }
}
export interface InnerBinary {
  readonly data: Uint8Array;
  readonly protected: boolean;
}
/** Serialize KDBX inner stream metadata and attachment records using the same field and aggregate bounds as the parser. */
export function serializeInnerHeader(
  streamId: 2 | 3,
  streamKey: Uint8Array,
  binaries: readonly InnerBinary[] = [],
  maximum = DEFAULT_MAX,
  maxRecords = 1 << 20,
  maxFieldBytes = DEFAULT_HEADER_MAX,
): Uint8Array {
  if (streamId !== 2 && streamId !== 3) {
    throw new FramingError("UNSUPPORTED", "Unsupported inner stream ID.");
  }
  if (!(streamKey instanceof Uint8Array) || !streamKey.length) {
    throw new FramingError("MALFORMED", "Inner key is empty.");
  }
  if (!Number.isSafeInteger(maximum) || maximum < 0) {
    throw new FramingError("LIMIT", "Invalid inner-header limit.");
  }
  if (
    !Number.isSafeInteger(maxRecords) || maxRecords < 0 ||
    binaries.length > maxRecords || !Number.isSafeInteger(maxFieldBytes) ||
    maxFieldBytes < 4
  ) {
    throw new FramingError("LIMIT", "Inner attachment count exceeds limit.");
  }
  let binaryBytes = 0;
  let outputLength = 19 + streamKey.length;
  if (streamKey.length > maxFieldBytes) {
    throw new FramingError("LIMIT", "Inner stream key exceeds field limit.");
  }
  for (const item of binaries) {
    if (!(item.data instanceof Uint8Array)) {
      throw new FramingError("MALFORMED", "Inner attachment must be bytes.");
    }
    if (
      item.data.length > maximum - binaryBytes ||
      item.data.length + 1 > maxFieldBytes
    ) {
      throw new FramingError("LIMIT", "Attachment limit exceeded.");
    }
    binaryBytes += item.data.length;
    outputLength += item.data.length + 6;
    if (outputLength > maximum) {
      throw new FramingError("LIMIT", "Inner header exceeds limit.");
    }
  }
  if (outputLength > maximum) {
    throw new FramingError("LIMIT", "Inner header exceeds limit.");
  }
  const result = new Uint8Array(outputLength);
  const view = new DataView(result.buffer);
  let offset = 0;
  const writeFieldHeader = (id: number, length: number) => {
    result[offset++] = id;
    view.setUint32(offset, length, true);
    offset += 4;
  };
  writeFieldHeader(1, 4);
  view.setUint32(offset, streamId, true);
  offset += 4;
  writeFieldHeader(2, streamKey.length);
  result.set(streamKey, offset);
  offset += streamKey.length;
  for (const item of binaries) {
    writeFieldHeader(3, item.data.length + 1);
    result[offset++] = item.protected ? 1 : 0;
    result.set(item.data, offset);
    offset += item.data.length;
  }
  writeFieldHeader(0, 0);
  return result;
}
/** Parse inner header and attachments, allowing record ordering but requiring stream metadata by the terminator. */
export function parseInnerHeader(
  data: Uint8Array,
  maximum = DEFAULT_MAX,
  maxRecords = 1 << 20,
  maxFieldBytes = DEFAULT_HEADER_MAX,
): {
  streamId: 2 | 3;
  streamKey: Uint8Array;
  binaries: InnerBinary[];
  bytesRead: number;
} {
  if (!(data instanceof Uint8Array)) {
    throw new FramingError("MALFORMED", "Expected inner-header bytes.");
  }
  if (
    !Number.isSafeInteger(maximum) || maximum < 0 ||
    !Number.isSafeInteger(maxRecords) || maxRecords < 0 ||
    !Number.isSafeInteger(maxFieldBytes) || maxFieldBytes < 1
  ) {
    throw new FramingError("LIMIT", "Invalid inner-header limit.");
  }
  data = copyBytes(data);
  try {
  if (data.length > maximum) {
    throw new FramingError("LIMIT", "Inner header exceeds limit.");
  }
  let p = 0, id: number | undefined, key: Uint8Array | undefined, total = 0;
  const binaries: InnerBinary[] = [];
  while (p < data.length) {
    if (p + 5 > data.length) {
      throw new FramingError("TRUNCATED", "Inner field header truncated.");
    }
    const fieldId = data[p++], n = get32(data, p);
    p += 4;
    if (n > maxFieldBytes || n > data.length - p) {
      throw new FramingError(
        n > data.length - p ? "TRUNCATED" : "LIMIT",
        "Invalid inner field length.",
      );
    }
    const v = data.subarray(p, p + n);
    p += n;
    if (fieldId === 0) {
      if (n || id === undefined || !key) {
        throw new FramingError(
          "MALFORMED",
          "Invalid inner terminator or missing stream metadata.",
        );
      }
      return { streamId: id as 2 | 3, streamKey: key, binaries, bytesRead: p };
    }
    if (fieldId === 1) {
      if (n !== 4) {
        throw new FramingError("MALFORMED", "Invalid stream ID field.");
      }
      id = get32(v, 0);
      if (id !== 2 && id !== 3) {
        throw new FramingError("UNSUPPORTED", "Unsupported inner stream ID.");
      }
    } else if (fieldId === 2) {
      if (!n) {
        throw new FramingError("MALFORMED", "Invalid stream key field.");
      }
      key = copyBytes(v);
    } else if (fieldId === 3) {
      if (!n || n - 1 > maximum - total) {
        throw new FramingError("MALFORMED", "Invalid attachment record.");
      }
      total += n - 1;
      if (binaries.length >= maxRecords) {
        throw new FramingError("LIMIT", "Attachment count exceeds limit.");
      }
      binaries.push({
        protected: (v[0] & 1) !== 0,
        data: copyRange(v, 1, v.length),
      });
    } else {
      throw new FramingError("UNSUPPORTED", "Unknown inner-header field.");
    }
  }
  throw new FramingError("TRUNCATED", "Missing inner header terminator.");
  } finally {
    // The owned copy (decrypted XML + stream key + attachments) is wiped on
    // every path; returned key/binaries are independent copies.
    wipe(data);
  }
}
function byteStream(data: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(c) {
      c.enqueue(data);
      c.close();
    },
  });
}
/** Compress using platform gzip streams; none returns an independent copy. */
export async function compressPayload(
  data: Uint8Array,
  compression: "none" | "gzip",
  maximum = DEFAULT_MAX,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  if (!(data instanceof Uint8Array)) {
    throw new FramingError("MALFORMED", "Expected payload bytes.");
  }
  if (!Number.isSafeInteger(maximum) || maximum < 0 || data.length > maximum) {
    throw new FramingError("LIMIT", "Compression input exceeds limit.");
  }
  if (compression !== "none" && compression !== "gzip") {
    throw new FramingError("UNSUPPORTED", "Unsupported compression mode.");
  }
  checkSignal(signal);
  data = copyBytes(data);
  if (compression === "none") {
    try {
      checkSignal(signal);
      return copyBytes(data);
    } finally {
      wipe(data);
    }
  }
  if (typeof CompressionStream === "undefined") {
    wipe(data);
    throw new FramingError("UNSUPPORTED", "Gzip compression is unavailable.");
  }
  const parts: Uint8Array[] = [];
  let total = 0;
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let output: Uint8Array | undefined;
  let complete = false;
  try {
    reader = byteStream(data).pipeThrough(
      new CompressionStream("gzip") as unknown as ReadableWritablePair<
        Uint8Array,
        Uint8Array
      >,
      { signal },
    ).getReader();
    while (true) {
      checkSignal(signal);
      const r = await reader.read();
      if (r.done) break;
      parts.push(r.value);
      checkSignal(signal);
      if (r.value.length > maximum - total) {
        throw new FramingError("LIMIT", "Compressed payload exceeds limit.");
      }
      total += r.value.length;
    }
    output = concatParts(parts);
    complete = true;
    return output;
  } catch (cause) {
    if (signal?.aborted) {
      throw new FramingError("CANCELLED", "KDBX framing operation cancelled.", { cause });
    }
    if (cause instanceof FramingError) throw cause;
    throw new FramingError("RUNTIME", "Gzip compression failed.", { cause });
  } finally {
    if (reader !== undefined) {
      if (!complete) {
        try {
          await reader.cancel();
        } catch {
          // Preserve the operation's original failure.
        }
      }
      try {
        reader.releaseLock();
      } catch {
        // Reader cleanup must not prevent owned-buffer wiping.
      }
    }
    wipe(data);
    for (const part of parts) wipe(part);
    if (!complete && output !== undefined) wipe(output);
  }
}
/** Decompress gzip with an output ceiling; none validates and copies input. */
export async function decompressPayload(
  data: Uint8Array,
  compression: "none" | "gzip",
  maximum = DEFAULT_MAX,
  maxInput = DEFAULT_MAX,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  if (!(data instanceof Uint8Array)) {
    throw new FramingError("MALFORMED", "Expected payload bytes.");
  }
  if (
    !Number.isSafeInteger(maximum) || maximum < 0 ||
    !Number.isSafeInteger(maxInput) || maxInput < 0
  ) {
    throw new FramingError("LIMIT", "Invalid decompression limit.");
  }
  if (data.length > maxInput) {
    throw new FramingError("LIMIT", "Compressed input exceeds limit.");
  }
  if (compression !== "none" && compression !== "gzip") {
    throw new FramingError("UNSUPPORTED", "Unsupported compression mode.");
  }
  checkSignal(signal);
  data = copyBytes(data);
  if (compression === "none") {
    try {
      if (data.length > maximum) {
        throw new FramingError("LIMIT", "Payload exceeds limit.");
      }
      checkSignal(signal);
      return copyBytes(data);
    } finally {
      wipe(data);
    }
  }
  if (typeof DecompressionStream === "undefined") {
    wipe(data);
    throw new FramingError("UNSUPPORTED", "Gzip decompression is unavailable.");
  }
  const parts: Uint8Array[] = [];
  let total = 0;
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let output: Uint8Array | undefined;
  let complete = false;
  try {
    reader = byteStream(data).pipeThrough(
      new DecompressionStream("gzip") as unknown as ReadableWritablePair<
        Uint8Array,
        Uint8Array
      >,
      { signal },
    ).getReader();
    while (true) {
      checkSignal(signal);
      const r = await reader.read();
      if (r.done) break;
      parts.push(r.value);
      checkSignal(signal);
      if (r.value.length > maximum - total) {
        throw new FramingError("LIMIT", "Decompressed payload exceeds limit.");
      }
      total += r.value.length;
    }
    output = concatParts(parts);
    complete = true;
    return output;
  } catch (e) {
    if (signal?.aborted) {
      throw new FramingError("CANCELLED", "KDBX framing operation cancelled.", { cause: e });
    }
    if (e instanceof FramingError) throw e;
    if (e instanceof TypeError) {
      throw new FramingError("MALFORMED", "Invalid gzip payload.", {
        cause: e,
      });
    }
    throw new FramingError("RUNTIME", "Gzip decompression failed.", {
      cause: e,
    });
  } finally {
    if (reader !== undefined) {
      if (!complete) {
        try {
          await reader.cancel();
        } catch {
          // Preserve the operation's original failure.
        }
      }
      try {
        reader.releaseLock();
      } catch {
        // Reader cleanup must not prevent owned-buffer wiping.
      }
    }
    wipe(data);
    for (const part of parts) wipe(part);
    if (!complete && output !== undefined) wipe(output);
  }
}
