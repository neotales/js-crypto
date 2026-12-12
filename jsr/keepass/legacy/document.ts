import { aesCbcDecrypt, aesCbcEncrypt, aesKdf } from "@neotales/crypto";
import {
  DEFAULT_LEGACY_LIMITS,
  type Kdbx3Header,
  LegacyCodecError,
  type LegacyLimits,
  readHashedBlocks,
  readKdbx3Header,
  readStreamStart,
  writeHashedBlocks,
  writeKdbx3Header,
} from "./codec.ts";

export interface LegacyDocumentLimits extends LegacyLimits {
  readonly maxAesKdfRounds: number;
  readonly maxGzipBytes: number;
}

export const DEFAULT_LEGACY_DOCUMENT_LIMITS: LegacyDocumentLimits = {
  ...DEFAULT_LEGACY_LIMITS,
  maxAesKdfRounds: 1_000_000,
  maxGzipBytes: 64 * 1024 * 1024,
};

export interface LegacyDocument {
  readonly version: "3.0" | "3.1";
  /** XML bytes after decompression; returned as an owned copy. */
  readonly xml: Uint8Array;
  /** Parsed, public-format inner-stream settings. Byte arrays are owned copies. */
  readonly innerStream: {
    readonly id: number;
    readonly key: Uint8Array;
    readonly startBytes: Uint8Array;
  };
  readonly unknownHeaderFields: readonly {
    readonly id: number;
    readonly value: Uint8Array;
  }[];
  readonly compression: 0 | 1;
  readonly transformRounds: bigint;
}

export interface LegacySaveOptions {
  /** A 32-byte KeePass composite key, supplied by the caller. */
  readonly compositeKey: Uint8Array;
  /** Transform seed, master seed and CBC IV are caller-controlled synthetic or application data. */
  readonly masterSeed: Uint8Array;
  readonly transformSeed: Uint8Array;
  readonly transformRounds: number;
  readonly iv: Uint8Array;
  readonly innerStreamKey: Uint8Array;
  readonly streamStartBytes: Uint8Array;
  readonly innerStreamId: number;
  readonly compression: 0 | 1;
  readonly blockBytes: number;
  /** Unknown header fields preserved verbatim when explicitly supplied. */
  readonly unknownHeaderFields?: readonly {
    readonly id: number;
    readonly value: Uint8Array;
  }[];
}

/** Reads KDBX 3.0/3.1 AES-CBC documents using caller-supplied composite bytes.
 * It verifies the stream-start marker, hashed blocks, bounded decompression,
 * and XML `HeaderHash` binding. It is not an authentication oracle: legacy
 * CBC/hashed-block framing is not cryptographic authentication. */
export async function readLegacyDocument(
  input: Uint8Array,
  compositeKey: Uint8Array,
  overrides: Partial<LegacyDocumentLimits> = {},
): Promise<LegacyDocument> {
  const limits = documentLimits(overrides);
  if (input.length > limits.maxInputBytes) {
    limit("KDBX input exceeds the configured limit.");
  }
  const source = new Uint8Array(input);
  const composite = new Uint8Array(compositeKey);
  const header = readKdbx3Header(source, limits);
  if (!equal(header.cipher, AES_CIPHER)) {
    unsupported("Only KDBX 3 AES-256-CBC is supported.");
  }
  if (header.transformRounds > BigInt(limits.maxAesKdfRounds)) {
    limit("KDBX AES-KDF rounds exceed the configured limit.");
  }
  if (header.transformRounds === 0n) {
    malformed("KDBX AES-KDF rounds must be positive.");
  }
  if (compositeKey.length !== 32) {
    malformed("Composite key must be exactly 32 bytes.");
  }
  const encrypted = source.subarray(header.bytesRead);
  if (encrypted.length === 0 || encrypted.length % 16 !== 0) {
    malformed("KDBX AES-CBC payload length is invalid.");
  }
  let transformed: Uint8Array;
  try {
    transformed = await aesKdf(
      composite,
      new Uint8Array(header.transformSeed),
      Number(header.transformRounds),
    );
  } finally {
    wipe(composite);
  }
  const cipherKey = await digest(concat(header.masterSeed, transformed));
  wipe(transformed);
  let plaintext: Uint8Array;
  const aesKey = new Uint8Array(cipherKey);
  const aesIv = new Uint8Array(header.iv);
  const ciphertext = new Uint8Array(encrypted);
  try {
    plaintext = await aesCbcDecrypt(aesKey, aesIv, ciphertext);
  } catch {
    throw new LegacyCodecError(
      "MALFORMED",
      "KDBX AES-CBC payload could not be decoded.",
    );
  } finally {
    wipe(cipherKey, aesKey, aesIv, ciphertext);
  }
  let framed: Uint8Array;
  try {
    framed = readStreamStart(plaintext, header.streamStartBytes);
  } finally {
    wipe(plaintext);
  }
  const compressedOrXml = await readHashedBlocks(framed, limits);
  wipe(framed);
  const xml = header.compression === 1
    ? await decompressGzip(compressedOrXml, limits.maxGzipBytes)
    : compressedOrXml.slice();
  wipe(compressedOrXml);
  if (xml.length > limits.maxGzipBytes) {
    wipe(xml);
    limit("KDBX XML exceeds the configured limit.");
  }
  const headerHash = await digest(source.subarray(0, header.bytesRead));
  try {
    verifyXmlHeaderHash(xml, headerHash);
  } finally {
    wipe(headerHash);
  }
  return {
    version: header.version,
    xml,
    innerStream: {
      id: header.innerStreamId,
      key: header.innerStreamKey.slice(),
      startBytes: header.streamStartBytes.slice(),
    },
    unknownHeaderFields: header.unknownFields.map(({ id, value }) => ({
      id,
      value: new Uint8Array(value),
    })),
    compression: header.compression,
    transformRounds: header.transformRounds,
  };
}

/** Writes an explicitly KDBX 3.1 AES-KDF/AES-CBC document. No random values
 * are generated and no legacy-vs-modern format selection is implicit. Input
 * XML must contain exactly one `<HeaderHash>` element; its text is replaced
 * with SHA-256 of the emitted header. */
export async function writeLegacyDocument(
  xml: Uint8Array,
  options: LegacySaveOptions,
  overrides: Partial<LegacyDocumentLimits> = {},
): Promise<Uint8Array> {
  const limits = documentLimits(overrides);
  if (xml.length > limits.maxGzipBytes) {
    limit("KDBX XML exceeds the configured limit.");
  }
  if (options.compositeKey.length !== 32) {
    malformed("Composite key must be exactly 32 bytes.");
  }
  if (
    !Number.isSafeInteger(options.transformRounds) ||
    options.transformRounds < 1 ||
    options.transformRounds > limits.maxAesKdfRounds
  ) {
    limit("Invalid KDBX AES-KDF rounds.");
  }
  if (options.compression !== 0 && options.compression !== 1) {
    unsupported("Unsupported KDBX compression.");
  }
  const xmlSnapshot = new Uint8Array(xml);
  const composite = new Uint8Array(options.compositeKey);
  const masterSeed = new Uint8Array(options.masterSeed);
  const transformSeed = new Uint8Array(options.transformSeed);
  const iv = new Uint8Array(options.iv);
  const innerStreamKey = new Uint8Array(options.innerStreamKey);
  const streamStartBytes = new Uint8Array(options.streamStartBytes);
  const header: Omit<Kdbx3Header, "bytesRead" | "unknownFields"> & {
    unknownFields?: LegacySaveOptions["unknownHeaderFields"];
  } = {
    version: "3.1",
    cipher: AES_CIPHER.slice(),
    compression: options.compression,
    masterSeed,
    transformSeed,
    transformRounds: BigInt(options.transformRounds),
    iv,
    innerStreamKey,
    streamStartBytes,
    innerStreamId: options.innerStreamId,
    unknownFields: options.unknownHeaderFields,
  };
  const headerBytes = writeKdbx3Header(header, limits);
  if (headerBytes.length > limits.maxHeaderBytes) {
    limit("KDBX header exceeds the configured limit.");
  }
  const headerHash = await digest(headerBytes);
  const boundXml = bindXmlHeaderHash(xmlSnapshot, headerHash);
  wipe(headerHash);
  let payload = options.compression === 1
    ? await compressGzip(boundXml)
    : boundXml.slice();
  wipe(boundXml);
  if (payload.length > limits.maxPayloadBytes) {
    wipe(payload);
    limit("KDBX payload exceeds the configured limit.");
  }
  const blocks = await writeHashedBlocks(payload, options.blockBytes, limits);
  wipe(payload);
  const plain = concat(streamStartBytes, blocks);
  wipe(blocks);
  let transformed: Uint8Array;
  try {
    transformed = await aesKdf(
      composite,
      transformSeed,
      options.transformRounds,
    );
  } finally {
    wipe(composite);
  }
  const cipherKey = await digest(concat(masterSeed, transformed));
  wipe(transformed);
  let encrypted: Uint8Array;
  const aesKey = new Uint8Array(cipherKey);
  const aesIv = new Uint8Array(iv);
  const aesPlaintext = new Uint8Array(plain);
  try {
    encrypted = await aesCbcEncrypt(aesKey, aesIv, aesPlaintext);
  } finally {
    wipe(cipherKey, aesKey, aesIv, plain, aesPlaintext);
  }
  const output = concat(headerBytes, encrypted);
  wipe(encrypted);
  if (output.length > limits.maxInputBytes) {
    wipe(output);
    limit("KDBX output exceeds the configured limit.");
  }
  return output;
}

const AES_CIPHER = Uint8Array.of(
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
);
const HEADER_HASH_OPEN = new TextEncoder().encode("<HeaderHash>");
const HEADER_HASH_CLOSE = new TextEncoder().encode("</HeaderHash>");
const BASE64 =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function documentLimits(
  overrides: Partial<LegacyDocumentLimits>,
): LegacyDocumentLimits {
  const result = { ...DEFAULT_LEGACY_DOCUMENT_LIMITS, ...overrides };
  if (Object.values(result).some((n) => !Number.isSafeInteger(n) || n <= 0)) {
    limit("KDBX limits must be positive safe integers.");
  }
  return result;
}

function bindXmlHeaderHash(xml: Uint8Array, hash: Uint8Array): Uint8Array {
  const open = findBytes(xml, HEADER_HASH_OPEN);
  if (open < 0) malformed("XML must contain a HeaderHash element.");
  const start = open + HEADER_HASH_OPEN.length;
  const end = findBytes(xml, HEADER_HASH_CLOSE, start);
  if (end < 0 || findBytes(xml, HEADER_HASH_OPEN, start) >= 0) {
    malformed("XML must contain exactly one complete HeaderHash element.");
  }
  const encoded = new TextEncoder().encode(base64(hash));
  return concat(xml.subarray(0, start), encoded, xml.subarray(end));
}

function verifyXmlHeaderHash(xml: Uint8Array, hash: Uint8Array): void {
  const open = findBytes(xml, HEADER_HASH_OPEN);
  if (open < 0) malformed("XML is missing its HeaderHash element.");
  const start = open + HEADER_HASH_OPEN.length;
  const end = findBytes(xml, HEADER_HASH_CLOSE, start);
  if (end < 0 || findBytes(xml, HEADER_HASH_OPEN, start) >= 0) {
    malformed("XML must contain exactly one complete HeaderHash element.");
  }
  const expected = new TextEncoder().encode(base64(hash));
  if (!equal(xml.subarray(start, end), expected)) {
    throw new LegacyCodecError(
      "CHECKSUM",
      "KDBX XML header hash does not match its outer header.",
    );
  }
}

function base64(bytes: Uint8Array): string {
  let result = "";
  for (let offset = 0; offset < bytes.length; offset += 3) {
    const a = bytes[offset],
      hasB = offset + 1 < bytes.length,
      hasC = offset + 2 < bytes.length;
    const b = hasB ? bytes[offset + 1] : 0, c = hasC ? bytes[offset + 2] : 0;
    result += BASE64[a >>> 2];
    result += BASE64[((a & 3) << 4) | (b >>> 4)];
    result += hasB ? BASE64[((b & 15) << 2) | (c >>> 6)] : "=";
    result += hasC ? BASE64[c & 63] : "=";
  }
  return result;
}

function findBytes(source: Uint8Array, needle: Uint8Array, from = 0): number {
  outer: for (let i = from; i <= source.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (source[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

async function compressGzip(input: Uint8Array): Promise<Uint8Array> {
  if (typeof CompressionStream === "undefined") {
    unsupported("GZip compression is unavailable.");
  }
  const stream = new Blob([new Uint8Array(input).buffer]).stream().pipeThrough(
    new CompressionStream("gzip"),
  );
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function decompressGzip(
  input: Uint8Array,
  maximum: number,
): Promise<Uint8Array> {
  if (typeof DecompressionStream === "undefined") {
    unsupported("GZip decompression is unavailable.");
  }
  try {
    const reader = new Blob([new Uint8Array(input).buffer]).stream()
      .pipeThrough(
        new DecompressionStream("gzip"),
      ).getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      while (true) {
        const result = await reader.read();
        if (result.done) break;
        size += result.value.length;
        if (size > maximum) {
          await reader.cancel();
          limit("Decompressed KDBX XML exceeds the configured limit.");
        }
        chunks.push(result.value);
      }
    } finally {
      reader.releaseLock();
    }
    return concat(...chunks);
  } catch (error) {
    if (error instanceof LegacyCodecError) throw error;
    throw new LegacyCodecError("MALFORMED", "KDBX GZip payload is invalid.");
  }
}

async function digest(input: Uint8Array): Promise<Uint8Array> {
  const owned = new Uint8Array(input);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", owned.buffer));
}
function wipe(...values: Uint8Array[]): void {
  for (const value of values) value.fill(0);
}
function concat(...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
function equal(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}
function malformed(message: string): never {
  throw new LegacyCodecError("MALFORMED", message);
}
function unsupported(message: string): never {
  throw new LegacyCodecError("UNSUPPORTED", message);
}
function limit(message: string): never {
  throw new LegacyCodecError("LIMIT", message);
}
