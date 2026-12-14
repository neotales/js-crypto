import { asciiBytes } from "../text.ts";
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

/** Resource limits for encrypted legacy documents. */
export interface LegacyDocumentLimits extends LegacyLimits {
  /** Maximum AES-KDF rounds. */
  readonly maxAesKdfRounds: number;
  /** Maximum decompressed gzip payload in bytes. */
  readonly maxGzipBytes: number;
}

/** Default legacy document limits, including one million KDF rounds and 64 MiB gzip output. */
export const DEFAULT_LEGACY_DOCUMENT_LIMITS: Readonly<LegacyDocumentLimits> =
  Object.freeze({
    ...DEFAULT_LEGACY_LIMITS,
    maxAesKdfRounds: 1_000_000,
    maxGzipBytes: 64 * 1024 * 1024,
  });

export interface LegacyDocument {
  readonly version: "3.0" | "3.1";
  /** XML bytes after decompression; returned as an owned copy. */
  readonly xml: Uint8Array;
  /** Integration context. `key` is key material, not a reusable save setting;
   * every byte array is a caller-owned copy. */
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
  /** Nonsecret settings sufficient for an explicit KDBX 3.1 save.
   * Per-file seeds, IVs and inner stream keys are deliberately excluded. */
  readonly saveSettings: LegacySaveSettings;
}

/** Nonsecret KDBX 3.1 conversion settings. `blockBytes` is the largest
 * observed source block size (or 1 for an empty stream), not guaranteed to be
 * the historical writer's configured block size. */
export interface LegacySaveSettings {
  /** Target KDBX version. */
  readonly version: "3.1";
  /** Payload cipher. */
  readonly cipher: "aes-256-cbc";
  /** Compression flag: 0 for none, 1 for gzip. */
  readonly compression: 0 | 1;
  /** AES-KDF round count. */
  readonly transformRounds: number;
  /** Largest observed payload block in bytes. */
  readonly blockBytes: number;
  /** Protected-value inner stream identifier. */
  readonly innerStreamId: number;
}

export interface LegacySaveOptions {
  /** Must be "3.1" when supplied; saving never implicitly writes KDBX 3.0. */
  readonly version?: "3.1";
  /** Only AES-256-CBC is supported by this KDBX3 codec. */
  readonly cipher?: "aes-256-cbc";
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

/** Reads KDBX 3.0/3.1 documents using caller-supplied composite bytes.
 * It verifies the stream-start marker, hashed blocks, bounded decompression,
 * and XML `HeaderHash` binding; these format checks do not authenticate the
 * file. Cancellation is cooperative: AES-KDF and crypto digest/decrypt steps
 * cannot be interrupted, so an abort waits for the active step and is checked
 * immediately afterward. Returned byte arrays are caller-owned. Temporary
 * buffer wiping is best-effort in a managed runtime.
 *
 * @param input KDBX3 file bytes.
 * @param compositeKey Already-derived 32-byte key.
 * @param overrides Resource-limit overrides.
 * @param signal Cooperative cancellation signal.
 * @returns Decrypted document and nonsecret settings.
 * @throws {LegacyCodecError} For malformed, truncated, unsupported or oversized data, checksum failure, or cancellation.
 * @example
 * ```ts
 * import { readLegacyDatabase } from "@neotales/keepass";
 * const opened = await readLegacyDatabase(fileBytes, compositeKey, { allowLegacyKdbx3: true });
 * opened.database.dispose();
 * ```
 */
export async function readLegacyDocument(
  input: Uint8Array,
  compositeKey: Uint8Array,
  overrides: Partial<LegacyDocumentLimits> = {},
  signal?: AbortSignal,
): Promise<LegacyDocument> {
  checkCancelled(signal);
  const limits = documentLimits(overrides);
  if (input.length > limits.maxInputBytes) {
    limit("KDBX input exceeds the configured limit.");
  }
  if (compositeKey.length !== 32) {
    malformed("Composite key must be exactly 32 bytes.");
  }
  const owned = new Set<Uint8Array>();
  const own = <T extends Uint8Array>(bytes: T): T => {
    owned.add(bytes);
    return bytes;
  };
  let header: Kdbx3Header | undefined;
  try {
    const source = own(new Uint8Array(input));
    const composite = own(new Uint8Array(compositeKey));
    header = readKdbx3Header(source, limits);
    own(header.cipher);
    own(header.masterSeed);
    own(header.transformSeed);
    own(header.iv);
    own(header.innerStreamKey);
    own(header.streamStartBytes);
    for (const field of header.unknownFields) own(field.value);
    checkCancelled(signal);
    if (!equal(header.cipher, AES_CIPHER)) {
      unsupported("Only KDBX 3 AES-256-CBC is supported.");
    }
    if (header.transformRounds > BigInt(limits.maxAesKdfRounds)) {
      limit("KDBX AES-KDF rounds exceed the configured limit.");
    }
    if (header.transformRounds === 0n) {
      malformed("KDBX AES-KDF rounds must be positive.");
    }
    const encrypted = source.subarray(header.bytesRead);
    if (encrypted.length === 0 || encrypted.length % 16 !== 0) {
      malformed("KDBX AES-CBC payload length is invalid.");
    }

    const kdfSeed = own(new Uint8Array(header.transformSeed));
    const transformed = own(
      await aesKdf(
        composite,
        kdfSeed,
        Number(header.transformRounds),
      ),
    );
    checkCancelled(signal);
    const cipherMaterial = own(concat(header.masterSeed, transformed));
    const cipherKey = own(await digest(cipherMaterial, signal));
    checkCancelled(signal);
    const aesKey = own(new Uint8Array(cipherKey));
    const aesIv = own(new Uint8Array(header.iv));
    const ciphertext = own(new Uint8Array(encrypted));
    const plaintext = own(await decryptCbc(aesKey, aesIv, ciphertext, signal));
    checkCancelled(signal);
    const framed = own(readStreamStart(plaintext, header.streamStartBytes));
    const compressedOrXml = own(await readHashedBlocks(framed, limits, signal));
    checkCancelled(signal);
    const blockBytes = maxBlockSize(framed);
    const xml = own(
      header.compression === 1
        ? await decompressGzip(compressedOrXml, limits.maxGzipBytes, signal)
        : new Uint8Array(compressedOrXml),
    );
    checkCancelled(signal);
    if (xml.length > limits.maxGzipBytes) {
      limit("KDBX XML exceeds the configured limit.");
    }
    const headerHash = own(
      await digest(source.subarray(0, header.bytesRead), signal),
    );
    checkCancelled(signal);
    verifyXmlHeaderHash(xml, headerHash);
    checkCancelled(signal);

    const result: LegacyDocument = {
      version: header.version,
      xml,
      innerStream: {
        id: header.innerStreamId,
        key: own(new Uint8Array(header.innerStreamKey)),
        startBytes: own(new Uint8Array(header.streamStartBytes)),
      },
      unknownHeaderFields: header.unknownFields.map(({ id, value }) => ({
        id,
        value: own(new Uint8Array(value)),
      })),
      compression: header.compression,
      transformRounds: header.transformRounds,
      saveSettings: {
        version: "3.1",
        cipher: "aes-256-cbc",
        compression: header.compression,
        transformRounds: Number(header.transformRounds),
        blockBytes,
        innerStreamId: header.innerStreamId,
      },
    };
    for (
      const bytes of [
        result.xml,
        result.innerStream.key,
        result.innerStream.startBytes,
        ...result.unknownHeaderFields.map(({ value }) => value),
      ]
    ) owned.delete(bytes);
    checkCancelled(signal);
    return result;
  } finally {
    for (const bytes of owned) wipe(bytes);
  }
}

/** Writes an explicitly KDBX 3.1 AES-KDF/AES-CBC document. No random values
 * are generated and no legacy-vs-modern format selection is implicit. Input
 * XML must contain exactly one `<HeaderHash>` element; its text is replaced
 * with SHA-256 of the emitted header. An optional signal cancels cooperatively:
 * KDF and Web Crypto operations are not interruptible and cancellation waits
 * for the active stage. Temporary-buffer wiping is best-effort in a managed
 * runtime. Legacy CBC/block checksums do not authenticate the resulting file.
 *
 * @param xml XML bytes with a HeaderHash element.
 * @param options Explicit encryption settings and seeds.
 * @param overrides Resource-limit overrides.
 * @param signal Cooperative cancellation signal.
 * @returns Encoded KDBX3.1 file bytes.
 * @throws {LegacyCodecError} For malformed or unsupported settings, exceeded limits, or cancellation.
 * @example
 * ```ts
 * import { writeLegacyDatabase } from "@neotales/keepass";
 * const bytes = await writeLegacyDatabase(database, compositeKey, { allowLegacyKdbx3: true, transformRounds: 600000 });
 * ```
 */
export async function writeLegacyDocument(
  xml: Uint8Array,
  options: LegacySaveOptions,
  overrides: Partial<LegacyDocumentLimits> = {},
  signal?: AbortSignal,
): Promise<Uint8Array> {
  checkCancelled(signal);
  const limits = documentLimits(overrides);
  if (xml.length > limits.maxGzipBytes) {
    limit("KDBX XML exceeds the configured limit.");
  }
  if (options.compositeKey.length !== 32) {
    malformed("Composite key must be exactly 32 bytes.");
  }
  if (options.version !== undefined && options.version !== "3.1") {
    unsupported("The legacy writer only emits KDBX 3.1.");
  }
  if (options.cipher !== undefined && options.cipher !== "aes-256-cbc") {
    unsupported("The legacy writer only supports AES-256-CBC.");
  }
  if (
    !Number.isSafeInteger(options.transformRounds) ||
    options.transformRounds < 1 ||
    options.transformRounds > limits.maxAesKdfRounds
  ) limit("Invalid KDBX AES-KDF rounds.");
  if (options.compression !== 0 && options.compression !== 1) {
    unsupported("Unsupported KDBX compression.");
  }
  const owned = new Set<Uint8Array>();
  const own = <T extends Uint8Array>(bytes: T): T => {
    owned.add(bytes);
    return bytes;
  };
  let result: Uint8Array | undefined;
  try {
    const xmlSnapshot = own(new Uint8Array(xml));
    const composite = own(new Uint8Array(options.compositeKey));
    const masterSeed = own(new Uint8Array(options.masterSeed));
    const transformSeed = own(new Uint8Array(options.transformSeed));
    const iv = own(new Uint8Array(options.iv));
    const innerStreamKey = own(new Uint8Array(options.innerStreamKey));
    const streamStartBytes = own(new Uint8Array(options.streamStartBytes));
    const header: Omit<Kdbx3Header, "bytesRead" | "unknownFields"> & {
      unknownFields?: LegacySaveOptions["unknownHeaderFields"];
    } = {
      version: "3.1",
      cipher: AES_CIPHER,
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
    const headerBytes = own(writeKdbx3Header(header, limits));
    const headerHash = own(await digest(headerBytes, signal));
    checkCancelled(signal);
    const boundXml = own(bindXmlHeaderHash(xmlSnapshot, headerHash));
    const payload = own(
      options.compression === 1
        ? await compressGzip(boundXml, signal)
        : new Uint8Array(boundXml),
    );
    checkCancelled(signal);
    if (payload.length > limits.maxPayloadBytes) {
      limit("KDBX payload exceeds the configured limit.");
    }
    const blocks = own(
      await writeHashedBlocks(
        payload,
        options.blockBytes,
        limits,
        signal,
      ),
    );
    checkCancelled(signal);
    const plain = own(concat(streamStartBytes, blocks));
    const transformed = own(
      await aesKdf(composite, transformSeed, options.transformRounds),
    );
    checkCancelled(signal);
    const cipherMaterial = own(concat(masterSeed, transformed));
    const cipherKey = own(await digest(cipherMaterial, signal));
    checkCancelled(signal);
    const aesKey = own(new Uint8Array(cipherKey));
    const aesIv = own(new Uint8Array(iv));
    const aesPlaintext = own(new Uint8Array(plain));
    const encrypted = own(
      await encryptCbc(aesKey, aesIv, aesPlaintext, signal),
    );
    checkCancelled(signal);
    result = own(concat(headerBytes, encrypted));
    if (result.length > limits.maxInputBytes) {
      limit("KDBX output exceeds the configured limit.");
    }
    checkCancelled(signal);
    owned.delete(result);
    return result;
  } finally {
    for (const bytes of owned) wipe(bytes);
  }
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
const HEADER_HASH_OPEN = asciiBytes("<HeaderHash>");
const HEADER_HASH_CLOSE = asciiBytes("</HeaderHash>");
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
  const encoded = asciiBytes(base64(hash));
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
  const expected = asciiBytes(base64(hash));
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

async function compressGzip(
  input: Uint8Array,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  checkCancelled(signal);
  if (typeof CompressionStream === "undefined") {
    unsupported("GZip compression is unavailable.");
  }
  const snapshot = new Uint8Array(input);
  let output: Uint8Array | undefined;
  try {
    const stream = new Blob([snapshot.buffer]).stream().pipeThrough(
      new CompressionStream("gzip"),
      { signal },
    );
    output = new Uint8Array(await new Response(stream).arrayBuffer());
    checkCancelled(signal);
    return output;
  } catch (error) {
    if (output) wipe(output);
    checkCancelled(signal);
    throw error;
  } finally {
    wipe(snapshot);
  }
}

async function decompressGzip(
  input: Uint8Array,
  maximum: number,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  checkCancelled(signal);
  if (typeof DecompressionStream === "undefined") {
    unsupported("GZip decompression is unavailable.");
  }
  const snapshot = new Uint8Array(input);
  const chunks: Uint8Array[] = [];
  let output: Uint8Array | undefined;
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  try {
    reader = new Blob([snapshot.buffer]).stream()
      .pipeThrough(
        new DecompressionStream("gzip"),
        { signal },
      ).getReader();
    let size = 0;
    try {
      while (true) {
        checkCancelled(signal);
        const result = await reader.read();
        checkCancelled(signal);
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
    output = concat(...chunks);
    checkCancelled(signal);
    return output;
  } catch (error) {
    if (output) wipe(output);
    for (const chunk of chunks) wipe(chunk);
    checkCancelled(signal);
    if (error instanceof LegacyCodecError) throw error;
    throw new LegacyCodecError("MALFORMED", "KDBX GZip payload is invalid.");
  } finally {
    try {
      await reader?.cancel();
    } catch {
      // Cleanup failure must not replace the operation's original result/error.
    }
    wipe(snapshot, ...chunks);
  }
}

async function digest(
  input: Uint8Array,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  checkCancelled(signal);
  const copy = new Uint8Array(input);
  let result: Uint8Array | undefined;
  try {
    result = new Uint8Array(await crypto.subtle.digest("SHA-256", copy.buffer));
    checkCancelled(signal);
    return result;
  } catch (error) {
    if (result) wipe(result);
    checkCancelled(signal);
    throw error;
  } finally {
    wipe(copy);
  }
}

async function decryptCbc(
  key: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  checkCancelled(signal);
  let plaintext: Uint8Array | undefined;
  const aesKey = new Uint8Array(key);
  const aesIv = new Uint8Array(iv);
  const aesCiphertext = new Uint8Array(ciphertext);
  try {
    plaintext = await aesCbcDecrypt(aesKey, aesIv, aesCiphertext);
    checkCancelled(signal);
    return plaintext;
  } catch (error) {
    if (plaintext) wipe(plaintext);
    checkCancelled(signal);
    throw new LegacyCodecError(
      "MALFORMED",
      "KDBX AES-CBC payload could not be decoded.",
    );
  } finally {
    wipe(aesKey, aesIv, aesCiphertext);
  }
}

async function encryptCbc(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  checkCancelled(signal);
  let ciphertext: Uint8Array | undefined;
  const aesKey = new Uint8Array(key);
  const aesIv = new Uint8Array(iv);
  const aesPlaintext = new Uint8Array(plaintext);
  try {
    ciphertext = await aesCbcEncrypt(aesKey, aesIv, aesPlaintext);
    checkCancelled(signal);
    return ciphertext;
  } catch (error) {
    if (ciphertext) wipe(ciphertext);
    checkCancelled(signal);
    throw error;
  } finally {
    wipe(aesKey, aesIv, aesPlaintext);
  }
}

function maxBlockSize(framed: Uint8Array): number {
  let offset = 0;
  let maximum = 0;
  while (offset + 40 <= framed.length) {
    const view = new DataView(framed.buffer, framed.byteOffset + offset, 40);
    const length = view.getInt32(36, true);
    if (length <= 0) break;
    maximum = Math.max(maximum, length);
    offset += 40 + length;
  }
  return Math.max(1, maximum);
}

function checkCancelled(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new LegacyCodecError("CANCELLED", "KDBX operation was cancelled.");
  }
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
