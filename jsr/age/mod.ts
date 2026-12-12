import {
  Decrypter,
  Encrypter,
  generateX25519Identity,
  generateHybridIdentity,
  identityToRecipient,
  armor,
  Stanza,
} from "age-encryption";
import { p256 } from "@noble/curves/nist.js";
import { extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  AEAD_ChaCha20Poly1305,
  KDF_HKDF_SHA256,
  KEM_DHKEM_P256_HKDF_SHA256,
  KEM_MLKEM768_P256,
} from "@panva/hpke-noble";
import { bech32, base64nopad } from "@scure/base";
import { CipherSuite } from "hpke";
import { SshRecipient } from "./ssh_recipient.ts";
import {
  createAgeSeekReaderInternal,
  openSeekableAgeInternal,
} from "./seek.ts";

/** Stable capability and input errors surfaced by this wrapper. */
export class AgeError extends Error {
  readonly code: "AGE_INVALID_INPUT" | "AGE_UNSUPPORTED_CAPABILITY" | "AGE_ABORTED";

  constructor(
    code: AgeError["code"],
    message: string,
    cause?: unknown,
  ) {
    super(message, { cause });
    this.name = "AgeError";
    this.code = code;
  }
}

const MAX_BYTES = 64 * 1024 * 1024;
const MAX_CIPHERTEXT_BYTES = MAX_BYTES + 32 * 1024;
const MAX_IDENTITIES = 64;
const MIN_SCRYPT_LOG_N = 10;
const MAX_SCRYPT_LOG_N = 20;
const TAG_LABEL_CLASSIC = new TextEncoder().encode(
  "age-encryption.org/p256tagv2",
);
const TAG_LABEL_HYBRID = new TextEncoder().encode(
  "age-encryption.org/mlkem768p256tagv2",
);
const TAGGED_SUITE_CLASSIC = new CipherSuite(
  KEM_DHKEM_P256_HKDF_SHA256,
  KDF_HKDF_SHA256,
  AEAD_ChaCha20Poly1305,
);
const TAGGED_SUITE_HYBRID = new CipherSuite(
  KEM_MLKEM768_P256,
  KDF_HKDF_SHA256,
  AEAD_ChaCha20Poly1305,
);

function taggedRecipient(recipient: string): {
  key: Uint8Array;
  hybrid: boolean;
} {
  if (recipient.length < 50 || recipient.length > 2100) {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "Tagged recipient length is outside the supported range",
    );
  }
  const decoded = bech32.decode(recipient, false);
  const hybrid = decoded.prefix === "age1tagpq";
  if (!hybrid && decoded.prefix !== "age1tag") {
    throw new AgeError("AGE_INVALID_INPUT", "Invalid tagged recipient prefix");
  }
  const key = Uint8Array.from(bech32.fromWords(decoded.words));
  if (hybrid) {
    if (key.length !== 1249) {
      throw new AgeError("AGE_INVALID_INPUT", "Invalid tagged hybrid public key");
    }
    p256.Point.fromBytes(key.subarray(1184));
  } else {
    if (key.length !== 33) {
      throw new AgeError("AGE_INVALID_INPUT", "Invalid tagged P-256 public key");
    }
    p256.Point.fromBytes(key);
  }
  return { key, hybrid };
}

function ageBase64(bytes: Uint8Array): string {
  return base64nopad.encode(bytes);
}

/**
 * Create the pinned upstream recipient callback for a tagged-v2 public key.
 * Accepts `age1tag…` P-256 or `age1tagpq…` ML-KEM-768/P-256 public recipients;
 * no tagged private identity or decryptor is exposed.
 */
export function createTaggedV2Recipient(
  recipient: string,
): { wrapFileKey(fileKey: Uint8Array): Promise<Stanza[]> } {
  const { key, hybrid } = taggedRecipient(recipient);
  const suite = hybrid ? TAGGED_SUITE_HYBRID : TAGGED_SUITE_CLASSIC;
  const label = hybrid ? TAG_LABEL_HYBRID : TAG_LABEL_CLASSIC;
  return {
    async wrapFileKey(fileKey: Uint8Array): Promise<Stanza[]> {
      if (fileKey.byteLength !== 16) {
        throw new AgeError("AGE_INVALID_INPUT", "Age file key must be 16 bytes");
      }
      const publicBytes = hybrid ? key : p256.Point.fromBytes(key).toBytes(false);
      const publicKey = await suite.DeserializePublicKey(publicBytes);
      const { encapsulatedSecret, ciphertext } = await suite.Seal(
        publicKey,
        fileKey,
        { info: label },
      );
      const tagInput = new Uint8Array(encapsulatedSecret.length + 32);
      tagInput.set(encapsulatedSecret);
      tagInput.set(sha256(key), encapsulatedSecret.length);
      const tag = extract(sha256, tagInput, label).subarray(0, 4);
      return [
        new Stanza(
          [
            hybrid ? "mlkem768p256tagv2" : "p256tagv2",
            ageBase64(tag),
            ageBase64(encapsulatedSecret),
          ],
          ciphertext,
        ),
      ];
    },
  };
}

function upstreamRecipient(recipient: string) {
  return recipient.startsWith("age1tag")
    ? createTaggedV2Recipient(recipient)
    : recipient;
}

/** Offset-based view of bytes following a detached header or age file start. */
export interface AgePayloadSource {
  /** Fixed source length in bytes; it must remain stable while the reader is open. */
  size: number;
  /** Return exactly `length` bytes from the zero-based offset or reject. */
  readAt(offset: number, length: number, signal?: AbortSignal): Promise<Uint8Array>;
}

/** Limits for opening and reading seekable age v1 data. */
export interface AgeSeekLimits {
  /** Maximum detached header length; defaults to 1 MiB. */
  maxHeaderBytes?: number;
  /** Maximum payload length, including the STREAM nonce; defaults to 1 GiB. */
  maxCiphertextBytes?: number;
  /** Maximum bytes requested from the source per operation; defaults to one STREAM chunk. */
  maxReadBytes?: number;
  /** Maximum plaintext bytes returned by one readAt; defaults to 1 MiB. */
  maxOutputBytes?: number;
}

/** Authenticated random-access reader for a detached age STREAM payload. */
export interface AgeSeekReader {
  /** Plaintext length inferred from the source and authenticated final chunk. */
  readonly plaintextSize: number;
  /**
   * Read plaintext bytes intersecting the requested range, clamped at EOF.
   * Each intersecting chunk and the final chunk are authenticated; unrelated
   * chunks require `verifyEntireFile()` for whole-file integrity. Zero length
   * and offset-at-EOF return empty; offset-past-EOF rejects. Returned bytes are
   * bounded by the reader's `maxOutputBytes`.
   */
  readAt(offset: number, length: number): Promise<Uint8Array>;
  /**
   * Authenticate every STREAM chunk. This scans the complete encrypted payload
   * and rejects if any chunk is invalid; it does not establish file provenance.
   */
  verifyEntireFile(): Promise<void>;
  /**
   * Abort source reads where supported, wipe retained key/cache material, and
   * dispose. Pending operations reject and discard partial plaintext; already
   * returned buffers remain caller-owned.
   */
  dispose(): void;
}

/**
 * Open a detached age header and its separate STREAM payload for random access.
 * `header` is copied before async authentication. Header authentication uses
 * pinned upstream `age-encryption`; STREAM chunks use exact-pinned Noble
 * implementations. Only addressed chunks and the final chunk are authenticated
 * until `verifyEntireFile()` is called. `maxReadBytes` caps one source request;
 * `maxOutputBytes` independently caps one returned plaintext range. Concurrent
 * reads are supported. `dispose()` aborts in-flight source reads where
 * supported, wipes retained material, and makes pending calls reject.
 */
export function createAgeSeekReader(
  header: Uint8Array,
  identity: string,
  source: AgePayloadSource,
  limits: AgeSeekLimits = {},
): Promise<AgeSeekReader> {
  return createAgeSeekReaderInternal(header, identity, source, limits);
}

/**
 * Open a complete age v1 file through one bounded random-access source.
 *
 * Header discovery reads no more than `maxHeaderBytes` from the source in
 * requests no larger than `maxReadBytes`, then maps payload reads to absolute
 * offsets after the discovered header. It never loads the complete ciphertext.
 * `maxOutputBytes` independently caps plaintext returned by each `readAt`.
 * Header parsing starts only after the configured limits and source size pass
 * validation. See `createAgeSeekReader` for chunk authentication and disposal
 * semantics. `source` remains caller-owned and must be stable while open.
 */
export function openSeekableAge(
  source: AgePayloadSource,
  identity: string,
  limits: AgeSeekLimits = {},
): Promise<AgeSeekReader> {
  return openSeekableAgeInternal(source, identity, limits);
}

function checkBytes(bytes: Uint8Array, label: string): void {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_BYTES) {
    throw new AgeError("AGE_INVALID_INPUT", `${label} must be Uint8Array ≤ 64 MiB`);
  }
}

function checkCiphertext(bytes: Uint8Array): void {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_CIPHERTEXT_BYTES) {
    throw new AgeError("AGE_INVALID_INPUT", "ciphertext exceeds the 64 MiB plaintext limit");
  }
}

function validateHeaderWorkFactor(bytes: Uint8Array): void {
  const marker = [10, 45, 45, 45, 32];
  let end = -1;
  for (let index = 0; index <= bytes.length - marker.length; index++) {
    if (index + marker.length > 1024 * 1024) {
      throw new AgeError("AGE_INVALID_INPUT", "Age header exceeds 1 MiB");
    }
    if (marker.every((part, offset) => bytes[index + offset] === part)) {
      end = index + marker.length;
      break;
    }
  }
  if (end < 0) {
    if (bytes.length > 1024 * 1024) throw new AgeError("AGE_INVALID_INPUT", "Age header exceeds 1 MiB");
    throw new AgeError("AGE_INVALID_INPUT", "Truncated age header");
  }
  const headerText = new TextDecoder().decode(bytes.subarray(0, end));
  const stanza = headerText.split("\n").find((line) => line.startsWith("-> scrypt "));
  if (stanza === undefined) return;
  const args = stanza.split(" ");
  const logN = Number(args[3]);
  if (args.length !== 4 || !Number.isInteger(logN) || logN < 1 || logN > MAX_SCRYPT_LOG_N) {
    throw new AgeError("AGE_INVALID_INPUT", "scrypt header work factor exceeds the supported cap");
  }
}

function guardHeaderWorkFactor(): TransformStream<Uint8Array, Uint8Array> {
  const headerBytes: number[] = [];
  const pending: Uint8Array[] = [];
  const marker = [10, 45, 45, 45, 32];
  let checked = false;
  return new TransformStream({
    transform(chunk, controller) {
      if (checked) {
        controller.enqueue(chunk);
        return;
      }
      pending.push(chunk);
      for (const byte of chunk) {
        headerBytes.push(byte);
        if (headerBytes.length > 1024 * 1024) {
          throw new AgeError("AGE_INVALID_INPUT", "Age header exceeds 1 MiB");
        }
        const length = headerBytes.length;
        if (
          length >= marker.length &&
          marker.every((part, index) => headerBytes[length - marker.length + index] === part)
        ) {
          validateHeaderWorkFactor(Uint8Array.from(headerBytes));
          checked = true;
          for (const buffered of pending) controller.enqueue(buffered);
          pending.length = 0;
          return;
        }
      }
    },
    flush() {
      if (!checked) throw new AgeError("AGE_INVALID_INPUT", "Truncated age header");
    },
  });
}

function checkSignal(signal?: AbortSignal): void {
  if (signal?.aborted) throw new AgeError("AGE_ABORTED", "Age operation was aborted");
}

function checkLogN(logN: number): void {
  if (!Number.isInteger(logN) || logN < MIN_SCRYPT_LOG_N || logN > MAX_SCRYPT_LOG_N) {
    throw new AgeError("AGE_INVALID_INPUT", "scrypt logN must be an integer from 10 through 20");
  }
}

function resolveMaxBytes(maxBytes?: number): number {
  if (maxBytes === undefined) return MAX_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || maxBytes > MAX_BYTES) {
    throw new AgeError("AGE_INVALID_INPUT", "maxBytes must be an integer from 0 through 64 MiB");
  }
  return maxBytes;
}

const STREAM_CHUNK_BYTES = 64 * 1024;
const STREAM_TAG_BYTES = 16;
const STREAM_NONCE_BYTES = 16;
const MAX_HEADER_BYTES = 1024 * 1024;

function streamCiphertextBudget(maxBytes: number): number {
  const budget = maxBytes + MAX_HEADER_BYTES + STREAM_NONCE_BYTES +
    (Math.ceil(maxBytes / STREAM_CHUNK_BYTES) + 1) * STREAM_TAG_BYTES;
  if (!Number.isSafeInteger(budget)) {
    throw new AgeError("AGE_INVALID_INPUT", "maxBytes is too large to bound safely");
  }
  return budget;
}

function resolveStreamMaxBytes(maxBytes?: number): number {
  const resolved = maxBytes ?? MAX_BYTES;
  if (!Number.isSafeInteger(resolved) || resolved < 0) {
    throw new AgeError("AGE_INVALID_INPUT", "maxBytes must be a non-negative safe integer");
  }
  streamCiphertextBudget(resolved);
  return resolved;
}

function checkRecipients(recipients: readonly string[]): void {
  if (recipients.length === 0 || recipients.length > MAX_IDENTITIES) {
    throw new AgeError("AGE_INVALID_INPUT", "Provide between 1 and 64 recipients");
  }
  const classes = new Set(recipients.map((recipient) => {
    if (recipient.startsWith("age1tag")) {
      return recipient.startsWith("age1tagpq")
        ? "tagged-hybrid"
        : "tagged-classic";
    }
    if (recipient.startsWith("age1pq1")) return "hybrid";
    if (recipient.startsWith("age1")) return "x25519";
    throw new AgeError("AGE_UNSUPPORTED_CAPABILITY", "Recipient type is not supported by this API");
  }));
  if (classes.size > 1) throw new AgeError("AGE_INVALID_INPUT", "Mixed recipient security labels are not allowed");
}

/**
 * Generate an age X25519 identity and its corresponding recipient string.
 * Keep the returned identity secret; it is the private decryption key.
 */
export async function generateX25519KeyPair(): Promise<{
  identity: string;
  recipient: string;
}> {
  const identity = await generateX25519Identity();
  return { identity, recipient: await identityToRecipient(identity) };
}

/** Generate a native ML-KEM-768 + X25519 hybrid age identity (no fallback). */
export async function generateHybridKeyPair(): Promise<{ identity: string; recipient: string }> {
  const identity = await generateHybridIdentity();
  return { identity, recipient: await identityToRecipient(identity) };
}

/** Generate a new hybrid age identity by default. Use generateX25519KeyPair for classical compatibility. */
export async function generateKeyPair(): Promise<{ identity: string; recipient: string }> {
  const identity = await generateHybridIdentity();
  return { identity, recipient: await identityToRecipient(identity) };
}

/** Encrypt binary plaintext for one supported native age recipient; snapshots plaintext before awaiting. */
export async function encryptForRecipient(
  plaintext: Uint8Array,
  recipient: string,
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  plaintext = Uint8Array.from(plaintext);
  checkRecipients([recipient]);
  const encrypter = new Encrypter();
  encrypter.addRecipient(upstreamRecipient(recipient));
  const ciphertext = await encrypter.encrypt(plaintext);
  checkCiphertext(ciphertext);
  return ciphertext;
}

/** Encrypt for same-label X25519 or hybrid recipients; snapshots plaintext before awaiting. */
export async function encryptForRecipients(
  plaintext: Uint8Array,
  recipients: readonly string[],
  options: { signal?: AbortSignal } = {},
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  plaintext = Uint8Array.from(plaintext);
  checkSignal(options.signal);
  checkRecipients(recipients);
  const encrypter = new Encrypter();
  for (const recipient of recipients) {
    encrypter.addRecipient(upstreamRecipient(recipient));
  }
  const ciphertext = await encrypter.encrypt(plaintext);
  checkSignal(options.signal);
  checkCiphertext(ciphertext);
  return ciphertext;
}

/** Encrypt only to a native hybrid recipient; no classical fallback is attempted. */
export async function encryptForHybridRecipient(
  plaintext: Uint8Array,
  recipient: string,
  options: { signal?: AbortSignal } = {},
): Promise<Uint8Array> {
  if (!recipient.startsWith("age1pq1")) {
    throw new AgeError("AGE_UNSUPPORTED_CAPABILITY", "A native hybrid recipient is required");
  }
  return await encryptForRecipients(plaintext, [recipient], options);
}

/**
 * Encrypt for an unadorned OpenSSH Ed25519 or RSA public key line. Plaintext is
 * checked against the 64 MiB cap and snapshotted before asynchronous parsing.
 * SSH identities are not accepted; SSH recipients cannot be mixed with tagged,
 * native hybrid, or X25519 recipients through this API.
 */
export async function encryptForSshRecipient(
  plaintext: Uint8Array,
  publicKeyLine: string,
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  const plaintextSnapshot = Uint8Array.from(plaintext);
  const recipient = await SshRecipient.parse(publicKeyLine);
  const encrypter = new Encrypter();
  encrypter.addRecipient(recipient);
  const ciphertext = await encrypter.encrypt(plaintextSnapshot);
  checkCiphertext(ciphertext);
  return ciphertext;
}

/**
 * Decrypt an age file using a native age identity.
 * Copies ciphertext before awaiting; output above `maxBytes` is rejected.
 */
export async function decryptWithIdentity(
  ciphertext: Uint8Array,
  identity: string,
  options: { maxBytes?: number } = {},
): Promise<Uint8Array> {
  const maxBytes = resolveMaxBytes(options.maxBytes);
  checkCiphertext(ciphertext);
  ciphertext = Uint8Array.from(ciphertext);
  const decrypter = new Decrypter();
  decrypter.addIdentity(identity);
  validateHeaderWorkFactor(ciphertext);
  const plaintext = await decrypter.decrypt(ciphertext);
  if (plaintext.byteLength > maxBytes) throw new AgeError("AGE_INVALID_INPUT", "Decrypted plaintext exceeds maxBytes");
  return plaintext;
}

/**
 * Decrypt with multiple identities; the upstream backend tries each identity.
 * Copies ciphertext before awaiting and rejects output above `maxBytes`.
 */
export async function decryptWithIdentities(
  ciphertext: Uint8Array,
  identities: readonly string[],
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<Uint8Array> {
  const maxBytes = resolveMaxBytes(options.maxBytes);
  checkCiphertext(ciphertext);
  ciphertext = Uint8Array.from(ciphertext);
  checkSignal(options.signal);
  if (identities.length === 0 || identities.length > MAX_IDENTITIES) {
    throw new AgeError("AGE_INVALID_INPUT", "Provide between 1 and 64 identities");
  }
  const decrypter = new Decrypter();
  for (const identity of identities) decrypter.addIdentity(identity);
  validateHeaderWorkFactor(ciphertext);
  const plaintext = await decrypter.decrypt(ciphertext);
  checkSignal(options.signal);
  if (plaintext.byteLength > maxBytes) throw new AgeError("AGE_INVALID_INPUT", "Decrypted plaintext exceeds maxBytes");
  return plaintext;
}

/**
 * Encrypt binary plaintext with age's scrypt-based passphrase recipient.
 * Passphrases need sufficient entropy to resist offline guessing.
 * Plaintext is copied before awaiting; `signal` requests cancellation but cannot
 * interrupt upstream cryptography already in progress.
 */
export async function encryptWithPassphrase(
  plaintext: Uint8Array,
  passphrase: string,
  options: { scryptLogN?: number; signal?: AbortSignal } = {},
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  plaintext = Uint8Array.from(plaintext);
  checkSignal(options.signal);
  const logN = options.scryptLogN ?? 18;
  checkLogN(logN);
  const encrypter = new Encrypter();
  encrypter.setPassphrase(passphrase);
  encrypter.setScryptWorkFactor(logN);
  const ciphertext = await encrypter.encrypt(plaintext);
  checkSignal(options.signal);
  checkCiphertext(ciphertext);
  return ciphertext;
}

/**
 * Decrypt an age file using its passphrase; `maxBytes` bounds returned plaintext.
 * Ciphertext is copied before awaiting; `signal` cannot interrupt upstream KDF work.
 */
export async function decryptWithPassphrase(
  ciphertext: Uint8Array,
  passphrase: string,
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<Uint8Array> {
  const maxBytes = resolveMaxBytes(options.maxBytes);
  checkCiphertext(ciphertext);
  ciphertext = Uint8Array.from(ciphertext);
  checkSignal(options.signal);
  const decrypter = new Decrypter();
  decrypter.addPassphrase(passphrase);
  validateHeaderWorkFactor(ciphertext);
  const plaintext = await decrypter.decrypt(ciphertext);
  checkSignal(options.signal);
  if (plaintext.byteLength > maxBytes) throw new AgeError("AGE_INVALID_INPUT", "Decrypted plaintext exceeds maxBytes");
  return plaintext;
}

/** Encode a binary age file as ASCII armor. */
export function encodeArmor(ciphertext: Uint8Array): string {
  checkCiphertext(ciphertext);
  return armor.encode(ciphertext);
}

/** Decode ASCII armor with an input bound; returns the binary age file. */
export function decodeArmor(encoded: string): Uint8Array {
  if (encoded.length > MAX_BYTES * 2) throw new AgeError("AGE_INVALID_INPUT", "Armored input exceeds limit");
  const binary = armor.decode(encoded);
  checkCiphertext(binary);
  return binary;
}

/**
 * Encrypt a bounded Web Stream with upstream backpressure. `maxBytes` defaults
 * to 64 MiB; a larger finite safe integer opts into a larger stream. The
 * matching ciphertext budget includes a 1 MiB header and STREAM framing.
 * The input is locked/consumed until output EOF or cancellation; canceling output
 * cancels input. Options are snapshotted. Abort is observed at the next stream
 * boundary, not as rollback. The source reader lock and abort listener are
 * released on completion, cancellation, or failure.
 */
export async function encryptStream(
  plaintext: ReadableStream<Uint8Array>,
  recipient: string,
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<ReadableStream<Uint8Array>> {
  const signal = options.signal;
  const maxBytes = resolveStreamMaxBytes(options.maxBytes);
  const maxCiphertextBytes = streamCiphertextBudget(maxBytes);
  checkSignal(signal);
  checkRecipients([recipient]);
  const sourceReader = plaintext.getReader();
  let encryptedReader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let cleaned = false;
  let onAbort: (() => void) | undefined;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (onAbort !== undefined) signal?.removeEventListener("abort", onAbort);
    try { sourceReader.releaseLock(); } catch { /* A pending read releases it when settled. */ }
  };
  let total = 0;
  let cancellation: Promise<void> | undefined;
  const cancelSource = (reason: unknown = new AgeError("AGE_ABORTED", "Age stream was aborted")) => {
    cancellation ??= (async () => {
      const outputCancellation = encryptedReader === undefined
        ? undefined
        : Promise.resolve().then(() => encryptedReader!.cancel(reason)).catch(() => {});
      await sourceReader.cancel(reason).catch(() => {});
      cleanup();
      if (outputCancellation !== undefined) {
        void outputCancellation.then(
          () => { try { encryptedReader?.releaseLock(); } catch { /* Cancellation settles pending reads. */ } },
          () => { try { encryptedReader?.releaseLock(); } catch { /* Cancellation settles pending reads. */ } },
        );
      }
    })();
    return cancellation;
  };
  onAbort = () => { void cancelSource(); };
  signal?.addEventListener("abort", onAbort, { once: true });
  const bounded = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        checkSignal(signal);
        const { done, value } = await sourceReader.read();
        checkSignal(signal);
        if (done) { cleanup(); controller.close(); return; }
        total += value.byteLength;
        if (total > maxBytes) {
          await sourceReader.cancel();
          cleanup();
          controller.error(new AgeError("AGE_INVALID_INPUT", "Plaintext stream exceeds maxBytes"));
          return;
        }
        controller.enqueue(Uint8Array.from(value));
      } catch (error) {
        await cancelSource(error);
        controller.error(error);
      }
    },
    async cancel(reason) {
      await cancelSource(reason);
    },
  });
  let outputBytes = 0;
  try {
    const encrypter = new Encrypter();
    encrypter.addRecipient(upstreamRecipient(recipient));
    const encrypted = await encrypter.encrypt(bounded);
    checkSignal(signal);
    encryptedReader = encrypted.getReader();
  } catch (error) {
    await bounded.cancel(error).catch(() => {});
    cleanup();
    throw error;
  }
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        checkSignal(signal);
        const { done, value } = await encryptedReader!.read();
        checkSignal(signal);
        if (done) {
          cleanup();
          try { encryptedReader!.releaseLock(); } catch { /* The final read has settled. */ }
          controller.close();
        }
        else {
          outputBytes += value.byteLength;
          if (outputBytes > maxCiphertextBytes) {
            throw new AgeError("AGE_INVALID_INPUT", "Encrypted stream exceeds maxBytes budget");
          }
          controller.enqueue(value);
        }
      } catch (error) {
        await cancelSource(error);
        try { encryptedReader?.releaseLock(); } catch { /* Cancellation settles pending reads. */ }
        controller.error(error);
      }
    },
    async cancel(reason) {
      await cancelSource(reason);
      try { encryptedReader?.releaseLock(); } catch { /* Cancellation settles pending reads. */ }
    },
  });
}

/**
 * Decrypt an age stream; consume to EOF to verify final authentication.
 * `maxBytes` defaults to 64 MiB; larger finite safe integers opt into larger
 * streams. Ciphertext allowance includes the 1 MiB header and STREAM framing.
 * Options and identities are snapshotted. The ciphertext stream is locked/
 * consumed until output EOF or cancellation; its lock and abort listener are
 * released on completion, cancellation, setup failure, or malformed headers.
 * Earlier plaintext chunks may already be emitted if a later chunk fails;
 * cancellation/abort does not retract them.
 */
export async function decryptStream(
  ciphertext: ReadableStream<Uint8Array>,
  identities: readonly string[],
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<ReadableStream<Uint8Array>> {
  const signal = options.signal;
  const maxBytes = resolveStreamMaxBytes(options.maxBytes);
  const maxCiphertextBytes = streamCiphertextBudget(maxBytes);
  checkSignal(signal);
  if (identities.length === 0 || identities.length > MAX_IDENTITIES) {
    throw new AgeError("AGE_INVALID_INPUT", "Provide between 1 and 64 identities");
  }
  const decrypter = new Decrypter();
  for (const identity of [...identities]) decrypter.addIdentity(identity);
  const cipherReader = ciphertext.getReader();
  let plaintextReader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let cleaned = false;
  let onAbort: (() => void) | undefined;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (onAbort !== undefined) signal?.removeEventListener("abort", onAbort);
    try { cipherReader.releaseLock(); } catch { /* A pending read releases it when settled. */ }
  };
  let inputBytes = 0;
  let cancellation: Promise<void> | undefined;
  const cancelCiphertext = (reason: unknown = new AgeError("AGE_ABORTED", "Age stream was aborted")) => {
    cancellation ??= (async () => {
      const outputCancellation = plaintextReader === undefined
        ? undefined
        : Promise.resolve().then(() => plaintextReader!.cancel(reason)).catch(() => {});
      await cipherReader.cancel(reason).catch(() => {});
      cleanup();
      if (outputCancellation !== undefined) {
        void outputCancellation.then(
          () => { try { plaintextReader?.releaseLock(); } catch { /* Cancellation settles pending reads. */ } },
          () => { try { plaintextReader?.releaseLock(); } catch { /* Cancellation settles pending reads. */ } },
        );
      }
    })();
    return cancellation;
  };
  onAbort = () => { void cancelCiphertext(); };
  signal?.addEventListener("abort", onAbort, { once: true });
  const boundedCiphertext = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        checkSignal(signal);
        const { done, value } = await cipherReader.read();
        checkSignal(signal);
        if (done) {
          cleanup();
          controller.close();
          return;
        }
        inputBytes += value.byteLength;
        if (inputBytes > maxCiphertextBytes) {
          await cipherReader.cancel();
          cleanup();
          controller.error(new AgeError("AGE_INVALID_INPUT", "Ciphertext stream exceeds maxBytes budget"));
          return;
        }
        controller.enqueue(value);
      } catch (error) {
        await cancelCiphertext(error);
        controller.error(error);
      }
    },
    cancel(reason) {
      return cancelCiphertext(reason);
    },
  });
  try {
    const guardedCiphertext = boundedCiphertext.pipeThrough(guardHeaderWorkFactor());
    const plaintext = await decrypter.decrypt(guardedCiphertext);
    checkSignal(signal);
    plaintextReader = plaintext.getReader();
  } catch (error) {
    await cancelCiphertext(error);
    throw error;
  }
  let outputBytes = 0;
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        checkSignal(signal);
        const { done, value } = await plaintextReader!.read();
        checkSignal(signal);
        if (done) {
          cleanup();
          try { plaintextReader!.releaseLock(); } catch { /* The final read has settled. */ }
          controller.close();
          return;
        }
        outputBytes += value.byteLength;
        if (outputBytes > maxBytes) throw new AgeError("AGE_INVALID_INPUT", "Plaintext stream exceeds maxBytes");
        controller.enqueue(value);
      } catch (error) {
        await cancelCiphertext(error);
        controller.error(error);
      }
    },
    async cancel(reason) {
      await cancelCiphertext(reason);
    },
  });
}

/**
 * Authenticate a detached header without exposing its file key.
 * Authentication covers the header MAC only, not any detached payload.
 */
export async function authenticateDetachedHeader(
  header: Uint8Array,
  identity: string,
): Promise<{ authenticated: true }> {
  if (!(header instanceof Uint8Array) || header.byteLength > 1024 * 1024) {
    throw new AgeError("AGE_INVALID_INPUT", "Detached header exceeds 1 MiB");
  }
  const ownedHeader = Uint8Array.from(header);
  validateHeaderWorkFactor(ownedHeader);
  const decrypter = new Decrypter();
  decrypter.addIdentity(identity);
  let fileKey: Uint8Array | undefined;
  try {
    fileKey = await decrypter.decryptHeader(ownedHeader);
    return { authenticated: true };
  } catch (cause) {
    throw new AgeError("AGE_INVALID_INPUT", "Detached age header is malformed or unauthenticated", cause);
  } finally {
    fileKey?.fill(0);
  }
}

/** Inspect visible header stanza types without authenticating or validating provenance. */
export async function inspectAgeHeader(ciphertext: Uint8Array): Promise<{
  authenticated: false;
  stanzaTypes: string[];
  classification: "hybrid" | "classical" | "passphrase" | "mixed" | "unknown";
  scryptLogN: number | null;
}> {
  checkCiphertext(ciphertext);
  let end = -1;
  for (let index = 0; index <= ciphertext.length - 5; index++) {
    if (ciphertext[index] === 10 && ciphertext[index + 1] === 45 &&
      ciphertext[index + 2] === 45 && ciphertext[index + 3] === 45 &&
      ciphertext[index + 4] === 32) { end = index; break; }
  }
  if (end < 0 || end > 1024 * 1024) throw new AgeError("AGE_INVALID_INPUT", "Invalid or oversized age header");
  const headerText = new TextDecoder().decode(ciphertext.subarray(0, end));
  const types = headerText.split("\n").filter((line) => line.startsWith("-> ")).map((line) => line.slice(3).split(" ")[0]);
  const scrypt = headerText.split("\n").find((line) => line.startsWith("-> scrypt "));
  const classes = new Set(types.map((type) =>
    type === "mlkem768x25519" || type === "mlkem768p256tag" ? "hybrid" :
    type === "X25519" || type === "p256tag" ? "classical" :
    type === "scrypt" ? "passphrase" : "unknown"
  ));
  const classification = classes.size > 1 ? "mixed" : [...classes][0] ?? "unknown";
  validateHeaderWorkFactor(Uint8Array.from(ciphertext));
  return {
    authenticated: false,
    stanzaTypes: types,
    classification,
    scryptLogN: scrypt === undefined ? null : Number(scrypt.split(" ")[3]),
  };
}
