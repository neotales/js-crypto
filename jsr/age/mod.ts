import {
  armor,
  Decrypter,
  Encrypter,
  generateHybridIdentity,
  generateX25519Identity,
  identityToRecipient as identityToRecipientUpstream,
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
import { base64nopad, bech32 } from "@scure/base";
import { CipherSuite } from "hpke";
import { SshRecipient } from "./ssh_recipient.ts";
import { asciiBytes, utf8Decode } from "./text.ts";
import { AgeError } from "./errors.ts";
export { AgeError } from "./errors.ts";
export type { AgeErrorCode } from "./errors.ts";
import {
  createAgeSeekReaderInternal,
  openSeekableAgeInternal,
} from "./seek.ts";

const MAX_BYTES = 64 * 1024 * 1024;
const MAX_CIPHERTEXT_BYTES = MAX_BYTES + 32 * 1024;
const MAX_IDENTITIES = 64;
const MIN_SCRYPT_LOG_N = 10;
const MAX_SCRYPT_LOG_N = 20;
const TAG_LABEL_CLASSIC = asciiBytes("age-encryption.org/p256tagv2");
const TAG_LABEL_HYBRID = asciiBytes("age-encryption.org/mlkem768p256tagv2");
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
      throw new AgeError(
        "AGE_INVALID_INPUT",
        "Invalid tagged hybrid public key",
      );
    }
    p256.Point.fromBytes(key.subarray(1184));
  } else {
    if (key.length !== 33) {
      throw new AgeError(
        "AGE_INVALID_INPUT",
        "Invalid tagged P-256 public key",
      );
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
function createTaggedV2Recipient(
  recipient: string,
): { wrapFileKey(fileKey: Uint8Array): Promise<Stanza[]> } {
  const { key, hybrid } = taggedRecipient(recipient);
  const suite = hybrid ? TAGGED_SUITE_HYBRID : TAGGED_SUITE_CLASSIC;
  const label = hybrid ? TAG_LABEL_HYBRID : TAG_LABEL_CLASSIC;
  return {
    async wrapFileKey(fileKey: Uint8Array): Promise<Stanza[]> {
      if (fileKey.byteLength !== 16) {
        throw new AgeError(
          "AGE_INVALID_INPUT",
          "Age file key must be 16 bytes",
        );
      }
      const publicBytes = hybrid
        ? key
        : p256.Point.fromBytes(key).toBytes(false);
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
  /**
   * Return exactly `length` bytes from the zero-based source offset or reject.
   *
   * @param offset Byte offset from the start of this source.
   * @param length Exact number of bytes requested.
   * @param signal Optional cancellation signal; implementations should honor it.
   * @returns The requested bytes.
   * @throws {Error} If fewer than `length` bytes are available at `offset` or the source fails.
   * @example
   * ```ts
   * import { type AgePayloadSource } from "@neotales/age";
   * declare const source: AgePayloadSource;
   * const headerTail = await source.readAt(0, 16);
   * ```
   */
  readAt(
    offset: number,
    length: number,
    signal?: AbortSignal,
  ): Promise<Uint8Array>;
}

/** Limits for opening and reading seekable age v1 data. */
export interface AgeSeekLimits {
  /** Maximum detached header length; defaults to 1 MiB. */
  maxHeaderBytes?: number;
  /** Maximum payload length, including the STREAM nonce; defaults to 1 GiB. */
  maxCiphertextBytes?: number;
  /** Maximum bytes per individual source request; defaults to 65,552 bytes. */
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
   *
   * @param offset Zero-based plaintext byte offset.
   * @param length Maximum plaintext bytes to read, clamped at EOF.
   * @returns The authenticated plaintext range.
   * @throws {RangeError} If the range is invalid, past EOF, or exceeds the output limit.
   * @throws {AgeError} With `AGE_CLOSED` after disposal or for source and payload failures.
   * @throws {Error} If chunk authentication or the source read fails.
   * @example
   * ```ts
   * import { type AgeSeekReader } from "@neotales/age";
   * declare const reader: AgeSeekReader;
   * const bytes = await reader.readAt(0, 32);
   * ```
   *
   * @param offset Zero-based plaintext byte offset, at most `plaintextSize`.
   * @param length Requested plaintext bytes, a nonnegative safe integer.
   * @returns The authenticated range, truncated at EOF.
   * @throws {RangeError} If the range is invalid or its clamped length exceeds `maxOutputBytes`.
   * @throws {AgeError} With `AGE_CLOSED` after disposal or `AGE_AUTH` for an invalid chunk length.
   * Authentication and source failures can also propagate from the underlying implementations.
   */
  readAt(offset: number, length: number): Promise<Uint8Array>;
  /**
   * Authenticate every STREAM chunk. This scans the complete encrypted payload
   * and rejects if any chunk is invalid; it does not establish file provenance.
   *
   * @throws {AgeError} With `AGE_CLOSED` after disposal or for source and payload failures.
   * @throws {Error} If chunk authentication or the source read fails.
   * @example
   * ```ts
   * import { type AgeSeekReader } from "@neotales/age";
   * declare const reader: AgeSeekReader;
   * await reader.verifyEntireFile();
   * ```
   *
   * @throws {AgeError} With `AGE_CLOSED` after disposal or `AGE_AUTH` for an invalid chunk.
   */
  verifyEntireFile(): Promise<void>;
  /**
   * Abort source reads where supported, wipe retained key/cache material, and
   * dispose. Pending operations reject and discard partial plaintext; already
   * returned buffers remain caller-owned.
   *
   * @example
   * ```ts
   * import { type AgeSeekReader } from "@neotales/age";
   * declare const reader: AgeSeekReader;
   * reader.dispose();
   * ```
   */
  dispose(): void;
  /**
   * `using`-declaration support; equivalent to `dispose()`.
   *
   * @example
   * ```ts
   * import { type AgeSeekReader } from "@neotales/age";
   * declare const reader: AgeSeekReader;
   * reader[Symbol.dispose]();
   * ```
   */
  [Symbol.dispose](): void;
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
 *
 * @param header Detached age header bytes.
 * @param identity Native age identity used to authenticate the header.
 * @param source Source whose zero-based offsets address the detached payload.
 * @param limits Optional independent header, ciphertext, read, and output limits.
 * @returns An authenticated random-access reader.
 * @throws {AgeError} If the input, limits, header, or payload are invalid or authentication fails.
 * @example
 * ```ts
 * import { createAgeSeekReader, type AgePayloadSource } from "@neotales/age";
 * declare const header: Uint8Array, identity: string, source: AgePayloadSource;
 * const reader = await createAgeSeekReader(header, identity, source);
 * ```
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
 *
 * @param source Source whose zero-based offsets address the complete age file.
 * @param identity Native age identity used to authenticate the header.
 * @param limits Optional independent header, ciphertext, read, and output limits.
 * @returns An authenticated random-access reader.
 * @throws {AgeError} If the input, limits, header, or payload are invalid or authentication fails.
 * @example
 * ```ts
 * import { openSeekableAge, type AgePayloadSource } from "@neotales/age";
 * declare const source: AgePayloadSource, identity: string;
 * const reader = await openSeekableAge(source, identity);
 * ```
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
    throw new AgeError(
      "AGE_INVALID_INPUT",
      `${label} must be Uint8Array ≤ 64 MiB`,
    );
  }
}

function checkCiphertext(bytes: Uint8Array): void {
  if (
    !(bytes instanceof Uint8Array) || bytes.byteLength > MAX_CIPHERTEXT_BYTES
  ) {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "ciphertext exceeds the 64 MiB plaintext limit",
    );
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
    if (bytes.length > 1024 * 1024) {
      throw new AgeError("AGE_INVALID_INPUT", "Age header exceeds 1 MiB");
    }
    throw new AgeError("AGE_INVALID_INPUT", "Truncated age header");
  }
  const headerText = utf8Decode(bytes.subarray(0, end), false);
  const stanza = headerText.split("\n").find((line) =>
    line.startsWith("-> scrypt ")
  );
  if (stanza === undefined) return;
  const args = stanza.split(" ");
  const logN = Number(args[3]);
  if (
    args.length !== 4 || !Number.isInteger(logN) || logN < 1 ||
    logN > MAX_SCRYPT_LOG_N
  ) {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "scrypt header work factor exceeds the supported cap",
    );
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
          marker.every((part, index) =>
            headerBytes[length - marker.length + index] === part
          )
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
      if (!checked) {
        throw new AgeError("AGE_INVALID_INPUT", "Truncated age header");
      }
    },
  });
}

function checkSignal(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new AgeError("AGE_ABORTED", "Age operation was aborted");
  }
}

function checkLogN(logN: number): void {
  if (
    !Number.isInteger(logN) || logN < MIN_SCRYPT_LOG_N ||
    logN > MAX_SCRYPT_LOG_N
  ) {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "scrypt logN must be an integer from 10 through 20",
    );
  }
}

function resolveMaxBytes(maxBytes?: number): number {
  if (maxBytes === undefined) return MAX_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || maxBytes > MAX_BYTES) {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "maxBytes must be an integer from 0 through 64 MiB",
    );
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
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "maxBytes is too large to bound safely",
    );
  }
  return budget;
}

/** Reject plaintext above `maxBytes` before any encryption work begins. */
function checkPlaintextLimit(plaintext: Uint8Array, maxBytes?: number): void {
  const resolved = resolveMaxBytes(maxBytes);
  if (plaintext.byteLength > resolved) {
    throw new AgeError("AGE_LIMIT", "Plaintext exceeds maxBytes");
  }
}

/**
 * Pre-decrypt bound: a valid age file for plaintext of at most `maxBytes`
 * cannot exceed the STREAM ciphertext budget (1 MiB header cap + nonce +
 * per-chunk tags), so anything larger is rejected before decryption runs.
 * Files within the budget still get the exact post-decrypt length check.
 */
function checkCiphertextLimit(ciphertext: Uint8Array, maxBytes: number): void {
  if (ciphertext.byteLength > streamCiphertextBudget(maxBytes)) {
    throw new AgeError("AGE_LIMIT", "Ciphertext exceeds maxBytes budget");
  }
}

function resolveStreamMaxBytes(maxBytes?: number): number {
  const resolved = maxBytes ?? MAX_BYTES;
  if (!Number.isSafeInteger(resolved) || resolved < 0) {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "maxBytes must be a non-negative safe integer",
    );
  }
  streamCiphertextBudget(resolved);
  return resolved;
}

function checkRecipients(recipients: readonly string[]): void {
  if (recipients.length === 0 || recipients.length > MAX_IDENTITIES) {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "Provide between 1 and 64 recipients",
    );
  }
  const classes = new Set(recipients.map((recipient) => {
    if (recipient.startsWith("age1tag")) {
      return recipient.startsWith("age1tagpq")
        ? "tagged-hybrid"
        : "tagged-classic";
    }
    if (recipient.startsWith("age1pq1")) return "hybrid";
    if (recipient.startsWith("age1")) return "x25519";
    throw new AgeError(
      "AGE_UNSUPPORTED_CAPABILITY",
      "Recipient type is not supported by this API",
    );
  }));
  if (classes.size > 1) {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "Mixed recipient security labels are not allowed",
    );
  }
}

/**
 * Generate an age X25519 identity and its corresponding recipient string.
 * Keep the returned identity secret; it is the private decryption key.
 *
 * @returns The private identity and its public recipient.
 * @throws {Error} If the underlying key generation or recipient derivation fails.
 * @example
 * ```ts
 * import { generateX25519KeyPair } from "@neotales/age";
 * const keys = await generateX25519KeyPair();
 * ```
 */
export async function generateX25519KeyPair(): Promise<{
  identity: string;
  recipient: string;
}> {
  const identity = await generateX25519Identity();
  return { identity, recipient: await identityToRecipientUpstream(identity) };
}

/**
 * Generate a native ML-KEM-768 + X25519 hybrid age identity (no fallback).
 *
 * @returns The private identity and its public recipient.
 * @example
 * ```ts
 * import { generateHybridKeyPair } from "@neotales/age";
 * const keys = await generateHybridKeyPair();
 * ```
 */
export async function generateHybridKeyPair(): Promise<
  { identity: string; recipient: string }
> {
  const identity = await generateHybridIdentity();
  return { identity, recipient: await identityToRecipientUpstream(identity) };
}

/**
 * Generate a new hybrid age identity by default. Use generateX25519KeyPair for classical compatibility.
 *
 * @returns The private identity and its public recipient.
 * @example
 * ```ts
 * import { generateKeyPair } from "@neotales/age";
 * const keys = await generateKeyPair();
 * ```
 */
export async function generateKeyPair(): Promise<
  { identity: string; recipient: string }
> {
  const identity = await generateHybridIdentity();
  return { identity, recipient: await identityToRecipientUpstream(identity) };
}

/** Key-generation algorithm accepted by {@link generateIdentity} (vael:age-aligned). */
export type AgeAlgorithm = "mlkem768x25519" | "x25519";
/** Alias for the key-generation algorithm. */
export type AgeGenerateAlgorithm = AgeAlgorithm;

/**
 * Generate an age identity and recipient (vael:age-aligned).
 * Defaults to post-quantum hybrid `mlkem768x25519`; pass `{ algorithm: "x25519" }` for classical.
 *
 * @param options Key-generation algorithm selection.
 * @returns The private identity and its public recipient.
 * @throws {AgeError} With code `AGE_INVALID_INPUT` for an unsupported algorithm.
 * @example
 * ```ts
 * import { generateIdentity } from "@neotales/age";
 * const keys = await generateIdentity({ algorithm: "x25519" });
 * ```
 */
export async function generateIdentity(
  options: { algorithm?: AgeAlgorithm } = {},
): Promise<{ identity: string; recipient: string }> {
  const algorithm = options.algorithm ?? "mlkem768x25519";
  if (algorithm !== "mlkem768x25519" && algorithm !== "x25519") {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "algorithm must be mlkem768x25519 or x25519",
    );
  }
  return algorithm === "x25519"
    ? await generateX25519KeyPair()
    : await generateHybridKeyPair();
}

/**
 * Derive the recipient string for an identity (vael:age-aligned re-export).
 *
 * @param identity Native age private identity.
 * @returns Its public recipient string.
 * @throws {AgeError} With code `AGE_IDENTITY` if the identity is invalid.
 * @example
 * ```ts
 * import { generateIdentity, identityToRecipient } from "@neotales/age";
 * const keys = await generateIdentity();
 * const recipient = await identityToRecipient(keys.identity);
 * ```
 */
export async function identityToRecipient(identity: string): Promise<string> {
  try {
    return await identityToRecipientUpstream(identity);
  } catch (cause) {
    throw new AgeError("AGE_IDENTITY", "Invalid age identity", cause);
  }
}

/** Options for recipient-first byte-array encryption. */
export interface AgeEncryptOptions {
  /** Signal checked before and after asynchronous encryption. */
  signal?: AbortSignal;
  /** Require all recipients to be post-quantum hybrid recipients. */
  requirePostQuantum?: boolean;
  /** Maximum plaintext bytes, from zero to 64 MiB; defaults to 64 MiB. */
  maxBytes?: number;
}
/** Options for identity-first byte-array decryption. */
export interface AgeDecryptOptions {
  /** Signal checked before and after asynchronous decryption. */
  signal?: AbortSignal;
  /** Maximum plaintext bytes, from zero to 64 MiB; defaults to 64 MiB. */
  maxBytes?: number;
}

/**
 * Encrypt for one or more recipients (vael:age-aligned recipient-first order).
 * SSH recipient lines (`ssh-ed25519 …`/`ssh-rsa …`) are routed to the SSH
 * recipient implementation when a single such line is given.
 * `signal` is checked before and after the asynchronous encryption step on
 * every path (it cannot interrupt upstream cryptography already in progress),
 * and `maxBytes` bounds the plaintext length before encryption begins on
 * every path (single-recipient, multi-recipient, SSH, and passphrase alike).
 * Aborted operations throw `AgeError` with code `AGE_ABORTED`; plaintext over
 * `maxBytes` throws `AGE_LIMIT`.
 *
 * @param recipients One recipient or an array of same-label recipients.
 * @param plaintext Bytes to encrypt.
 * @param options Cancellation, post-quantum requirement, and plaintext limit.
 * @returns Binary age ciphertext.
 * @throws {AgeError} On invalid input, unsupported recipients, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { encrypt, generateIdentity } from "@neotales/age";
 * const keys = await generateIdentity();
 * const ciphertext = await encrypt(keys.recipient, new Uint8Array([1]));
 * ```
 */
export async function encrypt(
  recipients: string | readonly string[],
  plaintext: Uint8Array,
  options: AgeEncryptOptions = {},
): Promise<Uint8Array> {
  const list = typeof recipients === "string" ? [recipients] : [...recipients];
  checkSignal(options.signal);
  if (plaintext instanceof Uint8Array) {
    checkPlaintextLimit(plaintext, options.maxBytes);
  }
  if (
    options.requirePostQuantum &&
    list.some((r) => !r.startsWith("age1pq1") && !r.startsWith("age1tagpq"))
  ) {
    throw new AgeError(
      "AGE_UNSUPPORTED",
      "A post-quantum recipient is required",
    );
  }
  if (
    list.length === 1 &&
    (list[0].startsWith("ssh-ed25519 ") || list[0].startsWith("ssh-rsa "))
  ) {
    return await encryptForSshRecipient(plaintext, list[0], options);
  }
  return list.length === 1
    ? await encryptForRecipient(plaintext, list[0], options)
    : await encryptForRecipients(plaintext, list, options);
}

/**
 * Decrypt with one or more identities (vael:age-aligned identity-first order).
 * `signal` is checked before and after decryption on every path, and
 * `maxBytes` bounds the plaintext: ciphertext that cannot possibly fit
 * within `maxBytes` (STREAM budget) is rejected before decryption, and the
 * exact plaintext length is checked again after decryption.
 *
 * @param identities One native identity or an array of identities.
 * @param ciphertext Binary age ciphertext.
 * @param options Cancellation and plaintext byte limit.
 * @returns Decrypted plaintext.
 * @throws {AgeError} On invalid input, `AGE_AUTH`, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { decrypt, encrypt, generateIdentity } from "@neotales/age";
 * const keys = await generateIdentity();
 * const ciphertext = await encrypt(keys.recipient, new Uint8Array([1]));
 * const plaintext = await decrypt(keys.identity, ciphertext);
 * ```
 */
export async function decrypt(
  identities: string | readonly string[],
  ciphertext: Uint8Array,
  options: AgeDecryptOptions = {},
): Promise<Uint8Array> {
  const list = typeof identities === "string" ? [identities] : [...identities];
  checkSignal(options.signal);
  return list.length === 1
    ? await decryptWithIdentity(ciphertext, list[0], options)
    : await decryptWithIdentities(ciphertext, list, options);
}

/**
 * Encrypt for an OpenSSH public-key line; alias kept aligned with `vael:age` naming.
 *
 * @param publicKeyLine OpenSSH Ed25519 or RSA public-key line.
 * @param plaintext Bytes to encrypt.
 * @param options Cancellation and plaintext byte limit.
 * @returns Binary age ciphertext.
 * @throws {AgeError} On invalid input, unsupported key, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { encryptWithSshRecipient } from "@neotales/age";
 * declare const publicKeyLine: string;
 * const ciphertext = await encryptWithSshRecipient(publicKeyLine, new Uint8Array([1]));
 * ```
 */
export async function encryptWithSshRecipient(
  publicKeyLine: string,
  plaintext: Uint8Array,
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<Uint8Array> {
  return await encryptForSshRecipient(plaintext, publicKeyLine, options);
}

/**
 * Encrypt binary plaintext for one supported native age recipient; snapshots plaintext before awaiting.
 * `signal`/`maxBytes` are enforced before and after the async step.
 *
 * @param plaintext Bytes to encrypt.
 * @param recipient Native or tagged age recipient.
 * @param options Cancellation and plaintext byte limit.
 * @returns Binary age ciphertext.
 * @throws {AgeError} On invalid input, unsupported recipient, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { encryptForRecipient, generateIdentity } from "@neotales/age";
 * const keys = await generateIdentity();
 * const ciphertext = await encryptForRecipient(new Uint8Array([1]), keys.recipient);
 * ```
 */
export async function encryptForRecipient(
  plaintext: Uint8Array,
  recipient: string,
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  checkPlaintextLimit(plaintext, options.maxBytes);
  checkSignal(options.signal);
  plaintext = Uint8Array.from(plaintext);
  checkRecipients([recipient]);
  const encrypter = new Encrypter();
  encrypter.addRecipient(upstreamRecipient(recipient));
  const ciphertext = await encrypter.encrypt(plaintext);
  checkSignal(options.signal);
  checkCiphertext(ciphertext);
  return ciphertext;
}

/**
 * Encrypt for same-label X25519 or hybrid recipients; snapshots plaintext before awaiting.
 *
 * @param plaintext Bytes to encrypt.
 * @param recipients One to 64 same-label native or tagged age recipients.
 * @param options Cancellation and plaintext byte limit.
 * @returns Binary age ciphertext.
 * @throws {AgeError} On invalid input, unsupported recipient, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { encryptForRecipients, generateIdentity } from "@neotales/age";
 * const keys = await generateIdentity();
 * const ciphertext = await encryptForRecipients(new Uint8Array([1]), [keys.recipient]);
 * ```
 */
export async function encryptForRecipients(
  plaintext: Uint8Array,
  recipients: readonly string[],
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  checkPlaintextLimit(plaintext, options.maxBytes);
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

/**
 * Encrypt only to a native hybrid recipient; no classical fallback is attempted.
 *
 * @param plaintext Bytes to encrypt.
 * @param recipient Native hybrid recipient.
 * @param options Cancellation and plaintext byte limit.
 * @returns Binary age ciphertext.
 * @throws {AgeError} On invalid input, unsupported recipient, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { encryptForHybridRecipient, generateHybridKeyPair } from "@neotales/age";
 * const keys = await generateHybridKeyPair();
 * const ciphertext = await encryptForHybridRecipient(new Uint8Array([1]), keys.recipient);
 * ```
 */
export async function encryptForHybridRecipient(
  plaintext: Uint8Array,
  recipient: string,
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<Uint8Array> {
  if (!recipient.startsWith("age1pq1")) {
    throw new AgeError(
      "AGE_UNSUPPORTED_CAPABILITY",
      "A native hybrid recipient is required",
    );
  }
  return await encryptForRecipients(plaintext, [recipient], options);
}

/**
 * Encrypt for an unadorned OpenSSH Ed25519 or RSA public key line. Plaintext is
 * checked against the 64 MiB cap and snapshotted before asynchronous parsing.
 * SSH identities are not accepted; SSH recipients cannot be mixed with tagged,
 * native hybrid, or X25519 recipients through this API.
 *
 * @param plaintext Bytes to encrypt.
 * @param publicKeyLine OpenSSH Ed25519 or RSA public-key line.
 * @param options Cancellation and plaintext byte limit.
 * @returns Binary age ciphertext.
 * @throws {AgeError} On invalid input, unsupported key, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { encryptForSshRecipient } from "@neotales/age";
 * declare const publicKeyLine: string;
 * const ciphertext = await encryptForSshRecipient(new Uint8Array([1]), publicKeyLine);
 * ```
 */
export async function encryptForSshRecipient(
  plaintext: Uint8Array,
  publicKeyLine: string,
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  checkPlaintextLimit(plaintext, options.maxBytes);
  checkSignal(options.signal);
  const plaintextSnapshot = Uint8Array.from(plaintext);
  const recipient = await SshRecipient.parse(publicKeyLine);
  checkSignal(options.signal);
  const encrypter = new Encrypter();
  encrypter.addRecipient(recipient);
  const ciphertext = await encrypter.encrypt(plaintextSnapshot);
  checkSignal(options.signal);
  checkCiphertext(ciphertext);
  return ciphertext;
}

/**
 * Decrypt an age file using a native age identity.
 * Copies ciphertext before awaiting; output above `maxBytes` is rejected.
 *
 * @param ciphertext Binary age ciphertext.
 * @param identity Native age identity.
 * @param options Cancellation and plaintext byte limit.
 * @returns Decrypted plaintext.
 * @throws {AgeError} On invalid input, `AGE_AUTH`, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { decryptWithIdentity } from "@neotales/age";
 * declare const ciphertext: Uint8Array, identity: string;
 * const plaintext = await decryptWithIdentity(ciphertext, identity);
 * ```
 */
export async function decryptWithIdentity(
  ciphertext: Uint8Array,
  identity: string,
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<Uint8Array> {
  const maxBytes = resolveMaxBytes(options.maxBytes);
  checkCiphertext(ciphertext);
  checkCiphertextLimit(ciphertext, maxBytes);
  checkSignal(options.signal);
  ciphertext = Uint8Array.from(ciphertext);
  const decrypter = new Decrypter();
  decrypter.addIdentity(identity);
  validateHeaderWorkFactor(ciphertext);
  let plaintext: Uint8Array;
  try {
    plaintext = await decrypter.decrypt(ciphertext);
  } catch (cause) {
    throw new AgeError("AGE_AUTH", "Age decryption failed", cause);
  }
  checkSignal(options.signal);
  if (plaintext.byteLength > maxBytes) {
    throw new AgeError("AGE_LIMIT", "Decrypted plaintext exceeds maxBytes");
  }
  return plaintext;
}

/**
 * Decrypt with multiple identities; the upstream backend tries each identity.
 * Copies ciphertext before awaiting and rejects output above `maxBytes`.
 *
 * @param ciphertext Binary age ciphertext.
 * @param identities One to 64 native age identities.
 * @param options Cancellation and plaintext byte limit.
 * @returns Decrypted plaintext.
 * @throws {AgeError} On invalid input, `AGE_AUTH`, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { decryptWithIdentities } from "@neotales/age";
 * declare const ciphertext: Uint8Array, identity: string;
 * const plaintext = await decryptWithIdentities(ciphertext, [identity]);
 * ```
 */
export async function decryptWithIdentities(
  ciphertext: Uint8Array,
  identities: readonly string[],
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<Uint8Array> {
  const maxBytes = resolveMaxBytes(options.maxBytes);
  checkCiphertext(ciphertext);
  checkCiphertextLimit(ciphertext, maxBytes);
  ciphertext = Uint8Array.from(ciphertext);
  checkSignal(options.signal);
  if (identities.length === 0 || identities.length > MAX_IDENTITIES) {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "Provide between 1 and 64 identities",
    );
  }
  const decrypter = new Decrypter();
  for (const identity of identities) decrypter.addIdentity(identity);
  validateHeaderWorkFactor(ciphertext);
  let plaintext: Uint8Array;
  try {
    plaintext = await decrypter.decrypt(ciphertext);
  } catch (cause) {
    throw new AgeError("AGE_AUTH", "Age decryption failed", cause);
  }
  checkSignal(options.signal);
  if (plaintext.byteLength > maxBytes) {
    throw new AgeError("AGE_LIMIT", "Decrypted plaintext exceeds maxBytes");
  }
  return plaintext;
}

/**
 * Encrypt binary plaintext with age's scrypt-based passphrase recipient.
 * Passphrases need sufficient entropy to resist offline guessing.
 * Plaintext is copied before awaiting; `signal` requests cancellation but cannot
 * interrupt upstream cryptography already in progress.
 *
 * @param plaintext Bytes to encrypt.
 * @param passphrase Secret passphrase.
 * @param options Cancellation, plaintext limit, and scrypt logN (10–20, default 18).
 * @returns Binary age ciphertext.
 * @throws {AgeError} On invalid input, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { encryptWithPassphrase } from "@neotales/age";
 * declare const passphrase: string;
 * const ciphertext = await encryptWithPassphrase(new Uint8Array([1]), passphrase);
 * ```
 */
export async function encryptWithPassphrase(
  plaintext: Uint8Array,
  passphrase: string,
  options: { scryptLogN?: number; signal?: AbortSignal; maxBytes?: number } =
    {},
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  checkPlaintextLimit(plaintext, options.maxBytes);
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
 *
 * @param ciphertext Binary age ciphertext.
 * @param passphrase Secret passphrase.
 * @param options Cancellation and plaintext byte limit.
 * @returns Decrypted plaintext.
 * @throws {AgeError} On invalid input, `AGE_AUTH`, `AGE_LIMIT`, or `AGE_ABORTED`.
 * @example
 * ```ts
 * import { decryptWithPassphrase } from "@neotales/age";
 * declare const ciphertext: Uint8Array, passphrase: string;
 * const plaintext = await decryptWithPassphrase(ciphertext, passphrase);
 * ```
 */
export async function decryptWithPassphrase(
  ciphertext: Uint8Array,
  passphrase: string,
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<Uint8Array> {
  const maxBytes = resolveMaxBytes(options.maxBytes);
  checkCiphertext(ciphertext);
  checkCiphertextLimit(ciphertext, maxBytes);
  ciphertext = Uint8Array.from(ciphertext);
  checkSignal(options.signal);
  const decrypter = new Decrypter();
  decrypter.addPassphrase(passphrase);
  validateHeaderWorkFactor(ciphertext);
  let plaintext: Uint8Array;
  try {
    plaintext = await decrypter.decrypt(ciphertext);
  } catch (cause) {
    throw new AgeError("AGE_AUTH", "Age decryption failed", cause);
  }
  checkSignal(options.signal);
  if (plaintext.byteLength > maxBytes) {
    throw new AgeError("AGE_LIMIT", "Decrypted plaintext exceeds maxBytes");
  }
  return plaintext;
}

/**
 * Encode a binary age file as ASCII armor.
 *
 * @param ciphertext Binary age ciphertext.
 * @returns ASCII-armored ciphertext.
 * @throws {AgeError} With code `AGE_INVALID_INPUT` if ciphertext exceeds the byte-array cap.
 * @example
 * ```ts
 * import { encodeArmor } from "@neotales/age";
 * declare const ciphertext: Uint8Array;
 * const armored = encodeArmor(ciphertext);
 * ```
 */
export function encodeArmor(ciphertext: Uint8Array): string {
  checkCiphertext(ciphertext);
  return armor.encode(ciphertext);
}

/**
 * Decode ASCII armor with an input bound; returns the binary age file.
 *
 * @param encoded ASCII-armored age file.
 * @returns Binary age ciphertext.
 * @throws {AgeError} With code `AGE_INVALID_INPUT` when input or output exceeds its limit.
 * @throws {Error} If the armor is malformed.
 * @example
 * ```ts
 * import { decodeArmor } from "@neotales/age";
 * declare const armored: string;
 * const ciphertext = decodeArmor(armored);
 * ```
 */
export function decodeArmor(encoded: string): Uint8Array {
  if (encoded.length > MAX_BYTES * 2) {
    throw new AgeError("AGE_INVALID_INPUT", "Armored input exceeds limit");
  }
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
 *
 * @param plaintext Stream of plaintext byte chunks.
 * @param recipient One recipient or an array of same-label recipients.
 * @param options Abort signal and maximum plaintext bytes.
 * @returns A stream of binary age ciphertext chunks.
 * @throws {AgeError} With `AGE_ABORTED` on signal abort or `AGE_INVALID_INPUT` for limits.
 * @throws {TypeError} If the input stream is locked.
 * @example
 * ```ts
 * import { encryptStream, generateIdentity } from "@neotales/age";
 * const keys = await generateIdentity();
 * const input = new ReadableStream<Uint8Array>({ start(c) { c.close(); } });
 * const ciphertext = await encryptStream(input, keys.recipient);
 * ```
 */
export async function encryptStream(
  plaintext: ReadableStream<Uint8Array>,
  recipient: string | readonly string[],
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<ReadableStream<Uint8Array>> {
  const signal = options.signal;
  const maxBytes = resolveStreamMaxBytes(options.maxBytes);
  const maxCiphertextBytes = streamCiphertextBudget(maxBytes);
  checkSignal(signal);
  const recipientList = typeof recipient === "string"
    ? [recipient]
    : [...recipient];
  checkRecipients(recipientList);
  const sourceReader = plaintext.getReader();
  let encryptedReader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let cleaned = false;
  let onAbort: (() => void) | undefined;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (onAbort !== undefined) signal?.removeEventListener("abort", onAbort);
    try {
      sourceReader.releaseLock();
    } catch { /* A pending read releases it when settled. */ }
  };
  let total = 0;
  let cancellation: Promise<void> | undefined;
  const cancelSource = (
    reason: unknown = new AgeError("AGE_ABORTED", "Age stream was aborted"),
  ) => {
    cancellation ??= (async () => {
      const outputCancellation = encryptedReader === undefined
        ? undefined
        : Promise.resolve().then(() => encryptedReader!.cancel(reason)).catch(
          () => {},
        );
      await sourceReader.cancel(reason).catch(() => {});
      cleanup();
      if (outputCancellation !== undefined) {
        void outputCancellation.then(
          () => {
            try {
              encryptedReader?.releaseLock();
            } catch { /* Cancellation settles pending reads. */ }
          },
          () => {
            try {
              encryptedReader?.releaseLock();
            } catch { /* Cancellation settles pending reads. */ }
          },
        );
      }
    })();
    return cancellation;
  };
  onAbort = () => {
    void cancelSource();
  };
  signal?.addEventListener("abort", onAbort, { once: true });
  const bounded = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        checkSignal(signal);
        const { done, value } = await sourceReader.read();
        checkSignal(signal);
        if (done) {
          cleanup();
          controller.close();
          return;
        }
        total += value.byteLength;
        if (total > maxBytes) {
          await sourceReader.cancel();
          cleanup();
          controller.error(
            new AgeError(
              "AGE_INVALID_INPUT",
              "Plaintext stream exceeds maxBytes",
            ),
          );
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
    for (const r of recipientList) encrypter.addRecipient(upstreamRecipient(r));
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
          try {
            encryptedReader!.releaseLock();
          } catch { /* The final read has settled. */ }
          controller.close();
        } else {
          outputBytes += value.byteLength;
          if (outputBytes > maxCiphertextBytes) {
            throw new AgeError(
              "AGE_INVALID_INPUT",
              "Encrypted stream exceeds maxBytes budget",
            );
          }
          controller.enqueue(value);
        }
      } catch (error) {
        await cancelSource(error);
        try {
          encryptedReader?.releaseLock();
        } catch { /* Cancellation settles pending reads. */ }
        controller.error(error);
      }
    },
    async cancel(reason) {
      await cancelSource(reason);
      try {
        encryptedReader?.releaseLock();
      } catch { /* Cancellation settles pending reads. */ }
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
 *
 * @param ciphertext Stream of binary age ciphertext chunks.
 * @param identities One to 64 native age identities.
 * @param options Abort signal and maximum plaintext bytes.
 * @returns A stream of authenticated plaintext chunks.
 * @throws {AgeError} With `AGE_ABORTED` on signal abort or `AGE_INVALID_INPUT` for limits.
 * @throws {TypeError} If the input stream is locked.
 * @example
 * ```ts
 * import { decryptStream } from "@neotales/age";
 * declare const ciphertext: ReadableStream<Uint8Array>, identity: string;
 * const plaintext = await decryptStream(ciphertext, identity);
 * ```
 */
export async function decryptStream(
  ciphertext: ReadableStream<Uint8Array>,
  identities: string | readonly string[],
  options: { signal?: AbortSignal; maxBytes?: number } = {},
): Promise<ReadableStream<Uint8Array>> {
  const signal = options.signal;
  const maxBytes = resolveStreamMaxBytes(options.maxBytes);
  const maxCiphertextBytes = streamCiphertextBudget(maxBytes);
  checkSignal(signal);
  const identityList = typeof identities === "string"
    ? [identities]
    : [...identities];
  if (identityList.length === 0 || identityList.length > MAX_IDENTITIES) {
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "Provide between 1 and 64 identities",
    );
  }
  const decrypter = new Decrypter();
  for (const identity of identityList) decrypter.addIdentity(identity);
  const cipherReader = ciphertext.getReader();
  let plaintextReader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let cleaned = false;
  let onAbort: (() => void) | undefined;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (onAbort !== undefined) signal?.removeEventListener("abort", onAbort);
    try {
      cipherReader.releaseLock();
    } catch { /* A pending read releases it when settled. */ }
  };
  let inputBytes = 0;
  let cancellation: Promise<void> | undefined;
  const cancelCiphertext = (
    reason: unknown = new AgeError("AGE_ABORTED", "Age stream was aborted"),
  ) => {
    cancellation ??= (async () => {
      const outputCancellation = plaintextReader === undefined
        ? undefined
        : Promise.resolve().then(() => plaintextReader!.cancel(reason)).catch(
          () => {},
        );
      await cipherReader.cancel(reason).catch(() => {});
      cleanup();
      if (outputCancellation !== undefined) {
        void outputCancellation.then(
          () => {
            try {
              plaintextReader?.releaseLock();
            } catch { /* Cancellation settles pending reads. */ }
          },
          () => {
            try {
              plaintextReader?.releaseLock();
            } catch { /* Cancellation settles pending reads. */ }
          },
        );
      }
    })();
    return cancellation;
  };
  onAbort = () => {
    void cancelCiphertext();
  };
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
          controller.error(
            new AgeError(
              "AGE_INVALID_INPUT",
              "Ciphertext stream exceeds maxBytes budget",
            ),
          );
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
    const guardedCiphertext = boundedCiphertext.pipeThrough(
      guardHeaderWorkFactor(),
    );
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
          try {
            plaintextReader!.releaseLock();
          } catch { /* The final read has settled. */ }
          controller.close();
          return;
        }
        outputBytes += value.byteLength;
        if (outputBytes > maxBytes) {
          throw new AgeError(
            "AGE_INVALID_INPUT",
            "Plaintext stream exceeds maxBytes",
          );
        }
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
 *
 * @param header Detached age header, at most 1 MiB.
 * @param identity Native age identity.
 * @returns An authenticated marker.
 * @throws {AgeError} With `AGE_INVALID_INPUT` for malformed, oversized, or unauthenticated headers.
 * @example
 * ```ts
 * import { authenticateDetachedHeader } from "@neotales/age";
 * declare const header: Uint8Array, identity: string;
 * const result = await authenticateDetachedHeader(header, identity);
 * ```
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
    throw new AgeError(
      "AGE_INVALID_INPUT",
      "Detached age header is malformed or unauthenticated",
      cause,
    );
  } finally {
    fileKey?.fill(0);
  }
}

/** Header inspection result returned by {@link inspect} / {@link inspectAgeHeader}. */
export interface AgeHeaderInspection {
  /** Inspection does not authenticate the header. */
  readonly authenticated: false;
  /** Post-quantum classification inferred from visible stanza types. */
  readonly postQuantumStatus: "yes" | "no" | "unknown";
  /** Whether postQuantumStatus is "yes". */
  readonly isPostQuantum: boolean;
  /** Visible stanza types in header order. */
  readonly stanzaTypes: string[];
  /** Number of visible stanzas. */
  readonly stanzaCount: number;
  /** Classification of the visible stanza types. */
  readonly classification:
    | "hybrid"
    | "classical"
    | "passphrase"
    | "mixed"
    | "unknown";
  /** Parsed scrypt work factor, or null when no scrypt stanza is present. */
  readonly scryptLogN: number | null;
}

const PQ_STANZAS = new Set([
  "mlkem768x25519",
  "mlkem768p256tagv2",
  "mlkem768p256tag",
]);
const CLASSICAL_STANZAS = new Set([
  "X25519",
  "p256tagv2",
  "p256tag",
  "ssh-ed25519",
  "ssh-rsa",
]);

/**
 * Synchronously inspect visible header stanza types without authenticating or
 * copying the ciphertext (only the first 1 MiB header is scanned, in place).
 * Correctly classifies `p256tagv2` / `mlkem768p256tagv2` tagged stanzas and
 * SSH stanzas. Result is unauthenticated metadata.
 *
 * Post-quantum contract: `postQuantumStatus` is `"yes"` only when at least
 * one stanza is a post-quantum hybrid (`mlkem768x25519`,
 * `mlkem768p256tagv2`, or `mlkem768p256tag`) and no stanza is a non-PQ,
 * non-scrypt stanza. A scrypt (passphrase) stanza is never post-quantum:
 * scrypt-only files report `"no"`, and a hybrid stanza mixed with classical
 * or unknown stanzas does not report `"yes"`. `isPostQuantum` is exactly
 * `postQuantumStatus === "yes"`.
 *
 * @param ciphertext Binary age ciphertext.
 * @returns Unauthenticated header metadata.
 * @throws {AgeError} With `AGE_INVALID_INPUT`, `AGE_DETACHED`, or `AGE_FORMAT` for invalid input.
 * @example
 * ```ts
 * import { inspect } from "@neotales/age";
 * declare const ciphertext: Uint8Array;
 * const metadata = inspect(ciphertext);
 * ```
 */
export function inspect(ciphertext: Uint8Array): AgeHeaderInspection {
  checkCiphertext(ciphertext);
  if ((ciphertext.buffer as { detached?: boolean }).detached) {
    throw new AgeError("AGE_DETACHED", "ciphertext buffer is detached");
  }
  let end = -1;
  const scanLimit = Math.min(ciphertext.length, 1024 * 1024 + 5);
  for (let index = 0; index + 4 < scanLimit; index++) {
    if (
      ciphertext[index] === 10 && ciphertext[index + 1] === 45 &&
      ciphertext[index + 2] === 45 && ciphertext[index + 3] === 45 &&
      ciphertext[index + 4] === 32
    ) {
      end = index;
      break;
    }
    if (index > 1024 * 1024) break;
  }
  if (end < 0 || end > 1024 * 1024) {
    throw new AgeError("AGE_FORMAT", "Invalid or oversized age header");
  }
  const headerText = utf8Decode(ciphertext.subarray(0, end), false);
  const types = headerText.split("\n").filter((line) => line.startsWith("-> "))
    .map((line) => line.slice(3).split(" ")[0]);
  const scrypt = headerText.split("\n").find((line) =>
    line.startsWith("-> scrypt ")
  );
  const classes = new Set(
    types.map((type) =>
      PQ_STANZAS.has(type)
        ? "hybrid"
        : CLASSICAL_STANZAS.has(type)
        ? "classical"
        : type === "scrypt"
        ? "passphrase"
        : "unknown"
    ),
  );
  const classification = classes.size > 1
    ? "mixed"
    : [...classes][0] ?? "unknown";
  let postQuantumStatus: AgeHeaderInspection["postQuantumStatus"] = "unknown";
  const hasPq = types.some((t) => PQ_STANZAS.has(t));
  const hasNonPqNonScrypt = types.some((t) =>
    !PQ_STANZAS.has(t) && t !== "scrypt"
  );
  if (hasPq && !hasNonPqNonScrypt) {
    postQuantumStatus = "yes";
  } else if (types.some((t) => CLASSICAL_STANZAS.has(t))) {
    postQuantumStatus = "no";
  } else if (types.length > 0 && types.every((t) => t === "scrypt")) {
    // A passphrase-only file is not a post-quantum hybrid recipient.
    postQuantumStatus = "no";
  }
  return {
    authenticated: false,
    postQuantumStatus,
    isPostQuantum: postQuantumStatus === "yes",
    stanzaTypes: types,
    stanzaCount: types.length,
    classification,
    scryptLogN: scrypt === undefined ? null : Number(scrypt.split(" ")[3]),
  };
}

/**
 * Backwards-compatible alias for {@link inspect} (now synchronous).
 *
 * @param ciphertext Binary age ciphertext.
 * @returns Unauthenticated header metadata.
 * @throws {AgeError} With `AGE_INVALID_INPUT`, `AGE_DETACHED`, or `AGE_FORMAT` for invalid input.
 * @example
 * ```ts
 * import { inspectAgeHeader } from "@neotales/age";
 * declare const ciphertext: Uint8Array;
 * const metadata = inspectAgeHeader(ciphertext);
 * ```
 */
export function inspectAgeHeader(ciphertext: Uint8Array): AgeHeaderInspection {
  return inspect(ciphertext);
}
