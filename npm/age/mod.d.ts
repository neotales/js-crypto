export { AgeError } from "./errors.ts";
export type { AgeErrorCode } from "./errors.ts";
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
    readAt(offset: number, length: number, signal?: AbortSignal): Promise<Uint8Array>;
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
export declare function createAgeSeekReader(header: Uint8Array, identity: string, source: AgePayloadSource, limits?: AgeSeekLimits): Promise<AgeSeekReader>;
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
export declare function openSeekableAge(source: AgePayloadSource, identity: string, limits?: AgeSeekLimits): Promise<AgeSeekReader>;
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
export declare function generateX25519KeyPair(): Promise<{
    identity: string;
    recipient: string;
}>;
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
export declare function generateHybridKeyPair(): Promise<{
    identity: string;
    recipient: string;
}>;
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
export declare function generateKeyPair(): Promise<{
    identity: string;
    recipient: string;
}>;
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
export declare function generateIdentity(options?: {
    algorithm?: AgeAlgorithm;
}): Promise<{
    identity: string;
    recipient: string;
}>;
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
export declare function identityToRecipient(identity: string): Promise<string>;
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
export declare function encrypt(recipients: string | readonly string[], plaintext: Uint8Array, options?: AgeEncryptOptions): Promise<Uint8Array>;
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
export declare function decrypt(identities: string | readonly string[], ciphertext: Uint8Array, options?: AgeDecryptOptions): Promise<Uint8Array>;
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
export declare function encryptWithSshRecipient(publicKeyLine: string, plaintext: Uint8Array, options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<Uint8Array>;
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
export declare function encryptForRecipient(plaintext: Uint8Array, recipient: string, options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<Uint8Array>;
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
export declare function encryptForRecipients(plaintext: Uint8Array, recipients: readonly string[], options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<Uint8Array>;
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
export declare function encryptForHybridRecipient(plaintext: Uint8Array, recipient: string, options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<Uint8Array>;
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
export declare function encryptForSshRecipient(plaintext: Uint8Array, publicKeyLine: string, options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<Uint8Array>;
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
export declare function decryptWithIdentity(ciphertext: Uint8Array, identity: string, options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<Uint8Array>;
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
export declare function decryptWithIdentities(ciphertext: Uint8Array, identities: readonly string[], options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<Uint8Array>;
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
export declare function encryptWithPassphrase(plaintext: Uint8Array, passphrase: string, options?: {
    scryptLogN?: number;
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<Uint8Array>;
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
export declare function decryptWithPassphrase(ciphertext: Uint8Array, passphrase: string, options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<Uint8Array>;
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
export declare function encodeArmor(ciphertext: Uint8Array): string;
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
export declare function decodeArmor(encoded: string): Uint8Array;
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
export declare function encryptStream(plaintext: ReadableStream<Uint8Array>, recipient: string | readonly string[], options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<ReadableStream<Uint8Array>>;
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
export declare function decryptStream(ciphertext: ReadableStream<Uint8Array>, identities: string | readonly string[], options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<ReadableStream<Uint8Array>>;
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
export declare function authenticateDetachedHeader(header: Uint8Array, identity: string): Promise<{
    authenticated: true;
}>;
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
    readonly classification: "hybrid" | "classical" | "passphrase" | "mixed" | "unknown";
    /** Parsed scrypt work factor, or null when no scrypt stanza is present. */
    readonly scryptLogN: number | null;
}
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
export declare function inspect(ciphertext: Uint8Array): AgeHeaderInspection;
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
export declare function inspectAgeHeader(ciphertext: Uint8Array): AgeHeaderInspection;
