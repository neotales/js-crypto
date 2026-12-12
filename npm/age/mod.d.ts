import { Stanza } from "age-encryption";
/** Stable capability and input errors surfaced by this wrapper. */
export declare class AgeError extends Error {
    readonly code: "AGE_INVALID_INPUT" | "AGE_UNSUPPORTED_CAPABILITY" | "AGE_ABORTED";
    constructor(code: AgeError["code"], message: string, cause?: unknown);
}
/**
 * Create the pinned upstream recipient callback for a tagged-v2 public key.
 * Accepts `age1tag…` P-256 or `age1tagpq…` ML-KEM-768/P-256 public recipients;
 * no tagged private identity or decryptor is exposed.
 */
export declare function createTaggedV2Recipient(recipient: string): {
    wrapFileKey(fileKey: Uint8Array): Promise<Stanza[]>;
};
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
 */
export declare function openSeekableAge(source: AgePayloadSource, identity: string, limits?: AgeSeekLimits): Promise<AgeSeekReader>;
/**
 * Generate an age X25519 identity and its corresponding recipient string.
 * Keep the returned identity secret; it is the private decryption key.
 */
export declare function generateX25519KeyPair(): Promise<{
    identity: string;
    recipient: string;
}>;
/** Generate a native ML-KEM-768 + X25519 hybrid age identity (no fallback). */
export declare function generateHybridKeyPair(): Promise<{
    identity: string;
    recipient: string;
}>;
/** Generate a new hybrid age identity by default. Use generateX25519KeyPair for classical compatibility. */
export declare function generateKeyPair(): Promise<{
    identity: string;
    recipient: string;
}>;
/** Encrypt binary plaintext for one supported native age recipient; snapshots plaintext before awaiting. */
export declare function encryptForRecipient(plaintext: Uint8Array, recipient: string): Promise<Uint8Array>;
/** Encrypt for same-label X25519 or hybrid recipients; snapshots plaintext before awaiting. */
export declare function encryptForRecipients(plaintext: Uint8Array, recipients: readonly string[], options?: {
    signal?: AbortSignal;
}): Promise<Uint8Array>;
/** Encrypt only to a native hybrid recipient; no classical fallback is attempted. */
export declare function encryptForHybridRecipient(plaintext: Uint8Array, recipient: string, options?: {
    signal?: AbortSignal;
}): Promise<Uint8Array>;
/**
 * Encrypt for an unadorned OpenSSH Ed25519 or RSA public key line. Plaintext is
 * checked against the 64 MiB cap and snapshotted before asynchronous parsing.
 * SSH identities are not accepted; SSH recipients cannot be mixed with tagged,
 * native hybrid, or X25519 recipients through this API.
 */
export declare function encryptForSshRecipient(plaintext: Uint8Array, publicKeyLine: string): Promise<Uint8Array>;
/**
 * Decrypt an age file using a native age identity.
 * Copies ciphertext before awaiting; output above `maxBytes` is rejected.
 */
export declare function decryptWithIdentity(ciphertext: Uint8Array, identity: string, options?: {
    maxBytes?: number;
}): Promise<Uint8Array>;
/**
 * Decrypt with multiple identities; the upstream backend tries each identity.
 * Copies ciphertext before awaiting and rejects output above `maxBytes`.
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
 */
export declare function encryptWithPassphrase(plaintext: Uint8Array, passphrase: string, options?: {
    scryptLogN?: number;
    signal?: AbortSignal;
}): Promise<Uint8Array>;
/**
 * Decrypt an age file using its passphrase; `maxBytes` bounds returned plaintext.
 * Ciphertext is copied before awaiting; `signal` cannot interrupt upstream KDF work.
 */
export declare function decryptWithPassphrase(ciphertext: Uint8Array, passphrase: string, options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<Uint8Array>;
/** Encode a binary age file as ASCII armor. */
export declare function encodeArmor(ciphertext: Uint8Array): string;
/** Decode ASCII armor with an input bound; returns the binary age file. */
export declare function decodeArmor(encoded: string): Uint8Array;
/**
 * Encrypt a bounded Web Stream with upstream backpressure. `maxBytes` defaults
 * to 64 MiB; a larger finite safe integer opts into a larger stream. The
 * matching ciphertext budget includes a 1 MiB header and STREAM framing.
 * The input is locked/consumed until output EOF or cancellation; canceling output
 * cancels input. Options are snapshotted. Abort is observed at the next stream
 * boundary, not as rollback. The source reader lock and abort listener are
 * released on completion, cancellation, or failure.
 */
export declare function encryptStream(plaintext: ReadableStream<Uint8Array>, recipient: string, options?: {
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
 */
export declare function decryptStream(ciphertext: ReadableStream<Uint8Array>, identities: readonly string[], options?: {
    signal?: AbortSignal;
    maxBytes?: number;
}): Promise<ReadableStream<Uint8Array>>;
/**
 * Authenticate a detached header without exposing its file key.
 * Authentication covers the header MAC only, not any detached payload.
 */
export declare function authenticateDetachedHeader(header: Uint8Array, identity: string): Promise<{
    authenticated: true;
}>;
/** Inspect visible header stanza types without authenticating or validating provenance. */
export declare function inspectAgeHeader(ciphertext: Uint8Array): Promise<{
    authenticated: false;
    stanzaTypes: string[];
    classification: "hybrid" | "classical" | "passphrase" | "mixed" | "unknown";
    scryptLogN: number | null;
}>;
