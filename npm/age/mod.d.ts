/** Stable capability and input errors surfaced by this wrapper. */
export declare class AgeError extends Error {
    readonly code: "AGE_INVALID_INPUT" | "AGE_UNSUPPORTED_CAPABILITY" | "AGE_ABORTED";
    constructor(code: AgeError["code"], message: string, cause?: unknown);
}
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
 * Encrypt at most 64 MiB from a Web Stream with upstream backpressure.
 * The input is locked/consumed until output EOF or cancellation; canceling output
 * cancels input. Abort is observed at the next stream boundary, not as rollback.
 */
export declare function encryptStream(plaintext: ReadableStream<Uint8Array>, recipient: string, options?: {
    signal?: AbortSignal;
}): Promise<ReadableStream<Uint8Array>>;
/**
 * Decrypt a bounded age stream; consume to EOF to verify final authentication.
 * The ciphertext stream is locked/consumed until output EOF or cancellation.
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
