/** Stable capability and input errors surfaced by this wrapper. */
export declare class AgeError extends Error {
    readonly code: "AGE_INVALID_INPUT" | "AGE_UNSUPPORTED_CAPABILITY" | "AGE_ABORTED";
    constructor(code: AgeError["code"], message: string);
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
/** Encrypt binary plaintext for one supported native age recipient. */
export declare function encryptForRecipient(plaintext: Uint8Array, recipient: string): Promise<Uint8Array>;
/** Encrypt for one or more same-label X25519 or hybrid recipients. */
export declare function encryptForRecipients(plaintext: Uint8Array, recipients: readonly string[], options?: {
    signal?: AbortSignal;
}): Promise<Uint8Array>;
/** Encrypt only to a native hybrid recipient; no classical fallback is attempted. */
export declare function encryptForHybridRecipient(plaintext: Uint8Array, recipient: string, options?: {
    signal?: AbortSignal;
}): Promise<Uint8Array>;
/** Decrypt an age file using a native age X25519 identity. */
export declare function decryptWithIdentity(ciphertext: Uint8Array, identity: string): Promise<Uint8Array>;
/** Decrypt with multiple identities; the upstream backend tries each identity. */
export declare function decryptWithIdentities(ciphertext: Uint8Array, identities: readonly string[], options?: {
    signal?: AbortSignal;
}): Promise<Uint8Array>;
/**
 * Encrypt binary plaintext with age's scrypt-based passphrase recipient.
 * Passphrases need sufficient entropy to resist offline guessing.
 */
export declare function encryptWithPassphrase(plaintext: Uint8Array, passphrase: string, options?: {
    scryptLogN?: number;
    signal?: AbortSignal;
}): Promise<Uint8Array>;
/** Decrypt an age file using its passphrase. */
export declare function decryptWithPassphrase(ciphertext: Uint8Array, passphrase: string, options?: {
    signal?: AbortSignal;
}): Promise<Uint8Array>;
/** Encode a binary age file as ASCII armor. */
export declare function encodeArmor(ciphertext: Uint8Array): string;
/** Decode ASCII armor with an input bound; returns the binary age file. */
export declare function decodeArmor(encoded: string): Uint8Array;
/** Encrypt at most 64 MiB from a Web Stream with upstream backpressure. */
export declare function encryptStream(plaintext: ReadableStream<Uint8Array>, recipient: string, options?: {
    signal?: AbortSignal;
}): Promise<ReadableStream<Uint8Array>>;
/** Decrypt a bounded age stream; consume to EOF to verify final authentication. */
export declare function decryptStream(ciphertext: ReadableStream<Uint8Array>, identities: readonly string[], options?: {
    signal?: AbortSignal;
}): Promise<ReadableStream<Uint8Array>>;
/** Decrypt a detached age header key; this does not verify any payload. */
export declare function decryptDetachedHeader(header: Uint8Array, identity: string): Promise<Uint8Array>;
/** Inspect visible header stanza types without authenticating or validating provenance. */
export declare function inspectAgeHeader(ciphertext: Uint8Array): Promise<{
    authenticated: false;
    stanzaTypes: string[];
    classification: "hybrid" | "classical" | "passphrase" | "mixed" | "unknown";
    scryptLogN: number | null;
}>;
