/**
 * Generate an age X25519 identity and its corresponding recipient string.
 * Keep the returned identity secret; it is the private decryption key.
 */
export declare function generateX25519KeyPair(): Promise<{
    identity: string;
    recipient: string;
}>;
/** Encrypt binary plaintext for a native age X25519 recipient. */
export declare function encryptForRecipient(plaintext: Uint8Array, recipient: string): Promise<Uint8Array>;
/** Decrypt an age file using a native age X25519 identity. */
export declare function decryptWithIdentity(ciphertext: Uint8Array, identity: string): Promise<Uint8Array>;
/**
 * Encrypt binary plaintext with age's scrypt-based passphrase recipient.
 * Passphrases need sufficient entropy to resist offline guessing.
 */
export declare function encryptWithPassphrase(plaintext: Uint8Array, passphrase: string): Promise<Uint8Array>;
/** Decrypt an age file using its passphrase. */
export declare function decryptWithPassphrase(ciphertext: Uint8Array, passphrase: string): Promise<Uint8Array>;
