/** Supported KDBX4 outer ciphers. */
export type OuterCipher = "aes-256-cbc" | "chacha20";
/** Supported KDBX4 key derivation function identifiers. */
export type KdfKind = "aes-kdf" | "argon2d" | "argon2id";
/** Parsed public KDBX4 file header metadata; contains no decrypted database data. */
export interface Kdbx4Header {
    readonly version: "4.0" | "4.1";
    readonly cipher: OuterCipher;
    readonly kdf: KdfKind;
    readonly compression: "none" | "gzip";
    readonly bytesRead: number;
}
/** Stable error code exposed by {@link KdbxHeaderError}. */
export type KdbxHeaderErrorCode = "MALFORMED_HEADER" | "TRUNCATED_HEADER" | "UNSUPPORTED_HEADER" | "HEADER_LIMIT";
/** Error parsing an untrusted KDBX header. */
export declare class KdbxHeaderError extends Error {
    readonly code: KdbxHeaderErrorCode;
    constructor(code: KdbxHeaderErrorCode, message: string);
}
/**
 * Parses only the public outer header of a KDBX4 file, without authenticating,
 * decrypting, or validating the encrypted payload.
 *
 * This does not authenticate, decrypt, or validate the encrypted payload and
 * must not be used as evidence that a file is safe or that a password is valid.
 * Inputs over 1 MiB and malformed/unsupported headers fail with
 * {@link KdbxHeaderError}.
 */
export declare function readKdbx4Header(input: Uint8Array): Kdbx4Header;
