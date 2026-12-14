import { CryptoError } from "./errors.ts";
export type { CryptoErrorCode } from "./errors.ts";
/** A deliberately non-specific error for malformed, unsupported, or unauthenticated envelopes. */
export declare class DotNetEnvelopeError extends CryptoError {
    readonly code: "DOTNET_ENVELOPE_INVALID";
    constructor();
}
/** A Web Crypto backend or operational failure, distinct from rejected envelope data. */
export declare class DotNetEnvelopeBackendError extends CryptoError {
    readonly code: "DOTNET_ENVELOPE_BACKEND";
    constructor();
}
/**
 * Encrypts with the current .NET AES-GCM password envelope (profile 1/32/32/4/12/16, PBKDF2-SHA-256/60,000).
 * Password is raw bytes (encode .NET strings as UTF-8); output is header, salt, nonce, tag, ciphertext.
 * Generates fresh random salt and nonce internally per call. Input/envelope is bounded to 64 MiB.
 * This is a compatibility profile, not a configurable password KDF or general .NET serialization API.
 */
export declare function encryptDotNetAesGcm(password: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array>;
/**
 * Opens only .NET AES-GCM profile 1/32/32/4/12/16 with PBKDF2-SHA-256/60,000.
 * Rejects unsupported headers and KDF costs before deriving; malformed input, wrong passwords,
 * and authentication failures share one error. No historical or fallback profiles are tried.
 * Envelope input is bounded to 64 MiB; password is raw bytes (UTF-8 encode .NET strings).
 */
export declare function decryptDotNetAesGcm(password: Uint8Array, envelope: Uint8Array): Promise<Uint8Array>;
/**
 * Encrypts using the current .NET profile 1/8/32/4/4: AES-256-CBC/HMAC-SHA-256,
 * PBKDF2-SHA-256/60,000, and an 8-byte salt. The tag covers BE metadata length, IV,
 * metadata, then ciphertext. Salt/IV are generated with Web Crypto per call.
 * Password is raw bytes (UTF-8 encode .NET strings); metadata is copied. Metadata
 * is limited to 1 MiB and envelope input/output to 64 MiB. Compatibility profile only.
 * Security note: the single PBKDF2 key shared by AES-CBC and HMAC-SHA-256
 * matches the .NET wire format exactly (see deriveCbcKeys); it is retained
 * for interoperability, not as a recommendation for new formats.
 */
export declare function encryptDotNetAes256CbcHmac(password: Uint8Array, plaintext: Uint8Array, metadata?: Uint8Array): Promise<Uint8Array>;
/**
 * Opens only .NET profile 1/8/32/4/4 with PBKDF2-SHA-256/60,000.
 * Validates framing before KDF and verifies HMAC via Web Crypto before decryption.
 * Metadata is limited to 1 MiB and envelope input to 64 MiB; password is raw bytes.
 * Historical MAC profiles are rejected, with no fallback.
 */
export declare function decryptDotNetAes256CbcHmac(password: Uint8Array, envelope: Uint8Array): Promise<{
    plaintext: Uint8Array;
    metadata: Uint8Array;
}>;
