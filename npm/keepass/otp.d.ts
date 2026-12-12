/** HMAC digest supported by HOTP and TOTP. */
export type OtpAlgorithm = "SHA1" | "SHA256" | "SHA512";
/** Output alphabet. Steam's five-character encoding is TOTP-only. */
export type OtpEncoder = "standard" | "steam";
/** Common HOTP/TOTP parameters. */
export interface OtpOptions {
    readonly algorithm?: OtpAlgorithm;
    readonly digits?: number;
    readonly encoder?: OtpEncoder;
}
/** TOTP parameters; time is always supplied explicitly in Unix milliseconds. */
export interface TotpOptions extends OtpOptions {
    readonly period?: number;
}
/** Parsed or serializable otpauth URI data. */
export interface OtpUri {
    readonly type: "hotp" | "totp";
    readonly secret: string;
    readonly label: string;
    readonly issuer?: string;
    readonly algorithm?: OtpAlgorithm;
    readonly digits?: number;
    readonly counter?: bigint;
    readonly period?: number;
    readonly image?: string;
    readonly encoder?: OtpEncoder;
}
/** Validation failure with a stable code and value-free message. */
export declare class OtpError extends Error {
    readonly code: "INVALID_INPUT" | "INVALID_URI" | "CRYPTO_UNAVAILABLE";
    constructor(code: OtpError["code"], message: string);
}
/**
 * Computes an RFC 4226 HOTP value using the available HMAC backend.
 * Counter must be an unsigned 64-bit integer. Digits defaults to 6; supported
 * digests are SHA1, SHA256, and SHA512. The secret is raw key bytes.
 */
export declare function hotp(secret: Uint8Array, counter: bigint, options?: OtpOptions): Promise<string>;
/**
 * Computes an RFC 6238 TOTP value at the supplied Unix time in milliseconds.
 * Period defaults to 30 seconds, digits to 6, and algorithm to SHA1. No clock
 * is read; timestamps before the Unix epoch are rejected.
 */
export declare function totp(secret: Uint8Array, timeMs: number, options?: TotpOptions): Promise<string>;
/** Encodes bytes as unpadded RFC 4648 Base32 for otpauth URIs. */
export declare function encodeOtpSecret(secret: Uint8Array): string;
/** Decodes strict, case-insensitive RFC 4648 Base32; padding is optional. */
export declare function decodeOtpSecret(encoded: string): Uint8Array;
/** Parses a strictly validated otpauth://hotp or otpauth://totp URI. */
export declare function parseOtpUri(input: string): OtpUri;
/** Serializes validated OTP fields to a canonical, percent-encoded otpauth URI. */
export declare function formatOtpUri(otp: OtpUri): string;
