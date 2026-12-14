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
/** Parameter-object form accepted by {@link verifyHotp} (secret may be Base32 text). */
export interface HotpParams extends OtpOptions {
    readonly secret: Uint8Array | string;
    readonly counter: bigint | number;
}
/** Parameter-object form accepted by {@link verifyTotp}; `timeMs` is Unix milliseconds, `timestamp` (vael:keepass style) is Unix seconds. */
export interface TotpParams extends TotpOptions {
    readonly secret: Uint8Array | string;
    readonly timeMs?: number;
    readonly timestamp?: number;
}
/** Validation failure with a stable code and value-free message. */
export declare class OtpError extends Error {
    readonly code: "INVALID_INPUT" | "INVALID_URI" | "CRYPTO_UNAVAILABLE" | "KEEPASS_INVALID" | "KEEPASS_MALFORMED";
    constructor(code: OtpError["code"], message: string, cause?: unknown);
}
/**
 * Computes an RFC 4226 HOTP value synchronously using `@neotales/crypto`
 * pure-JS HMAC (no WebCrypto, Node, or Vael builtin probing, so it behaves
 * identically on every runtime). Counter must be an unsigned 64-bit integer.
 */
export declare function hotp(secret: Uint8Array, counter: bigint, options?: OtpOptions): string;
/**
 * Computes an RFC 6238 TOTP value at the supplied Unix time in milliseconds.
 * Period defaults to 30 seconds, digits to 6, and algorithm to SHA1. No clock
 * is read; timestamps before the Unix epoch are rejected.
 */
export declare function totp(secret: Uint8Array, timeMs: number, options?: TotpOptions): string;
/**
 * Verifies an HOTP code within a forward `lookahead` (default 0, max 10).
 * Accepts `(code, secret, counter, options?)` or the parameter-object form
 * `(code, params, lookahead?)`.
 */
export declare function verifyHotp(code: string, secret: Uint8Array, counter: bigint | number, options?: OtpOptions & {
    lookahead?: number;
}): boolean;
export declare function verifyHotp(code: string, params: HotpParams, lookahead?: number): boolean;
/**
 * Verifies a TOTP code within a +/- `window` of period steps (default 1, max 5).
 * Accepts `(code, secret, timeMs, options?)`, `(code, secret, timeMs, window?)`,
 * or the parameter-object form `(code, params, window?)` where `params.timeMs`
 * is Unix milliseconds and `params.timestamp` is Unix seconds (vael:keepass style).
 */
export declare function verifyTotp(code: string, secret: Uint8Array, timeMs: number, options?: TotpOptions & {
    window?: number;
}): boolean;
export declare function verifyTotp(code: string, secret: Uint8Array, timeMs: number, window?: number): boolean;
export declare function verifyTotp(code: string, params: TotpParams, window?: number): boolean;
/** Encodes bytes as unpadded RFC 4648 Base32 for otpauth URIs. */
export declare function encodeOtpSecret(secret: Uint8Array): string;
/** Decodes strict, case-insensitive RFC 4648 Base32; padding is optional. */
export declare function decodeOtpSecret(encoded: string): Uint8Array;
/** Parses a strictly validated otpauth://hotp or otpauth://totp URI (pure JS, no `URL`). */
export declare function parseOtpUri(input: string): OtpUri;
/** Serializes validated OTP fields to a canonical, percent-encoded otpauth URI (pure JS, no `URLSearchParams`). */
export declare function formatOtpUri(otp: OtpUri): string;
