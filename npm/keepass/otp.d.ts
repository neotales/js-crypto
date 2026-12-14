/** HMAC digest supported by HOTP and TOTP. */
export type OtpAlgorithm = "SHA1" | "SHA256" | "SHA512";
/** Output alphabet. Steam's five-character encoding is TOTP-only. */
export type OtpEncoder = "standard" | "steam";
/** Common HOTP/TOTP parameters. */
export interface OtpOptions {
    /** HMAC digest; defaults to SHA1. */
    readonly algorithm?: OtpAlgorithm;
    /** Standard codes use 6–8 digits (default 6); Steam uses exactly 5. */
    readonly digits?: number;
    /** Output encoding; defaults to standard, with Steam supported only by TOTP. */
    readonly encoder?: OtpEncoder;
}
/** TOTP parameters; time is always supplied explicitly in Unix milliseconds. */
export interface TotpOptions extends OtpOptions {
    /** Time step in seconds, an integer from 1 to 1,000,000; defaults to 30. */
    readonly period?: number;
}
/** Parsed or serializable otpauth URI data. */
export interface OtpUri {
    /** OTP variant. */
    readonly type: "hotp" | "totp";
    /** Nonempty RFC 4648 Base32 secret. */
    readonly secret: string;
    /** Printable ASCII account label. */
    readonly label: string;
    /** Optional issuer name. */
    readonly issuer?: string;
    /** Optional HMAC digest. */
    readonly algorithm?: OtpAlgorithm;
    /** Code length: 6–8 for standard, 5 for Steam. */
    readonly digits?: number;
    /** Unsigned 64-bit counter, required only for HOTP. */
    readonly counter?: bigint;
    /** TOTP period in seconds, from 1 to 1,000,000. */
    readonly period?: number;
    /** Optional printable ASCII image reference. */
    readonly image?: string;
    /** Optional output encoding; Steam is TOTP-only. */
    readonly encoder?: OtpEncoder;
}
/** Parameter-object form accepted by {@link verifyHotp} (secret may be Base32 text). */
export interface HotpParams extends OtpOptions {
    /** Nonempty secret bytes or Base32 text. */
    readonly secret: Uint8Array | string;
    /** Unsigned 64-bit counter. */
    readonly counter: bigint | number;
}
/** Parameter-object form accepted by {@link verifyTotp}; `timeMs` is Unix milliseconds, `timestamp` (vael:keepass style) is Unix seconds. */
export interface TotpParams extends TotpOptions {
    /** Nonempty secret bytes or Base32 text. */
    readonly secret: Uint8Array | string;
    /** Unix time in milliseconds; takes precedence over timestamp. */
    readonly timeMs?: number;
    /** Unix time in seconds. */
    readonly timestamp?: number;
}
/** Validation failure with a stable code and value-free message. */
export declare class OtpError extends Error {
    /** Stable failure code. */
    readonly code: "INVALID_INPUT" | "INVALID_URI" | "CRYPTO_UNAVAILABLE" | "KEEPASS_INVALID" | "KEEPASS_MALFORMED";
    /**
     * Creates an OTP error.
     *
     * @param code Stable error code.
     * @param message Error description.
     * @param cause Optional underlying error.
     * @example
     * ```ts
     * import { OtpError } from "@neotales/keepass";
     * const error = new OtpError("INVALID_INPUT", "Invalid input");
     * ```
     */
    constructor(code: OtpError["code"], message: string, cause?: unknown);
}
/**
 * Computes an RFC 4226 HOTP value synchronously using `@neotales/crypto`
 * pure-JS HMAC (no WebCrypto, Node, or Vael builtin probing, so it behaves
 * identically on every runtime). Counter must be an unsigned 64-bit integer.
 *
 * @param secret Nonempty secret bytes.
 * @param counter Unsigned 64-bit counter.
 * @param options Algorithm, standard encoder and digit count.
 * @returns Numeric HOTP code.
 * @throws {OtpError} `INVALID_INPUT` for invalid parameters; `CRYPTO_UNAVAILABLE` on HMAC failure.
 * @example
 * ```ts
 * import { hotp } from "@neotales/keepass";
 * const code = hotp(new Uint8Array([1]), 0n);
 * ```
 */
export declare function hotp(secret: Uint8Array, counter: bigint, options?: OtpOptions): string;
/**
 * Computes an RFC 6238 TOTP value at the supplied Unix time in milliseconds.
 * Period defaults to 30 seconds, digits to 6, and algorithm to SHA1. No clock
 * is read; timestamps before the Unix epoch are rejected.
 *
 * @param secret Nonempty secret bytes.
 * @param timeMs Nonnegative safe integer Unix time in milliseconds.
 * @param options Algorithm, period, digits and encoder.
 * @returns TOTP code.
 * @throws {OtpError} `INVALID_INPUT` for invalid parameters; `CRYPTO_UNAVAILABLE` on HMAC failure.
 * @example
 * ```ts
 * import { totp } from "@neotales/keepass";
 * const code = totp(new Uint8Array([1]), 0);
 * ```
 */
export declare function totp(secret: Uint8Array, timeMs: number, options?: TotpOptions): string;
/**
 * Verifies an HOTP code within a forward `lookahead` (default 0, max 10).
 * Accepts `(code, secret, counter, options?)` or the parameter-object form
 * `(code, params, lookahead?)`.
 *
 * @param code Code to verify.
 * @param secret Nonempty secret bytes.
 * @param counter Starting unsigned 64-bit counter.
 * @param options OTP options and forward lookahead, from 0 to 10.
 * @returns Whether a matching code was found.
 * @throws {OtpError} `INVALID_INPUT` for invalid parameters; `CRYPTO_UNAVAILABLE` on HMAC failure.
 * @throws {RangeError} If a numeric counter is not an integer.
 * @example
 * ```ts
 * import { verifyHotp } from "@neotales/keepass";
 * const valid = verifyHotp("123456", new Uint8Array([1]), 0n);
 * ```
 */
export declare function verifyHotp(code: string, secret: Uint8Array, counter: bigint | number, options?: OtpOptions & {
    lookahead?: number;
}): boolean;
/**
 * Verifies an HOTP code using a parameter object.
 *
 * @param code Code to verify.
 * @param params Secret, counter and OTP options.
 * @param lookahead Forward steps from 0 to 10, default 0.
 * @returns Whether a matching code was found.
 * @throws {OtpError} `INVALID_INPUT` for invalid parameters; `CRYPTO_UNAVAILABLE` on HMAC failure.
 * @throws {RangeError} If a numeric counter is not an integer.
 * @example
 * ```ts
 * import { verifyHotp } from "@neotales/keepass";
 * const valid = verifyHotp("123456", { secret: "AE", counter: 0n });
 * ```
 */
export declare function verifyHotp(code: string, params: HotpParams, lookahead?: number): boolean;
/**
 * Verifies a TOTP code within a +/- `window` of period steps (default 1, max 5).
 * Accepts `(code, secret, timeMs, options?)`, `(code, secret, timeMs, window?)`,
 * or the parameter-object form `(code, params, window?)` where `params.timeMs`
 * is Unix milliseconds and `params.timestamp` is Unix seconds (vael:keepass style).
 *
 * @param code Code to verify.
 * @param secret Nonempty secret bytes.
 * @param timeMs Nonnegative Unix time in milliseconds.
 * @param options OTP options and window of 0–5 steps, default 1.
 * @returns Whether a matching code was found.
 * @throws {OtpError} `INVALID_INPUT` for invalid parameters; `CRYPTO_UNAVAILABLE` on HMAC failure.
 * @example
 * ```ts
 * import { verifyTotp } from "@neotales/keepass";
 * const valid = verifyTotp("123456", new Uint8Array([1]), 0);
 * ```
 */
export declare function verifyTotp(code: string, secret: Uint8Array, timeMs: number, options?: TotpOptions & {
    window?: number;
}): boolean;
/**
 * Verifies a TOTP code with an explicit window.
 *
 * @param code Code to verify.
 * @param secret Nonempty secret bytes.
 * @param timeMs Unix time in milliseconds.
 * @param window Window of 0–5 steps, default 1.
 * @returns Whether a matching code was found.
 * @throws {OtpError} `INVALID_INPUT` for invalid parameters; `CRYPTO_UNAVAILABLE` on HMAC failure.
 * @example
 * ```ts
 * import { verifyTotp } from "@neotales/keepass";
 * const valid = verifyTotp("123456", new Uint8Array([1]), 0, 1);
 * ```
 */
export declare function verifyTotp(code: string, secret: Uint8Array, timeMs: number, window?: number): boolean;
/**
 * Verifies a TOTP code using a parameter object.
 *
 * @param code Code to verify.
 * @param params Secret, time and OTP options.
 * @param window Window of 0–5 steps, default 1.
 * @returns Whether a matching code was found.
 * @throws {OtpError} `INVALID_INPUT` for invalid parameters; `CRYPTO_UNAVAILABLE` on HMAC failure.
 * @example
 * ```ts
 * import { verifyTotp } from "@neotales/keepass";
 * const valid = verifyTotp("123456", { secret: "AE", timeMs: 0 });
 * ```
 */
export declare function verifyTotp(code: string, params: TotpParams, window?: number): boolean;
/**
 * Encodes bytes as unpadded RFC 4648 Base32 for otpauth URIs.
 *
 * @param secret Nonempty secret bytes.
 * @returns Uppercase unpadded Base32.
 * @throws {OtpError} `INVALID_INPUT` if the secret is empty or not bytes.
 * @example
 * ```ts
 * import { encodeOtpSecret } from "@neotales/keepass";
 * const secret = encodeOtpSecret(new Uint8Array([1]));
 * ```
 */
export declare function encodeOtpSecret(secret: Uint8Array): string;
/**
 * Decodes strict, case-insensitive RFC 4648 Base32; padding is optional.
 * ASCII whitespace is ignored; supplied padding and trailing bits must be canonical.
 *
 * @param encoded Nonempty Base32 text.
 * @returns Newly allocated secret bytes; wipe them when finished.
 * @throws {OtpError} `INVALID_INPUT` for malformed, noncanonical or empty input.
 * @example
 * ```ts
 * import { decodeOtpSecret } from "@neotales/keepass";
 * const bytes = decodeOtpSecret("AE");
 * ```
 */
export declare function decodeOtpSecret(encoded: string): Uint8Array;
/**
 * Parses a strictly validated otpauth://hotp or otpauth://totp URI (pure JS, no `URL`).
 *
 * Rejects unknown or duplicate parameters, malformed percent encoding, conflicting issuers,
 * invalid secrets and parameters inappropriate for the OTP type.
 *
 * @param input URI to parse.
 * @returns Parsed OTP fields.
 * @throws {OtpError} `INVALID_URI` if any URI field or encoding is invalid.
 * @example
 * ```ts
 * import { parseOtpUri } from "@neotales/keepass";
 * const otp = parseOtpUri("otpauth://totp/alice?secret=AE");
 * ```
 */
export declare function parseOtpUri(input: string): OtpUri;
/**
 * Serializes validated OTP fields to a canonical, percent-encoded otpauth URI (pure JS, no `URLSearchParams`).
 *
 * @param otp OTP fields to serialize.
 * @returns Canonical otpauth URI.
 * @throws {OtpError} `INVALID_INPUT` if any field is invalid or incompatible with the OTP type.
 * @example
 * ```ts
 * import { formatOtpUri } from "@neotales/keepass";
 * const uri = formatOtpUri({ type: "totp", label: "alice", secret: "AE" });
 * ```
 */
export declare function formatOtpUri(otp: OtpUri): string;
