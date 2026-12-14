import { X509Error } from "./errors.ts";
/**
 * Bounded parser and verifier for public OpenSSH user/host certificates.
 *
 * Verification is deliberately against a caller-supplied CA key: parsing
 * alone does not establish trust. Unknown critical options are rejected.
 */
export type OpenSshCertificateType = "user" | "host";
/** Parsed public OpenSSH certificate fields; parsing alone does not establish trust. */
export interface OpenSshCertificate {
    /** Certificate public-key algorithm name. */
    readonly algorithm: string;
    /** Certificate serial number as a bigint. */
    readonly serial: bigint;
    /** Whether this is a user or host certificate. */
    readonly type: OpenSshCertificateType;
    /** Issuer-specified key identifier. */
    readonly keyId: string;
    /** Authorized principal names. */
    readonly principals: readonly string[];
    /** Inclusive validity start in Unix seconds as a bigint. */
    readonly validAfter: bigint;
    /** Exclusive validity end in Unix seconds as a bigint. */
    readonly validBefore: bigint;
    /** Sorted critical option names; their values are not exposed. */
    readonly criticalOptions: readonly string[];
    /** Sorted extension names; their values are not exposed. */
    readonly extensions: readonly string[];
    /** Signature algorithm name. */
    readonly signatureAlgorithm: string;
    /** Subject key encoded as its ordinary, non-certificate SSH key blob. */
    readonly subjectPublicKey: Uint8Array;
    /** CA key encoded as its ordinary, non-certificate SSH key blob. */
    readonly signatureKey: Uint8Array;
}
/** Stable OpenSSH parsing, policy, and verification error codes. */
export type CertificateErrorCode = "INVALID_FORMAT" | "LIMIT_EXCEEDED" | "UNSUPPORTED_ALGORITHM" | "INVALID_POLICY" | "POLICY_REJECTED" | "INVALID_SIGNATURE";
/** Stable, non-sensitive parse, policy, and verification failure. */
export declare class OpenSshCertificateError extends X509Error {
    /** Stable failure code. */
    readonly code: CertificateErrorCode;
    /**
     * Creates an OpenSSH certificate error.
     *
     * @param code Stable failure code.
     * @param message Description of the failure.
     * @example
     * ```ts
     * import { OpenSshCertificateError } from "@neotales/x509";
     * const error = new OpenSshCertificateError("INVALID_FORMAT", "Invalid certificate");
     * ```
     */
    constructor(code: CertificateErrorCode, message: string);
}
/** Caller-supplied identity, time, and critical-option verification policy. */
export interface OpenSshVerificationPolicy {
    /** Required certificate type. */
    readonly type: OpenSshCertificateType;
    /** Required principal, which must occur in the certificate. */
    readonly principal: string;
    /** Unix epoch seconds. */
    readonly now: bigint;
    /** Explicitly recognized critical option names. Empty by default. */
    readonly allowedCriticalOptions?: readonly string[];
}
/**
 * Parses a binary SSH certificate public-key blob with strict field bounds.
 * No trust or signature claim is made by this function.
 *
 * @param input Binary OpenSSH certificate blob, at most 1 MiB.
 * @returns Parsed certificate with private verification data retained.
 * @throws {OpenSshCertificateError} With `INVALID_FORMAT`, `LIMIT_EXCEEDED`, or
 * `UNSUPPORTED_ALGORITHM` for malformed, oversized, or unsupported input.
 * @example
 * ```ts
 * import { parseOpenSshCertificate } from "@neotales/x509";
 * const parse = (blob: Uint8Array) => parseOpenSshCertificate(blob);
 * ```
 */
export declare function parseOpenSshCertificate(input: Uint8Array): OpenSshCertificate;
/**
 * Verifies an OpenSSH certificate, wrapping raw Web Crypto / ML-DSA backend
 * failures (importKey, verify) into `OpenSshCertificateError` so callers
 * never see bare `DOMException`s from this API.
 *
 * @param certificate Certificate returned by `parseOpenSshCertificate`.
 * @param caPublicKey Trusted ordinary SSH CA public-key blob.
 * @param policy Required type, principal, Unix time, and allowed critical options.
 * @returns Resolves without a value on successful verification.
 * @throws {OpenSshCertificateError} With `INVALID_FORMAT`, `LIMIT_EXCEEDED`,
 * `INVALID_POLICY`, `POLICY_REJECTED`, `UNSUPPORTED_ALGORITHM`, or
 * `INVALID_SIGNATURE` for malformed data, rejected policy, unsupported algorithms,
 * or failed signature verification. Unknown critical options are policy rejections.
 * @example
 * ```ts
 * import { parseOpenSshCertificate, verifyOpenSshCertificate } from "@neotales/x509";
 * const verify = (blob: Uint8Array, ca: Uint8Array) =>
 *   verifyOpenSshCertificate(parseOpenSshCertificate(blob), ca, { type: "user", principal: "alice", now: 1700000000n });
 * ```
 */
export declare function verifyOpenSshCertificate(certificate: OpenSshCertificate, caPublicKey: Uint8Array, policy: OpenSshVerificationPolicy): Promise<void>;
