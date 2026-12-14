import { X509Error } from "./errors.ts";
/**
 * Bounded parser and verifier for public OpenSSH user/host certificates.
 *
 * Verification is deliberately against a caller-supplied CA key: parsing
 * alone does not establish trust. Unknown critical options are rejected.
 */
export type OpenSshCertificateType = "user" | "host";
export interface OpenSshCertificate {
    readonly algorithm: string;
    readonly serial: bigint;
    readonly type: OpenSshCertificateType;
    readonly keyId: string;
    readonly principals: readonly string[];
    readonly validAfter: bigint;
    readonly validBefore: bigint;
    readonly criticalOptions: readonly string[];
    readonly extensions: readonly string[];
    readonly signatureAlgorithm: string;
    /** Subject key encoded as its ordinary, non-certificate SSH key blob. */
    readonly subjectPublicKey: Uint8Array;
    /** CA key encoded as its ordinary, non-certificate SSH key blob. */
    readonly signatureKey: Uint8Array;
}
export type CertificateErrorCode = "INVALID_FORMAT" | "LIMIT_EXCEEDED" | "UNSUPPORTED_ALGORITHM" | "INVALID_POLICY" | "POLICY_REJECTED" | "INVALID_SIGNATURE";
/** Stable, non-sensitive parse, policy, and verification failure. */
export declare class OpenSshCertificateError extends X509Error {
    readonly code: CertificateErrorCode;
    constructor(code: CertificateErrorCode, message: string);
}
export interface OpenSshVerificationPolicy {
    readonly type: OpenSshCertificateType;
    readonly principal: string;
    /** Unix epoch seconds. */
    readonly now: bigint;
    /** Explicitly recognized critical option names. Empty by default. */
    readonly allowedCriticalOptions?: readonly string[];
}
/**
 * Parses a binary SSH certificate public-key blob with strict field bounds.
 * No trust or signature claim is made by this function.
 */
export declare function parseOpenSshCertificate(input: Uint8Array): OpenSshCertificate;
/**
 * Verifies an OpenSSH certificate, wrapping raw Web Crypto / ML-DSA backend
 * failures (importKey, verify) into `OpenSshCertificateError` so callers
 * never see bare `DOMException`s from this API.
 */
export declare function verifyOpenSshCertificate(certificate: OpenSshCertificate, caPublicKey: Uint8Array, policy: OpenSshVerificationPolicy): Promise<void>;
