import "reflect-metadata";
import type { MlDsaName, MlKemName } from "./pq.ts";
export type PqSubjectKeyAlgorithm = MlDsaName | MlKemName;
export interface PqCertificateSigner {
    /** Pure FIPS 204 ML-DSA variant used by the signing operation, with empty context. */
    algorithm: MlDsaName;
    /** DER SubjectPublicKeyInfo for the public key corresponding to this signer. */
    publicKeyInfo: Uint8Array;
    /**
     * Signs the exact DER TBSCertificate with pure ML-DSA and empty context.
     * Receives a mutable copy that the provider may retain; mutation does not
     * change the bytes verified or embedded. Must return the RFC-sized signature
     * bytes; asynchronous rejection propagates unchanged.
     */
    sign(message: Uint8Array): Uint8Array | Promise<Uint8Array>;
}
export interface IssuePqCertificateOptions {
    /** ASN.1 DER-encoded issuer Name. */
    issuerName: Uint8Array;
    /** ASN.1 DER-encoded subject Name. */
    subjectName: Uint8Array;
    /** Positive serial number; RFC 5280 limits its DER representation to 20 octets. */
    serialNumber: bigint;
    notBefore: Date;
    notAfter: Date;
    /** Declared RFC 9881 / RFC 9935 subject-key algorithm. */
    subjectKeyAlgorithm: PqSubjectKeyAlgorithm;
    /** Canonical DER SubjectPublicKeyInfo with that algorithm and raw public key. */
    subjectPublicKeyInfo: Uint8Array;
    /** If true, issue an ML-DSA CA certificate with critical constraints and CA key usage. */
    isCertificateAuthority?: boolean;
    /** Optional path length, valid only for an ML-DSA CA certificate. */
    pathLength?: number;
    /** Opaque issuer signing provider and its corresponding public SPKI. */
    signer: PqCertificateSigner;
}
export interface IssuePqCertificateFromIssuerOptions extends Omit<IssuePqCertificateOptions, "issuerName"> {
    /** Canonical DER issuer certificate used for local authority and binding checks. */
    issuerCertificate: Uint8Array;
    /** Time at which to check issuer validity; defaults to the current time. */
    now?: Date;
}
/**
 * Issues one DER X.509 v3 certificate using an opaque ML-DSA signer.
 *
 * Public subject-key bytes and the signer's DER SPKI are validated against
 * their declared algorithms and RFC key sizes. Only canonical DER Name values
 * within documented size bounds are accepted. The signer receives a copy of
 * the exact DER-encoded TBSCertificate; that same encoding and one snapshot of
 * the returned signature are verified and embedded in the result.
 * ML-KEM keys are supported only as subject keys and cannot be marked as CAs.
 *
 * This is a low-level issuer primitive, not issuer-aware CA policy. The caller
 * must bind `issuerName` and the signer's public key to the intended issuer,
 * confirm its CA authorization and keyCertSign usage, enforce its path-length
 * and validity constraints, and apply any other issuance policy. This function
 * does not inspect an issuer certificate, validate a chain, or establish trust.
 */
export declare function issuePqCertificate(options: IssuePqCertificateOptions): Promise<Uint8Array>;
/**
 * Issues with local checks against an explicitly supplied issuer certificate:
 * critical CA BasicConstraints and KeyUsage with keyCertSign, issuer current
 * validity, child validity containment, exact issuer subject-name and signer
 * SPKI binding, and conservative subordinate-CA path-length bounds. A parent
 * path length N requires an explicit child CA path length no greater than N-1.
 *
 * The issuer certificate is bounded to 128 KiB and structurally limited before
 * parsing. The helper does not verify the issuer certificate's signature,
 * validate its chain, check revocation, or establish trust. Its path-length and
 * critical-extension requirements are a conservative local issuance profile,
 * not general RFC 5280 path validation.
 */
export declare function issuePqCertificateFromIssuer(options: IssuePqCertificateFromIssuerOptions): Promise<Uint8Array>;
