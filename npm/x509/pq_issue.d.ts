import "reflect-metadata";
import type { MlDsaName, MlKemName } from "./pq.ts";
export type PqSubjectKeyAlgorithm = MlDsaName | MlKemName;
export interface PqCertificateSigner {
    /** Pure ML-DSA algorithm used by the signing operation. */
    algorithm: MlDsaName;
    /** DER SubjectPublicKeyInfo for the public key corresponding to this signer. */
    publicKeyInfo: Uint8Array;
    /** Opaque signing operation; receives a copy of the exact DER TBSCertificate. */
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
/**
 * Issues one DER X.509 v3 certificate using an opaque ML-DSA signer.
 *
 * Public subject-key bytes and the signer's DER SPKI are validated against
 * their declared algorithms and RFC key sizes. Only canonical DER Name values
 * are accepted. The signer receives the exact DER-encoded TBSCertificate; its
 * result is checked against the signer SPKI before the certificate is returned.
 * ML-KEM keys are supported only as subject keys and cannot be marked as CAs.
 * Issuance does not validate the issuer certificate or establish a trust chain.
 */
export declare function issuePqCertificate(options: IssuePqCertificateOptions): Promise<Uint8Array>;
