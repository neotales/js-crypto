/** RFC 9881 ML-DSA and RFC 9935 ML-KEM algorithm identifiers. */
export declare const PQ_OIDS: Readonly<{
    mldsa44: "2.16.840.1.101.3.4.3.17";
    mldsa65: "2.16.840.1.101.3.4.3.18";
    mldsa87: "2.16.840.1.101.3.4.3.19";
    mlkem512: "2.16.840.1.101.3.4.4.1";
    mlkem768: "2.16.840.1.101.3.4.4.2";
    mlkem1024: "2.16.840.1.101.3.4.4.3";
}>;
export type MlDsaName = "mldsa44" | "mldsa65" | "mldsa87";
export type MlKemName = "mlkem512" | "mlkem768" | "mlkem1024";
export interface ParsedPqCertificate {
    /** PQ signature algorithm, or null for a non-ML-DSA signature. */
    signatureAlgorithm: MlDsaName | null;
    /** PQ subject public-key algorithm, or null for a non-ML-KEM key. */
    subjectPublicKeyAlgorithm: MlDsaName | MlKemName | null;
    /** Exact DER TBSCertificate bytes, including its SEQUENCE tag and length. */
    tbsCertificate: Uint8Array;
    /** Signature BIT STRING payload, without the unused-bits count byte. */
    signature: Uint8Array;
    /** Encoded subjectPublicKey BIT STRING payload, without unused-bits count. */
    subjectPublicKey: Uint8Array;
}
/**
 * Parses the certificate envelope and identifies RFC 9881 / RFC 9935 algorithms.
 * Rejects trailing bytes, non-minimal DER lengths, and any PQ AlgorithmIdentifier
 * parameters (including NULL). This is parsing only; it establishes no trust.
 */
export declare function parsePqCertificate(input: Uint8Array): ParsedPqCertificate;
/** A caller-supplied pure ML-DSA verifier; unexpected errors are propagated. */
export type MlDsaVerifier = (algorithm: MlDsaName, signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean | Promise<boolean>;
/**
 * Verifies only a certificate's ML-DSA signature with the supplied issuer key.
 * Uses pinned noble ML-DSA with empty context over the exact DER TBSCertificate.
 * The issuer public key is raw RFC 9881 key data. This does not check issuer
 * identity, validity, extensions, chain, or trust. Throws `TypeError` for
 * invalid signature/public-key lengths; returns false only when the selected
 * verifier reports an invalid signature. Backend errors are not suppressed.
 * An optional verifier override is security-sensitive and must implement pure
 * ML-DSA with empty context correctly; the pinned noble implementation is the
 * default.
 */
export declare function verifyPqCertificateSignature(certificate: ParsedPqCertificate, issuerAlgorithm: MlDsaName, issuerPublicKey: Uint8Array, verifier?: MlDsaVerifier): Promise<boolean>;
