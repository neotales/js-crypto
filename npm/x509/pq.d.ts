import { PQ_OIDS } from "./oids.ts";
export { PQ_OIDS };
/** Supported ML-DSA parameter sets. */
export type MlDsaName = "mldsa44" | "mldsa65" | "mldsa87";
/** Supported ML-KEM parameter sets. */
export type MlKemName = "mlkem512" | "mlkem768" | "mlkem1024";
/** Parsed certificate envelope and identified post-quantum algorithms. */
export interface ParsedPqCertificate {
    /** PQ signature algorithm, or null for a non-ML-DSA signature. */
    signatureAlgorithm: MlDsaName | null;
    /** PQ subject public-key algorithm, or null for an unrecognized key. */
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
 *
 * @param input DER-encoded certificate.
 * @returns Parsed envelope and key data.
 * @throws {X509Error} With code `X509_FORMAT` for malformed or unsupported DER.
 * @example
 * ```ts
 * import { parsePqCertificate } from "@neotales/x509";
 * declare const der: Uint8Array;
 * const certificate = parsePqCertificate(der);
 * ```
 */
export declare function parsePqCertificate(input: Uint8Array): ParsedPqCertificate;
/** A caller-supplied pure ML-DSA verifier; unexpected errors are propagated. */
export type MlDsaVerifier = (algorithm: MlDsaName, signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean | Promise<boolean>;
/**
 * Verifies only a certificate's ML-DSA signature with the supplied issuer key.
 * Uses pinned noble ML-DSA with empty context over the exact DER TBSCertificate.
 * The issuer public key is raw RFC 9881 key data. This does not check issuer
 * identity, validity, extensions, chain, or trust. Returns false only when the selected
 * verifier reports an invalid signature. Backend errors are not suppressed.
 * An optional verifier override is security-sensitive and must implement pure
 * ML-DSA with empty context correctly; the pinned noble implementation is the
 * default.
 *
 * @param certificate Parsed certificate envelope.
 * @param issuerAlgorithm Issuer ML-DSA algorithm.
 * @param issuerPublicKey Raw issuer public key.
 * @param verifier Optional verifier override.
 * @returns Whether the signature verifies.
 * @throws {X509Error} With code `X509_FORMAT` for algorithm or length mismatches.
 * @throws {Error} If the verifier or cryptographic backend fails.
 * @example
 * ```ts
 * import { verifyPqCertificateSignature } from "@neotales/x509";
 * import type { ParsedPqCertificate } from "@neotales/x509";
 * declare const certificate: ParsedPqCertificate, publicKey: Uint8Array;
 * const valid = await verifyPqCertificateSignature(certificate, "mldsa44", publicKey);
 * ```
 */
export declare function verifyPqCertificateSignature(certificate: ParsedPqCertificate, issuerAlgorithm: MlDsaName, issuerPublicKey: Uint8Array, verifier?: MlDsaVerifier): Promise<boolean>;
