import "reflect-metadata";
/** Public, parsed X.509 certificate metadata. This does not establish trust. */
export interface CertificateInfo {
    /** Certificate subject distinguished name. */
    subject: string;
    /** Certificate issuer distinguished name. */
    issuer: string;
    /** Hexadecimal serial number. */
    serialNumber: string;
    /** Validity start date, copied from the certificate. */
    notBefore: Date;
    /** Validity end date, copied from the certificate. */
    notAfter: Date;
    /** Signature algorithm reported by the certificate. */
    signatureAlgorithm: string;
}
/**
 * Parses DER bytes or PEM text into a snapshot of public certificate fields.
 * Parsing does not verify a signature, chain, revocation status, or trust.
 */
export declare function parseCertificate(input: Uint8Array | string): CertificateInfo;
/** Converts DER bytes or PEM text to canonical PEM; does not validate trust. */
export declare function certificateToPem(input: Uint8Array | string): string;
/** Converts PEM text or DER bytes to DER bytes; does not validate trust. */
export declare function certificateToDer(input: Uint8Array | string): Uint8Array;
/** Returns lowercase SHA-256 hex of the certificate DER; does not validate trust. */
export declare function certificateSha256(input: Uint8Array | string): Promise<string>;
