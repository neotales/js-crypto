import "reflect-metadata";
export { X509Error, PemError } from "./errors.ts";
export type { X509ErrorCode } from "./errors.ts";
export { OIDS } from "./oids.ts";
import { KeyUsageFlags, Pkcs10CertificateRequest, X509Certificate } from "@peculiar/x509";
export { parsePqCertificate, PQ_OIDS, verifyPqCertificateSignature } from "./pq.ts";
export type { MlDsaName, MlKemName, ParsedPqCertificate } from "./pq.ts";
export { issuePqCertificate, issuePqCertificateFromIssuer } from "./pq_issue.ts";
export type { IssuePqCertificateOptions, IssuePqCertificateFromIssuerOptions, PqCertificateSigner, PqSubjectKeyAlgorithm, } from "./pq_issue.ts";
export { OpenSshCertificateError, parseOpenSshCertificate, verifyOpenSshCertificate, } from "./openssh_certificate.ts";
export type { CertificateErrorCode, OpenSshCertificate, OpenSshCertificateType, OpenSshVerificationPolicy, } from "./openssh_certificate.ts";
/** Algorithms supported by the portable Web Crypto certificate helpers. */
export type CertificateAlgorithm = "ECDSA" | "ECDSA-P384" | "ECDSA-P521" | "Ed25519" | "RSA";
/** Standard X.509 key usage masks (RFC 5280). Combine with bitwise OR. */
export declare const CertificateKeyUsage: Readonly<{
    digitalSignature: KeyUsageFlags.digitalSignature;
    contentCommitment: KeyUsageFlags.nonRepudiation;
    keyEncipherment: KeyUsageFlags.keyEncipherment;
    dataEncipherment: KeyUsageFlags.dataEncipherment;
    keyAgreement: KeyUsageFlags.keyAgreement;
    keyCertSign: KeyUsageFlags.keyCertSign;
    cRLSign: KeyUsageFlags.cRLSign;
    encipherOnly: KeyUsageFlags.encipherOnly;
    decipherOnly: KeyUsageFlags.decipherOnly;
}>;
/** Options shared by synthetic certificate and CSR key generation. */
export interface SyntheticKeyOptions {
    /** Web Crypto signing algorithm. Defaults to ECDSA P-256. */
    algorithm?: CertificateAlgorithm;
}
/** Request details used to issue a certificate or create a CSR. */
export interface CertificateRequestOptions extends SyntheticKeyOptions {
    /** X.500 distinguished name, for example `CN=service.example`. */
    subject: string;
    /** DNS and IP subject alternative names. */
    dnsNames?: readonly string[];
    /** IP address SANs in textual form (IPv4 or IPv6). */
    ipAddresses?: readonly string[];
    /** Key usage bit flags. Defaults to digitalSignature. */
    keyUsages?: number;
    /** Extended key usage OIDs. */
    extendedKeyUsages?: readonly string[];
    /** OCSP absolute ASCII URIs (max 2048 characters; no whitespace or controls), encoded without fetching. */
    ocspUrls?: readonly string[];
    /** CA Issuers absolute ASCII URIs (same bounds as `ocspUrls`), encoded without fetching. */
    caIssuerUrls?: readonly string[];
    /** Up to 100 unique dotted-decimal policy OIDs (max 128 characters); policy qualifiers are unsupported. */
    certificatePolicies?: readonly string[];
    /** Up to 100 unique non-reserved extensions; each value <= 1 MiB, with 2 MiB aggregate extension payload. */
    extraExtensions?: readonly DerExtensionInput[];
}
/**
 * One custom extension. `value` is copied unchanged and must be one definite-length TLV with
 * canonical length encoding and no trailing bytes; its tag, nested structure, and schema are not validated.
 */
export interface DerExtensionInput {
    oid: string;
    critical?: boolean;
    value: Uint8Array;
}
/** Certificate lifetime and identity options. */
export interface CertificateOptions extends CertificateRequestOptions {
    /** Lifetime in milliseconds. Defaults to 90 days; maximum is 398 days. */
    validityMs?: number;
    /** Hex-encoded positive serial number. Randomly generated when omitted. */
    serialNumber?: string;
    /** Caller-provided public key; when omitted, issuance returns its generated keypair. */
    publicKey?: CryptoKey;
    /** Issue an intermediate CA instead of an end-entity leaf. */
    isCertificateAuthority?: boolean;
    /** Maximum subordinate CAs, only for an intermediate CA. */
    pathLength?: number;
    /** Issuance time; defaults to the current time and must lie within issuer validity. */
    now?: Date;
}
/** Options for a certificate authority certificate. */
export type CertificateAuthorityOptions = Omit<CertificateOptions, "isCertificateAuthority" | "publicKey">;
/** Creates an ephemeral keypair whose private key is nonextractable. */
export declare function generateSyntheticKeyPair(options?: SyntheticKeyOptions): Promise<CryptoKeyPair>;
/** Creates a self-signed CA certificate using an ephemeral nonextractable key. */
export declare function createCertificateAuthority(options: CertificateAuthorityOptions): Promise<{
    certificate: X509Certificate;
    keys: CryptoKeyPair;
}>;
/** Issues from a snapshot of options and DER buffers after checking issuer CA constraints and key usage. The issuer key match is checked after signing; the issuer certificate's own signature and path are not validated. */
export declare function issueCertificate(issuer: X509Certificate, issuerPrivateKey: CryptoKey, options: CertificateOptions): Promise<{
    certificate: X509Certificate;
    keys?: CryptoKeyPair;
}>;
/** Creates a self-signed PKCS#10 CSR using a fresh nonextractable private key. */
export declare function createCertificateRequest(options: CertificateRequestOptions): Promise<{
    request: Pkcs10CertificateRequest;
    keys: CryptoKeyPair;
}>;
/** Checks the CSR's proof-of-possession signature; does not validate identity or trust. */
export declare function verifyCertificateRequest(request: Pkcs10CertificateRequest): Promise<boolean>;
/** Issues from a verified CSR public key using an option snapshot; subject and extensions come only from caller options. */
export declare function issueCertificateFromRequest(issuer: X509Certificate, issuerPrivateKey: CryptoKey, request: Pkcs10CertificateRequest, options: Omit<CertificateOptions, "publicKey" | "algorithm">): Promise<{
    certificate: X509Certificate;
}>;
/** Verifies only a certificate's signature against the supplied issuer certificate. */
export declare function verifyCertificateSignature(certificate: X509Certificate, issuer: X509Certificate): Promise<boolean>;
/** Reports known SAN, key usage and EKU values alongside all extension OIDs. */
export declare function inspectCertificateExtensions(certificate: X509Certificate): Array<{
    oid: string;
    critical: boolean;
    subjectAlternativeNames?: Array<{
        type: string;
        value: string;
    }>;
    keyUsages?: string[];
    extendedKeyUsages?: string[];
}>;
export * from "./oids.ts";
export * from "./pem.ts";
export * from "./ssh_wire.ts";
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
