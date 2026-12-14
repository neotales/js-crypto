import "reflect-metadata";
export { PemError, X509Error } from "./errors.ts";
export type { X509ErrorCode } from "./errors.ts";
export { OIDS } from "./oids.ts";
import { Pkcs10CertificateRequest as Pkcs10CertificateRequestImpl, X509Certificate as X509CertificateImpl } from "@peculiar/x509";
export { parsePqCertificate, PQ_OIDS, verifyPqCertificateSignature, } from "./pq.ts";
export type { MlDsaName, MlDsaVerifier, MlKemName, ParsedPqCertificate, } from "./pq.ts";
/** Certificate type returned by the issuance helpers (upstream `@peculiar/x509` class). */
export type X509Certificate = X509CertificateImpl;
/** Certificate signing request type observed by the CSR helpers (upstream class). */
export type Pkcs10CertificateRequest = Pkcs10CertificateRequestImpl;
export { issuePqCertificate, issuePqCertificateFromIssuer, } from "./pq_issue.ts";
export type { IssuePqCertificateFromIssuerOptions, IssuePqCertificateOptions, PqCertificateSigner, PqSubjectKeyAlgorithm, } from "./pq_issue.ts";
export { OpenSshCertificateError, parseOpenSshCertificate, verifyOpenSshCertificate, } from "./openssh_certificate.ts";
export type { CertificateErrorCode, OpenSshCertificate, OpenSshCertificateType, OpenSshVerificationPolicy, } from "./openssh_certificate.ts";
/** Algorithms supported by the portable Web Crypto certificate helpers. */
export type CertificateAlgorithm = "ECDSA" | "ECDSA-P384" | "ECDSA-P521" | "Ed25519" | "RSA";
/** Standard X.509 key usage masks (RFC 5280). Combine with bitwise OR. */
export declare const CertificateKeyUsage: Readonly<Record<string, number>>;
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
    /** Extension object identifier in dotted-decimal form. */
    oid: string;
    /** Whether the extension is critical; defaults to false. */
    critical?: boolean;
    /** DER-encoded extension value. */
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
/**
 * Creates an ephemeral keypair whose private key is nonextractable.
 *
 * @param options Key algorithm, defaulting to ECDSA P-256.
 * @returns Generated keypair.
 * @throws {X509Error} With code `X509_FORMAT` for an unsupported algorithm.
 * @throws {DOMException} If the Web Crypto provider cannot generate the requested key.
 * @example
 * ```ts
 * import { generateSyntheticKeyPair } from "@neotales/x509";
 * const keys = await generateSyntheticKeyPair();
 * ```
 */
export declare function generateSyntheticKeyPair(options?: SyntheticKeyOptions): Promise<CryptoKeyPair>;
/**
 * Creates a self-signed CA certificate using an ephemeral nonextractable key.
 *
 * @param options CA identity, validity, key and extension options.
 * @returns The CA certificate and generated keypair.
 * @throws {X509Error} With code `X509_FORMAT` or `X509_INVALID` for invalid options.
 * @throws {RangeError} If an option exceeds its allowed bounds.
 * @throws {Error} If certificate creation or Web Crypto fails.
 * @example
 * ```ts
 * import { createCertificateAuthority } from "@neotales/x509";
 * const ca = await createCertificateAuthority({ subject: "CN=Example CA" });
 * ```
 */
export declare function createCertificateAuthority(options: CertificateAuthorityOptions): Promise<{
    certificate: X509Certificate;
    keys: CryptoKeyPair;
}>;
/**
 * Issues from a snapshot of options and DER buffers after checking issuer CA constraints and key usage.
 * The issuer key match is checked after signing; the issuer certificate's own signature and path are not validated.
 *
 * @param issuer Issuer certificate.
 * @param issuerPrivateKey Nonextractable issuer private signing key.
 * @param options Subject identity, key, validity and extensions.
 * @returns Certificate and, if generated, subject keypair.
 * @throws {X509Error} With code `X509_FORMAT` or `X509_INVALID` for invalid inputs or issuer.
 * @throws {RangeError} If bounds, validity, or path length constraints are violated.
 * @throws {Error} If certificate creation or Web Crypto fails.
 * @example
 * ```ts
 * import { createCertificateAuthority, issueCertificate } from "@neotales/x509";
 * const ca = await createCertificateAuthority({ subject: "CN=CA" });
 * const leaf = await issueCertificate(ca.certificate, ca.keys.privateKey, { subject: "CN=Leaf" });
 * ```
 */
export declare function issueCertificate(issuer: X509Certificate, issuerPrivateKey: CryptoKey, options: CertificateOptions): Promise<{
    certificate: X509Certificate;
    keys?: CryptoKeyPair;
}>;
/**
 * Creates a self-signed PKCS#10 CSR using a fresh nonextractable private key.
 *
 * @param options Subject, key and requested extensions.
 * @returns The request and generated keypair.
 * @throws {X509Error} With code `X509_FORMAT` for invalid options.
 * @throws {RangeError} If an option exceeds its allowed bounds.
 * @throws {Error} If request creation or Web Crypto fails.
 * @example
 * ```ts
 * import { createCertificateRequest } from "@neotales/x509";
 * const csr = await createCertificateRequest({ subject: "CN=Leaf" });
 * ```
 */
export declare function createCertificateRequest(options: CertificateRequestOptions): Promise<{
    request: Pkcs10CertificateRequest;
    keys: CryptoKeyPair;
}>;
/**
 * Checks the CSR's proof-of-possession signature; does not validate identity or trust.
 *
 * @param request PKCS#10 request.
 * @returns Whether the signature verifies.
 * @throws {Error} If the upstream verifier or Web Crypto fails.
 * @example
 * ```ts
 * import { createCertificateRequest, verifyCertificateRequest } from "@neotales/x509";
 * const { request } = await createCertificateRequest({ subject: "CN=Leaf" });
 * const valid = await verifyCertificateRequest(request);
 * ```
 */
export declare function verifyCertificateRequest(request: Pkcs10CertificateRequest): Promise<boolean>;
/**
 * Issues from a verified CSR public key using an option snapshot; subject and extensions come only from caller options.
 *
 * @param issuer Issuer certificate.
 * @param issuerPrivateKey Nonextractable issuer private signing key.
 * @param request CSR whose signature is verified.
 * @param options Subject, validity and extension options.
 * @returns Issued certificate.
 * @throws {X509Error} With code `X509_FORMAT` or `X509_INVALID` for invalid input, issuer, or CSR signature.
 * @throws {RangeError} If bounds, validity, or path length constraints are violated.
 * @throws {Error} If request verification, key export, certificate creation, or Web Crypto fails.
 * @example
 * ```ts
 * import { issueCertificateFromRequest } from "@neotales/x509";
 * import type { X509Certificate, Pkcs10CertificateRequest } from "@neotales/x509";
 * declare const issuer: X509Certificate, key: CryptoKey, request: Pkcs10CertificateRequest;
 * const issued = await issueCertificateFromRequest(issuer, key, request, { subject: "CN=Leaf" });
 * ```
 */
export declare function issueCertificateFromRequest(issuer: X509Certificate, issuerPrivateKey: CryptoKey, request: Pkcs10CertificateRequest, options: Omit<CertificateOptions, "publicKey" | "algorithm">): Promise<{
    certificate: X509Certificate;
}>;
/**
 * Verifies only a certificate's signature against the supplied issuer certificate.
 *
 * @param certificate Certificate to verify.
 * @param issuer Candidate issuer certificate.
 * @returns False for an issuer-name mismatch, otherwise the signature verification result.
 * @throws {Error} If the upstream verifier or Web Crypto fails.
 * @example
 * ```ts
 * import { verifyCertificateSignature } from "@neotales/x509";
 * import type { X509Certificate } from "@neotales/x509";
 * declare const certificate: X509Certificate, issuer: X509Certificate;
 * const valid = await verifyCertificateSignature(certificate, issuer);
 * ```
 */
export declare function verifyCertificateSignature(certificate: X509Certificate, issuer: X509Certificate): Promise<boolean>;
/**
 * Reports known SAN, key usage and EKU values alongside all extension OIDs.
 *
 * @param certificate Certificate whose extensions are inspected.
 * @returns Extension identifiers, criticality, and recognized values.
 * @throws {Error} If an extension cannot be decoded by the upstream implementation.
 * @example
 * ```ts
 * import { inspectCertificateExtensions } from "@neotales/x509";
 * import type { X509Certificate } from "@neotales/x509";
 * declare const certificate: X509Certificate;
 * const extensions = inspectCertificateExtensions(certificate);
 * ```
 */
export declare function inspectCertificateExtensions(certificate: X509Certificate): Array<{
    /** Extension object identifier. */
    oid: string;
    /** Whether the extension is critical. */
    critical: boolean;
    /** Subject alternative names, when present. */
    subjectAlternativeNames?: Array<{
        /** General name type. */
        type: string;
        /** General name value. */
        value: string;
    }>;
    /** Names of enabled key-usage flags, when present. */
    keyUsages?: string[];
    /** Extended key-usage object identifiers, when present. */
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
 *
 * @param input DER bytes or PEM certificate text.
 * @returns Snapshot of public certificate fields.
 * @throws {X509Error} With code `X509_FORMAT` for trailing or non-canonical DER.
 * @throws {Error} If the upstream parser rejects the input.
 * @example
 * ```ts
 * import { parseCertificate } from "@neotales/x509";
 * declare const der: Uint8Array;
 * const info = parseCertificate(der);
 * ```
 */
export declare function parseCertificate(input: Uint8Array | string): CertificateInfo;
/**
 * Converts DER bytes or PEM text to canonical PEM; does not validate trust.
 *
 * @param input DER bytes or PEM certificate text.
 * @returns PEM certificate text.
 * @throws {X509Error} With code `X509_FORMAT` for trailing or non-canonical DER.
 * @throws {Error} If the upstream parser rejects the input.
 * @example
 * ```ts
 * import { certificateToPem } from "@neotales/x509";
 * declare const der: Uint8Array;
 * const pem = certificateToPem(der);
 * ```
 */
export declare function certificateToPem(input: Uint8Array | string): string;
/**
 * Converts PEM text or DER bytes to DER bytes; does not validate trust.
 *
 * @param input PEM text or DER certificate bytes.
 * @returns DER certificate bytes.
 * @throws {X509Error} With code `X509_FORMAT` for trailing or non-canonical DER.
 * @throws {Error} If the upstream parser rejects the input.
 * @example
 * ```ts
 * import { certificateToDer } from "@neotales/x509";
 * declare const pem: string;
 * const der = certificateToDer(pem);
 * ```
 */
export declare function certificateToDer(input: Uint8Array | string): Uint8Array;
/**
 * Returns lowercase SHA-256 hex of the certificate DER; does not validate trust.
 *
 * @param input PEM text or DER certificate bytes.
 * @returns Lowercase hexadecimal SHA-256 digest.
 * @throws {X509Error} With code `X509_FORMAT` for trailing or non-canonical DER.
 * @throws {Error} If certificate parsing or Web Crypto fails.
 * @example
 * ```ts
 * import { certificateSha256 } from "@neotales/x509";
 * declare const der: Uint8Array;
 * const digest = await certificateSha256(der);
 * ```
 */
export declare function certificateSha256(input: Uint8Array | string): Promise<string>;
