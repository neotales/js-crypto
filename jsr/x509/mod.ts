import "reflect-metadata";
import {
  BasicConstraintsExtension,
  ExtendedKeyUsageExtension,
  KeyUsagesExtension,
  Pkcs10CertificateRequest,
  Pkcs10CertificateRequestGenerator,
  SubjectAlternativeNameExtension,
  X509Certificate,
  X509CertificateGenerator,
  type Extension,
  type JsonGeneralNames,
} from "@peculiar/x509";

/** Algorithms supported by the portable Web Crypto certificate helpers. */
export type CertificateAlgorithm = "ECDSA" | "RSA";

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
}

/** Certificate lifetime and identity options. */
export interface CertificateOptions extends CertificateRequestOptions {
  /** Lifetime in milliseconds. Defaults to 90 days; maximum is 398 days. */
  validityMs?: number;
  /** Hex-encoded positive serial number. Randomly generated when omitted. */
  serialNumber?: string;
}

/** Options for a certificate authority certificate. */
export interface CertificateAuthorityOptions extends CertificateOptions {
  /** Maximum number of subordinate CA certificates. */
  pathLength?: number;
}

const MAX_VALIDITY_MS = 398 * 24 * 60 * 60 * 1000;
const DEFAULT_VALIDITY_MS = 90 * 24 * 60 * 60 * 1000;
const SIGNING_ALGORITHM = { name: "ECDSA", namedCurve: "P-256" };

function validateCertificateOptions(options: CertificateOptions): number {
  const validityMs = options.validityMs ?? DEFAULT_VALIDITY_MS;
  if (!Number.isFinite(validityMs) || validityMs <= 0 || validityMs > MAX_VALIDITY_MS) {
    throw new RangeError("Certificate validity must be greater than zero and no more than 398 days");
  }
  if (!options.subject.trim()) throw new TypeError("Certificate subject must not be empty");
  if (options.serialNumber !== undefined && !/^[0-9a-f]+$/i.test(options.serialNumber.replace(/^0+/, "") || "")) {
    throw new TypeError("Serial number must be a positive hexadecimal integer");
  }
  return validityMs;
}

function algorithmParams(algorithm: CertificateAlgorithm): EcKeyGenParams | RsaHashedKeyGenParams {
  if (algorithm === "ECDSA") return SIGNING_ALGORITHM;
  if (algorithm === "RSA") return { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
  throw new TypeError("Unsupported certificate algorithm");
}

function signingAlgorithm(algorithm: CertificateAlgorithm): Algorithm | EcdsaParams {
  return algorithm === "ECDSA" ? { name: "ECDSA", hash: "SHA-256" } : { name: "RSASSA-PKCS1-v1_5" };
}

async function createKeyPair(algorithm: CertificateAlgorithm): Promise<CryptoKeyPair> {
  return await crypto.subtle.generateKey(algorithmParams(algorithm), false, ["sign", "verify"]) as CryptoKeyPair;
}

function requestExtensions(options: CertificateRequestOptions): Extension[] {
  const extensions: Extension[] = [];
  if (options.dnsNames?.length || options.ipAddresses?.length) {
    const names: JsonGeneralNames = [
      ...(options.dnsNames ?? []).map((value) => ({ type: "dns" as const, value })),
      ...(options.ipAddresses ?? []).map((value) => ({ type: "ip" as const, value })),
    ];
    extensions.push(new SubjectAlternativeNameExtension(names));
  }
  extensions.push(new KeyUsagesExtension(options.keyUsages ?? 1, true));
  if (options.extendedKeyUsages?.length) {
    extensions.push(new ExtendedKeyUsageExtension([...options.extendedKeyUsages]));
  }
  return extensions;
}

/** Creates an ephemeral keypair whose private key is nonextractable. */
export async function generateSyntheticKeyPair(options: SyntheticKeyOptions = {}): Promise<CryptoKeyPair> {
  return await createKeyPair(options.algorithm ?? "ECDSA");
}

/** Creates a self-signed CA certificate using an ephemeral nonextractable key. */
export async function createCertificateAuthority(options: CertificateAuthorityOptions): Promise<{ certificate: X509Certificate; keys: CryptoKeyPair }> {
  const validityMs = validateCertificateOptions(options);
  if (options.pathLength !== undefined &&
    (!Number.isInteger(options.pathLength) || options.pathLength < 0)) {
    throw new RangeError("CA path length must be a non-negative integer");
  }
  if (((options.keyUsages ?? 32) & 32) === 0) {
    throw new TypeError("CA key usage must include keyCertSign");
  }
  const algorithm = options.algorithm ?? "ECDSA";
  const keys = await createKeyPair(algorithm);
  const now = new Date();
  const certificate = await X509CertificateGenerator.createSelfSigned({
    name: options.subject,
    keys,
    serialNumber: options.serialNumber ?? randomSerial(),
    notBefore: now,
    notAfter: new Date(now.getTime() + validityMs),
    signingAlgorithm: signingAlgorithm(algorithm),
    extensions: [
      new BasicConstraintsExtension(true, options.pathLength, true),
      new KeyUsagesExtension(options.keyUsages ?? 32, true),
    ],
  });
  return { certificate, keys };
}

/** Issues a leaf certificate after checking issuer name, CA capability and issuer signature. */
export async function issueCertificate(
  issuer: X509Certificate,
  issuerPrivateKey: CryptoKey,
  options: CertificateOptions,
): Promise<X509Certificate> {
  const validityMs = validateCertificateOptions(options);
  const constraints = issuer.getExtension(BasicConstraintsExtension);
  if (issuer.subject !== issuer.issuer || !constraints?.ca ||
    !await issuer.verify({ publicKey: issuer.publicKey, signatureOnly: true })) {
    throw new TypeError("Issuer must be a valid self-signed CA certificate");
  }
  if (issuerPrivateKey.type !== "private" || issuerPrivateKey.extractable) {
    throw new TypeError("Issuer signing key must be a nonextractable private key");
  }
  const algorithm = options.algorithm ?? (issuerPrivateKey.algorithm.name === "ECDSA" ? "ECDSA" : "RSA");
  if ((issuerPrivateKey.algorithm.name === "ECDSA") !== (algorithm === "ECDSA")) {
    throw new TypeError("Issuer signing key algorithm does not match the requested certificate algorithm");
  }
  const now = new Date();
  if (now < issuer.notBefore || now >= issuer.notAfter || now.getTime() + validityMs > issuer.notAfter.getTime()) {
    throw new RangeError("Issued certificate validity must be within the issuer certificate validity");
  }
  const keys = await createKeyPair(algorithm);
  const certificate = await X509CertificateGenerator.create({
    subject: options.subject,
    issuer: issuer.subjectName,
    publicKey: keys.publicKey,
    signingKey: issuerPrivateKey,
    serialNumber: options.serialNumber ?? randomSerial(),
    notBefore: now,
    notAfter: new Date(now.getTime() + validityMs),
    signingAlgorithm: signingAlgorithm(algorithm),
    extensions: [new BasicConstraintsExtension(false), ...requestExtensions(options)],
  });
  if (!await verifyCertificateSignature(certificate, issuer)) {
    throw new TypeError("Issuer private key does not match issuer certificate public key");
  }
  return certificate;
}

/** Creates a self-signed PKCS#10 CSR using a fresh nonextractable private key. */
export async function createCertificateRequest(options: CertificateRequestOptions): Promise<{ request: Pkcs10CertificateRequest; keys: CryptoKeyPair }> {
  if (!options.subject.trim()) throw new TypeError("Certificate subject must not be empty");
  const algorithm = options.algorithm ?? "ECDSA";
  const keys = await createKeyPair(algorithm);
  const request = await Pkcs10CertificateRequestGenerator.create({
    name: options.subject,
    keys,
    signingAlgorithm: signingAlgorithm(algorithm),
    extensions: requestExtensions(options),
  });
  return { request, keys };
}

/** Checks the CSR's proof-of-possession signature; does not validate identity or trust. */
export async function verifyCertificateRequest(request: Pkcs10CertificateRequest): Promise<boolean> {
  return await request.verify();
}

/** Verifies only a certificate's signature against the supplied issuer certificate. */
export async function verifyCertificateSignature(certificate: X509Certificate, issuer: X509Certificate): Promise<boolean> {
  if (certificate.issuer !== issuer.subject) return false;
  return await certificate.verify({ publicKey: issuer.publicKey, signatureOnly: true });
}

/** Returns extension OIDs and criticality without interpreting extension policy. */
export function inspectCertificateExtensions(certificate: X509Certificate): Array<{ oid: string; critical: boolean }> {
  return certificate.extensions.map(({ type, critical }) => ({ oid: type, critical }));
}

function randomSerial(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[0] &= 0x7f;
  bytes[0] |= 1;
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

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

function certificate(input: Uint8Array | string): X509Certificate {
  if (typeof input === "string") return new X509Certificate(input);
  const copy = Uint8Array.from(input);
  const parsed = new X509Certificate(copy.buffer);
  const der = new Uint8Array(parsed.rawData);
  if (der.length !== copy.length || der.some((byte, index) => byte !== copy[index])) {
    throw new TypeError("Certificate DER input contains trailing or non-canonical data");
  }
  return parsed;
}

/**
 * Parses DER bytes or PEM text into a snapshot of public certificate fields.
 * Parsing does not verify a signature, chain, revocation status, or trust.
 */
export function parseCertificate(input: Uint8Array | string): CertificateInfo {
  const parsed = certificate(input);
  return {
    subject: parsed.subject,
    issuer: parsed.issuer,
    serialNumber: parsed.serialNumber,
    notBefore: new Date(parsed.notBefore),
    notAfter: new Date(parsed.notAfter),
    signatureAlgorithm: parsed.signatureAlgorithm.name,
  };
}

/** Converts DER bytes or PEM text to canonical PEM; does not validate trust. */
export function certificateToPem(input: Uint8Array | string): string {
  return certificate(input).toString("pem");
}

/** Converts PEM text or DER bytes to DER bytes; does not validate trust. */
export function certificateToDer(input: Uint8Array | string): Uint8Array {
  return new Uint8Array(certificate(input).rawData);
}

/** Returns lowercase SHA-256 hex of the certificate DER; does not validate trust. */
export async function certificateSha256(input: Uint8Array | string): Promise<string> {
  const der = certificateToDer(input);
  const digest = await crypto.subtle.digest("SHA-256", der.slice().buffer as ArrayBuffer);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

