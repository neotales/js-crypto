import "reflect-metadata";
import { asciiBytes } from "./text.ts";
import { X509Error } from "./errors.ts";
export { PemError, X509Error } from "./errors.ts";
export type { X509ErrorCode } from "./errors.ts";
export { OIDS } from "./oids.ts";
import {
  BasicConstraintsExtension,
  ExtendedKeyUsageExtension,
  Extension,
  type JsonGeneralNames,
  KeyUsageFlags,
  KeyUsagesExtension,
  Pkcs10CertificateRequest as Pkcs10CertificateRequestImpl,
  Pkcs10CertificateRequestGenerator,
  SubjectAlternativeNameExtension,
  X509Certificate as X509CertificateImpl,
  X509CertificateGenerator,
} from "@peculiar/x509";

export {
  parsePqCertificate,
  PQ_OIDS,
  verifyPqCertificateSignature,
} from "./pq.ts";
export type {
  MlDsaName,
  MlDsaVerifier,
  MlKemName,
  ParsedPqCertificate,
} from "./pq.ts";
/** Certificate type returned by the issuance helpers (upstream `@peculiar/x509` class). */
export type X509Certificate = X509CertificateImpl;

/** Certificate signing request type observed by the CSR helpers (upstream class). */
export type Pkcs10CertificateRequest = Pkcs10CertificateRequestImpl;
export {
  issuePqCertificate,
  issuePqCertificateFromIssuer,
} from "./pq_issue.ts";
export type {
  IssuePqCertificateFromIssuerOptions,
  IssuePqCertificateOptions,
  PqCertificateSigner,
  PqSubjectKeyAlgorithm,
} from "./pq_issue.ts";
export {
  OpenSshCertificateError,
  parseOpenSshCertificate,
  verifyOpenSshCertificate,
} from "./openssh_certificate.ts";
export type {
  CertificateErrorCode,
  OpenSshCertificate,
  OpenSshCertificateType,
  OpenSshVerificationPolicy,
} from "./openssh_certificate.ts";

/** Algorithms supported by the portable Web Crypto certificate helpers. */
export type CertificateAlgorithm =
  | "ECDSA"
  | "ECDSA-P384"
  | "ECDSA-P521"
  | "Ed25519"
  | "RSA";

/** Standard X.509 key usage masks (RFC 5280). Combine with bitwise OR. */
export const CertificateKeyUsage: Readonly<Record<string, number>> = Object
  .freeze({
    digitalSignature: KeyUsageFlags.digitalSignature,
    contentCommitment: KeyUsageFlags.nonRepudiation,
    keyEncipherment: KeyUsageFlags.keyEncipherment,
    dataEncipherment: KeyUsageFlags.dataEncipherment,
    keyAgreement: KeyUsageFlags.keyAgreement,
    keyCertSign: KeyUsageFlags.keyCertSign,
    cRLSign: KeyUsageFlags.cRLSign,
    encipherOnly: KeyUsageFlags.encipherOnly,
    decipherOnly: KeyUsageFlags.decipherOnly,
  });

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

const MAX_SUBJECT_LENGTH = 4096;
const MAX_SAN_COUNT = 100;
const MAX_EKU_COUNT = 100;
const MAX_OID_LENGTH = 128;
const MAX_EXTENSION_ITEMS = 100;
const MAX_CUSTOM_EXTENSION_BYTES = 1024 * 1024;
const MAX_AGGREGATE_EXTENSION_BYTES = 2 * 1024 * 1024;
const MAX_AIA_URI_LENGTH = 2048;
const ABSOLUTE_ASCII_URI =
  /^[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=]|%[0-9A-Fa-f]{2})+$/u;
const RESERVED_EXTENSION_OIDS = new Set([
  "2.5.29.19",
  "2.5.29.15",
  "2.5.29.37",
  "2.5.29.17",
  "1.3.6.1.5.5.7.1.1",
  "2.5.29.32",
  "2.5.29.14",
  "2.5.29.35",
]);

function derLength(length: number): Uint8Array {
  if (length < 128) return Uint8Array.of(length);
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) {
    bytes.unshift(rest & 0xff);
  }
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

function derTlv(tag: number, content: Uint8Array): Uint8Array {
  const length = derLength(content.length);
  const output = new Uint8Array(1 + length.length + content.length);
  output[0] = tag;
  output.set(length, 1);
  output.set(content, 1 + length.length);
  return output;
}

function derSequence(items: readonly Uint8Array[]): Uint8Array {
  return derTlv(0x30, concat(items));
}

function ownedArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer as ArrayBuffer;
}

function concat(items: readonly Uint8Array[]): Uint8Array {
  const output = new Uint8Array(
    items.reduce((length, item) => length + item.length, 0),
  );
  let offset = 0;
  for (const item of items) {
    output.set(item, offset);
    offset += item.length;
  }
  return output;
}

function oidDer(oid: string): Uint8Array {
  if (oid.length > MAX_OID_LENGTH) {
    throw new RangeError("Extension OID is too long");
  }
  const parts = oid.split(".");
  if (
    parts.length < 2 ||
    parts.some((part) =>
      !/^(?:0|[1-9]\d*)$/u.test(part) || !Number.isSafeInteger(Number(part))
    )
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "Extension OID must be a dotted-decimal object identifier",
    );
  }
  const arcs = parts.map(Number);
  if (arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40)) {
    throw new X509Error(
      "X509_FORMAT",
      "Extension OID has invalid leading arcs",
    );
  }
  const bytes: number[] = [];
  const encodeArc = (value: number) => {
    const arc: number[] = [value & 0x7f];
    for (
      value = Math.floor(value / 128);
      value > 0;
      value = Math.floor(value / 128)
    ) {
      arc.unshift((value & 0x7f) | 0x80);
    }
    bytes.push(...arc);
  };
  encodeArc(arcs[0] * 40 + arcs[1]);
  for (const arc of arcs.slice(2)) encodeArc(arc);
  return derTlv(0x06, Uint8Array.from(bytes));
}

function extensionValue(options: CertificateRequestOptions): Extension[] {
  const result: Extension[] = [];
  const ocsp = options.ocspUrls ?? [];
  const issuers = options.caIssuerUrls ?? [];
  const policies = options.certificatePolicies ?? [];
  const custom = options.extraExtensions ?? [];
  if (
    ocsp.length + issuers.length > MAX_EXTENSION_ITEMS ||
    policies.length > MAX_EXTENSION_ITEMS ||
    custom.length > MAX_EXTENSION_ITEMS
  ) {
    throw new RangeError(
      `An extension collection may contain at most ${MAX_EXTENSION_ITEMS} entries`,
    );
  }
  if (
    [...ocsp, ...issuers].some((url) =>
      url.length > MAX_AIA_URI_LENGTH || !ABSOLUTE_ASCII_URI.test(url)
    )
  ) {
    throw new X509Error(
      "X509_FORMAT",
      `AIA values must be absolute ASCII URIs of at most ${MAX_AIA_URI_LENGTH} characters with no whitespace or controls`,
    );
  }
  if (ocsp.length || issuers.length) {
    const descriptions = [
      ...ocsp.map((url) => ["1.3.6.1.5.5.7.48.1", url] as const),
      ...issuers.map((url) => ["1.3.6.1.5.5.7.48.2", url] as const),
    ].map(([method, url]) =>
      derSequence([oidDer(method), derTlv(0x86, asciiBytes(url))])
    );
    result.push(
      new Extension(
        "1.3.6.1.5.5.7.1.1",
        false,
        ownedArrayBuffer(derSequence(descriptions)),
      ),
    );
  }
  if (policies.length) {
    if (policies.some((oid) => !isValidOid(oid))) {
      throw new X509Error(
        "X509_FORMAT",
        "Each certificate policy must be a dotted-decimal object identifier of at most 128 characters",
      );
    }
    if (new Set(policies).size !== policies.length) {
      throw new X509Error(
        "X509_FORMAT",
        "Certificate policy OIDs must be unique",
      );
    }
    result.push(
      new Extension(
        "2.5.29.32",
        false,
        ownedArrayBuffer(
          derSequence(policies.map((oid) => derSequence([oidDer(oid)]))),
        ),
      ),
    );
  }
  const customOids = new Set<string>();
  for (const item of custom) {
    oidDer(item.oid);
    if (RESERVED_EXTENSION_OIDS.has(item.oid)) {
      throw new X509Error(
        "X509_FORMAT",
        "Custom extension OID is reserved by the certificate builder",
      );
    }
    if (customOids.has(item.oid)) {
      throw new X509Error(
        "X509_FORMAT",
        "Custom extension OIDs must be unique",
      );
    }
    customOids.add(item.oid);
    if (
      item.value.length === 0 || item.value.length > MAX_CUSTOM_EXTENSION_BYTES
    ) {
      throw new RangeError(
        `Custom extension DER values must contain 1 to ${MAX_CUSTOM_EXTENSION_BYTES} bytes`,
      );
    }
    validateSingleDerValue(item.value);
    result.push(
      new Extension(
        item.oid,
        item.critical ?? false,
        ownedArrayBuffer(item.value),
      ),
    );
  }
  const known = new Set<string>();
  for (const extension of result) {
    if (known.has(extension.type)) {
      throw new X509Error("X509_FORMAT", "Duplicate extension OID");
    }
    known.add(extension.type);
  }
  assertAggregateExtensionSize(result);
  return result;
}

function assertAggregateExtensionSize(extensions: readonly Extension[]): void {
  const aggregateSize = extensions.reduce(
    (size, extension) => size + extension.value.byteLength,
    0,
  );
  if (aggregateSize > MAX_AGGREGATE_EXTENSION_BYTES) {
    throw new RangeError(
      `Aggregate extension payload must not exceed ${MAX_AGGREGATE_EXTENSION_BYTES} bytes`,
    );
  }
}

function snapshotRequestOptions<T extends CertificateRequestOptions>(
  options: T,
): T {
  if (
    (options.dnsNames?.length ?? 0) + (options.ipAddresses?.length ?? 0) >
      MAX_SAN_COUNT ||
    (options.extendedKeyUsages?.length ?? 0) > MAX_EKU_COUNT ||
    (options.ocspUrls?.length ?? 0) + (options.caIssuerUrls?.length ?? 0) >
      MAX_EXTENSION_ITEMS ||
    (options.certificatePolicies?.length ?? 0) > MAX_EXTENSION_ITEMS
  ) {
    throw new RangeError(
      `An extension collection may contain at most ${MAX_EXTENSION_ITEMS} entries`,
    );
  }
  if (options.dnsNames?.some((name) => !name || name.length > 253)) {
    throw new RangeError("DNS SAN values must contain 1 to 253 characters");
  }
  if (options.ipAddresses?.some((address) => !address || address.length > 45)) {
    throw new RangeError("IP SAN values must contain 1 to 45 characters");
  }
  if (
    options.extendedKeyUsages?.some((oid) => oid.length > MAX_OID_LENGTH) ||
    options.certificatePolicies?.some((oid) => oid.length > MAX_OID_LENGTH)
  ) {
    throw new RangeError(
      `Extension OIDs must not exceed ${MAX_OID_LENGTH} characters`,
    );
  }
  const aiaUris = [
    ...(options.ocspUrls ?? []),
    ...(options.caIssuerUrls ?? []),
  ];
  if (
    aiaUris.some((url) =>
      url.length > MAX_AIA_URI_LENGTH || !ABSOLUTE_ASCII_URI.test(url)
    )
  ) {
    throw new X509Error(
      "X509_FORMAT",
      `AIA values must be absolute ASCII URIs of at most ${MAX_AIA_URI_LENGTH} characters with no whitespace or controls`,
    );
  }
  const custom = options.extraExtensions ?? [];
  if (custom.length > MAX_EXTENSION_ITEMS) {
    throw new RangeError(
      `An extension collection may contain at most ${MAX_EXTENSION_ITEMS} entries`,
    );
  }
  let customBytes = 0;
  for (const item of custom) {
    if (item.value.length > MAX_CUSTOM_EXTENSION_BYTES) {
      throw new RangeError(
        `Custom extension DER values must not exceed ${MAX_CUSTOM_EXTENSION_BYTES} bytes`,
      );
    }
    customBytes += item.value.length;
    if (customBytes > MAX_AGGREGATE_EXTENSION_BYTES) {
      throw new RangeError(
        `Aggregate extension payload must not exceed ${MAX_AGGREGATE_EXTENSION_BYTES} bytes`,
      );
    }
  }
  return {
    ...options,
    dnsNames: options.dnsNames === undefined
      ? undefined
      : Array.from(options.dnsNames),
    ipAddresses: options.ipAddresses === undefined
      ? undefined
      : Array.from(options.ipAddresses),
    extendedKeyUsages: options.extendedKeyUsages === undefined
      ? undefined
      : Array.from(options.extendedKeyUsages),
    ocspUrls: options.ocspUrls === undefined
      ? undefined
      : Array.from(options.ocspUrls),
    caIssuerUrls: options.caIssuerUrls === undefined
      ? undefined
      : Array.from(options.caIssuerUrls),
    certificatePolicies: options.certificatePolicies === undefined
      ? undefined
      : Array.from(options.certificatePolicies),
    extraExtensions: custom.map((extension) => ({
      oid: extension.oid,
      critical: extension.critical,
      value: Uint8Array.from(extension.value),
    })),
  };
}

function isValidOid(oid: string): boolean {
  try {
    oidDer(oid);
    return true;
  } catch {
    return false;
  }
}

function validateSingleDerValue(value: Uint8Array): void {
  if (value.length < 2) {
    throw new X509Error(
      "X509_FORMAT",
      "Custom extension value must contain one complete DER value",
    );
  }
  const firstLength = value[1];
  let headerLength = 2;
  let contentLength = firstLength;
  if (firstLength & 0x80) {
    const lengthBytes = firstLength & 0x7f;
    if (
      !lengthBytes || lengthBytes > 4 || value.length < 2 + lengthBytes ||
      value[2] === 0
    ) {
      throw new X509Error(
        "X509_FORMAT",
        "Custom extension value must contain one complete DER value",
      );
    }
    headerLength += lengthBytes;
    contentLength = 0;
    for (let index = 2; index < headerLength; index++) {
      contentLength = contentLength * 256 + value[index];
    }
    if (contentLength < 128) {
      throw new X509Error(
        "X509_FORMAT",
        "Custom extension value is not canonical DER",
      );
    }
  }
  if (headerLength + contentLength !== value.length) {
    throw new X509Error(
      "X509_FORMAT",
      "Custom extension value must contain exactly one complete DER value",
    );
  }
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
export type CertificateAuthorityOptions = Omit<
  CertificateOptions,
  "isCertificateAuthority" | "publicKey"
>;

const MAX_VALIDITY_MS = 398 * 24 * 60 * 60 * 1000;
const DEFAULT_VALIDITY_MS = 90 * 24 * 60 * 60 * 1000;
const SIGNING_ALGORITHM = { name: "ECDSA", namedCurve: "P-256" };

function validateCertificateOptions(options: CertificateOptions): number {
  const validityMs = options.validityMs ?? DEFAULT_VALIDITY_MS;
  if (
    !Number.isFinite(validityMs) || validityMs <= 0 ||
    validityMs > MAX_VALIDITY_MS
  ) {
    throw new RangeError(
      "Certificate validity must be greater than zero and no more than 398 days",
    );
  }
  if (!options.subject.trim()) {
    throw new X509Error("X509_FORMAT", "Certificate subject must not be empty");
  }
  if (options.subject.length > MAX_SUBJECT_LENGTH) {
    throw new RangeError(
      `Certificate subject must not exceed ${MAX_SUBJECT_LENGTH} characters`,
    );
  }
  if (
    options.serialNumber !== undefined &&
    !/^[0-9a-f]+$/i.test(options.serialNumber.replace(/^0+/, "") || "")
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "Serial number must be a positive hexadecimal integer",
    );
  }
  const normalizedSerial = options.serialNumber?.replace(/^0+/, "") ?? "";
  if (
    normalizedSerial.length > 40 ||
    (normalizedSerial.length === 40 && parseInt(normalizedSerial[0], 16) > 7)
  ) {
    throw new RangeError(
      "Serial number must not exceed the RFC 5280 limit of 20 octets",
    );
  }
  validateRequestExtensions(options);
  return validityMs;
}

function validateRequestExtensions(options: CertificateRequestOptions): void {
  const dnsNames = options.dnsNames ?? [];
  const ipAddresses = options.ipAddresses ?? [];
  const extendedKeyUsages = options.extendedKeyUsages ?? [];
  const keyUsages = options.keyUsages;
  if (
    keyUsages !== undefined &&
    (!Number.isInteger(keyUsages) || keyUsages <= 0 ||
      (keyUsages & ~0x1ff) !== 0)
  ) {
    throw new RangeError(
      "Key usage must be a non-zero combination of defined X.509 usage flags",
    );
  }
  if (dnsNames.length + ipAddresses.length > MAX_SAN_COUNT) {
    throw new RangeError(
      `A certificate may contain at most ${MAX_SAN_COUNT} DNS/IP SANs`,
    );
  }
  if (dnsNames.some((name) => !name || name.length > 253)) {
    throw new RangeError("DNS SAN values must contain 1 to 253 characters");
  }
  if (ipAddresses.some((address) => !address || address.length > 45)) {
    throw new RangeError("IP SAN values must contain 1 to 45 characters");
  }
  if (extendedKeyUsages.length > MAX_EKU_COUNT) {
    throw new RangeError(
      `A certificate may contain at most ${MAX_EKU_COUNT} EKUs`,
    );
  }
  if (
    extendedKeyUsages.some((oid) =>
      oid.length > MAX_OID_LENGTH ||
      !/^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))+$/u.test(oid)
    )
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "Each EKU must be a dotted-decimal object identifier of at most 128 characters",
    );
  }
}

function algorithmParams(
  algorithm: CertificateAlgorithm,
): EcKeyGenParams | RsaHashedKeyGenParams | Algorithm {
  if (algorithm === "ECDSA") return SIGNING_ALGORITHM;
  if (algorithm === "ECDSA-P384") return { name: "ECDSA", namedCurve: "P-384" };
  if (algorithm === "ECDSA-P521") return { name: "ECDSA", namedCurve: "P-521" };
  if (algorithm === "Ed25519") return { name: "Ed25519" };
  if (algorithm === "RSA") {
    return {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    };
  }
  throw new X509Error("X509_FORMAT", "Unsupported certificate algorithm");
}

function signingAlgorithm(
  algorithm: CertificateAlgorithm,
): Algorithm | EcdsaParams {
  if (algorithm === "ECDSA") return { name: "ECDSA", hash: "SHA-256" };
  if (algorithm === "ECDSA-P384") return { name: "ECDSA", hash: "SHA-384" };
  if (algorithm === "ECDSA-P521") return { name: "ECDSA", hash: "SHA-512" };
  if (algorithm === "Ed25519") return { name: "Ed25519" };
  return { name: "RSASSA-PKCS1-v1_5" };
}

function signingAlgorithmForKey(key: CryptoKey): Algorithm | EcdsaParams {
  if (key.algorithm.name === "ECDSA") {
    const curve = (key.algorithm as EcKeyAlgorithm).namedCurve;
    const hash = curve === "P-384"
      ? "SHA-384"
      : curve === "P-521"
      ? "SHA-512"
      : "SHA-256";
    return { name: "ECDSA", hash };
  }
  if (key.algorithm.name === "Ed25519") return { name: "Ed25519" };
  if (key.algorithm.name === "RSASSA-PKCS1-v1_5") {
    return { name: key.algorithm.name };
  }
  throw new X509Error(
    "X509_FORMAT",
    "Unsupported issuer signing key algorithm",
  );
}

function certificateAlgorithmForKey(key: CryptoKey): CertificateAlgorithm {
  if (key.algorithm.name === "ECDSA") {
    const curve = (key.algorithm as EcKeyAlgorithm).namedCurve;
    if (curve === "P-256") return "ECDSA";
    if (curve === "P-384") return "ECDSA-P384";
    if (curve === "P-521") return "ECDSA-P521";
  }
  if (key.algorithm.name === "Ed25519") return "Ed25519";
  if (key.algorithm.name === "RSASSA-PKCS1-v1_5") return "RSA";
  throw new X509Error(
    "X509_FORMAT",
    "Unsupported issuer key algorithm for default subject-key generation",
  );
}

async function createKeyPair(
  algorithm: CertificateAlgorithm,
): Promise<CryptoKeyPair> {
  try {
    return await crypto.subtle.generateKey(algorithmParams(algorithm), false, [
      "sign",
      "verify",
    ]) as CryptoKeyPair;
  } catch (error) {
    if (error instanceof DOMException && error.name === "NotSupportedError") {
      throw new DOMException(
        `Web Crypto provider does not support requested ${algorithm} keys`,
        "NotSupportedError",
      );
    }
    throw error;
  }
}

function requestExtensions(options: CertificateRequestOptions): Extension[] {
  const extensions: Extension[] = extensionValue(options);
  if (options.dnsNames?.length || options.ipAddresses?.length) {
    const names: JsonGeneralNames = [
      ...(options.dnsNames ?? []).map((value) => ({
        type: "dns" as const,
        value,
      })),
      ...(options.ipAddresses ?? []).map((value) => ({
        type: "ip" as const,
        value,
      })),
    ];
    extensions.push(new SubjectAlternativeNameExtension(names));
  }
  extensions.push(new KeyUsagesExtension(options.keyUsages ?? 1, true));
  if (options.extendedKeyUsages?.length) {
    extensions.push(
      new ExtendedKeyUsageExtension([...options.extendedKeyUsages]),
    );
  }
  assertAggregateExtensionSize(extensions);
  return extensions;
}

function subjectIdentityExtensions(
  options: CertificateRequestOptions,
): Extension[] {
  const extensions: Extension[] = extensionValue(options);
  if (options.dnsNames?.length || options.ipAddresses?.length) {
    const names: JsonGeneralNames = [
      ...(options.dnsNames ?? []).map((value) => ({
        type: "dns" as const,
        value,
      })),
      ...(options.ipAddresses ?? []).map((value) => ({
        type: "ip" as const,
        value,
      })),
    ];
    extensions.push(new SubjectAlternativeNameExtension(names));
  }
  if (options.extendedKeyUsages?.length) {
    extensions.push(
      new ExtendedKeyUsageExtension([...options.extendedKeyUsages]),
    );
  }
  assertAggregateExtensionSize(extensions);
  return extensions;
}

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
export async function generateSyntheticKeyPair(
  options: SyntheticKeyOptions = {},
): Promise<CryptoKeyPair> {
  return await createKeyPair(options.algorithm ?? "ECDSA");
}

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
export async function createCertificateAuthority(
  options: CertificateAuthorityOptions,
): Promise<{ certificate: X509Certificate; keys: CryptoKeyPair }> {
  options = snapshotRequestOptions(options);
  const validityMs = validateCertificateOptions(options);
  if (
    options.pathLength !== undefined &&
    (!Number.isInteger(options.pathLength) || options.pathLength < 0)
  ) {
    throw new RangeError("CA path length must be a non-negative integer");
  }
  if (((options.keyUsages ?? 32) & 32) === 0) {
    throw new X509Error("X509_FORMAT", "CA key usage must include keyCertSign");
  }
  const extensions = [
    new BasicConstraintsExtension(true, options.pathLength, true),
    new KeyUsagesExtension(options.keyUsages ?? 32, true),
    ...subjectIdentityExtensions(options),
  ];
  assertAggregateExtensionSize(extensions);
  const algorithm = options.algorithm ?? "ECDSA";
  const keys = await createKeyPair(algorithm);
  const now = options.now instanceof Date
    ? new Date(options.now.getTime())
    : new Date();
  if (!Number.isFinite(now.getTime())) {
    throw new X509Error("X509_INVALID", "now must be a valid Date");
  }
  const certificate = await X509CertificateGenerator.createSelfSigned({
    name: options.subject,
    keys,
    serialNumber: options.serialNumber ?? randomSerial(),
    notBefore: now,
    notAfter: new Date(now.getTime() + validityMs),
    signingAlgorithm: signingAlgorithm(algorithm),
    extensions,
  });
  return { certificate, keys };
}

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
export async function issueCertificate(
  issuer: X509Certificate,
  issuerPrivateKey: CryptoKey,
  options: CertificateOptions,
): Promise<{ certificate: X509Certificate; keys?: CryptoKeyPair }> {
  const prepared = prepareIssueOptions(options);
  return await issueCertificatePrepared(
    issuer,
    issuerPrivateKey,
    prepared.options,
    prepared.validityMs,
    prepared.extensions,
  );
}

function prepareIssueOptions(input: CertificateOptions): {
  options: CertificateOptions;
  validityMs: number;
  extensions: Extension[];
} {
  const options = snapshotRequestOptions(input);
  const validityMs = validateCertificateOptions(options);
  if (!options.isCertificateAuthority && options.pathLength !== undefined) {
    throw new X509Error(
      "X509_FORMAT",
      "pathLength is only valid when issuing a CA certificate",
    );
  }
  if (
    !options.isCertificateAuthority &&
    ((options.keyUsages ?? 1) & KeyUsageFlags.keyCertSign) !== 0
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "keyCertSign usage is only valid when issuing a CA certificate",
    );
  }
  if (options.isCertificateAuthority) {
    if (
      options.pathLength !== undefined &&
      (!Number.isSafeInteger(options.pathLength) || options.pathLength < 0)
    ) {
      throw new RangeError(
        "Intermediate CA path length must be a non-negative integer when specified",
      );
    }
    if (
      ((options.keyUsages ?? KeyUsageFlags.keyCertSign) &
        KeyUsageFlags.keyCertSign) === 0
    ) {
      throw new X509Error(
        "X509_FORMAT",
        "CA key usage must include keyCertSign",
      );
    }
  }
  const identityExtensions = options.isCertificateAuthority
    ? subjectIdentityExtensions(options)
    : requestExtensions(options);
  const extensions = [
    new BasicConstraintsExtension(
      options.isCertificateAuthority ?? false,
      options.pathLength,
      options.isCertificateAuthority ?? false,
    ),
    ...(options.isCertificateAuthority
      ? [
        new KeyUsagesExtension(
          options.keyUsages ?? KeyUsageFlags.keyCertSign,
          true,
        ),
      ]
      : []),
    ...identityExtensions,
  ];
  assertAggregateExtensionSize(extensions);
  return { options, validityMs, extensions };
}

async function issueCertificatePrepared(
  issuer: X509Certificate,
  issuerPrivateKey: CryptoKey,
  options: CertificateOptions,
  validityMs: number,
  extensions: Extension[],
): Promise<{ certificate: X509Certificate; keys?: CryptoKeyPair }> {
  const constraints = issuer.getExtension(BasicConstraintsExtension);
  const issuerUsage = issuer.getExtension(KeyUsagesExtension);
  if (
    !constraints?.ca || !issuerUsage ||
    !(issuerUsage.usages & KeyUsageFlags.keyCertSign)
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "Issuer must have CA basic constraints and keyCertSign usage",
    );
  }
  if (options.isCertificateAuthority && constraints.pathLength !== undefined) {
    if (options.pathLength === undefined) {
      if (constraints.pathLength === 0) {
        throw new RangeError(
          "Issuer path length does not permit a subordinate CA",
        );
      }
    } else if (options.pathLength >= constraints.pathLength) {
      throw new RangeError(
        "Intermediate CA path length must be less than the issuer path length",
      );
    }
  }
  if (issuerPrivateKey.type !== "private" || issuerPrivateKey.extractable) {
    throw new X509Error(
      "X509_FORMAT",
      "Issuer signing key must be a nonextractable private key",
    );
  }
  const algorithm = options.algorithm ??
    certificateAlgorithmForKey(issuerPrivateKey);
  const now = options.now instanceof Date
    ? new Date(options.now.getTime())
    : new Date();
  if (!Number.isFinite(now.getTime())) {
    throw new X509Error("X509_INVALID", "now must be a valid Date");
  }
  const requestedEnd = options.validityMs === undefined
    ? Math.min(now.getTime() + DEFAULT_VALIDITY_MS, issuer.notAfter.getTime())
    : now.getTime() + validityMs;
  if (
    now < issuer.notBefore || now >= issuer.notAfter ||
    requestedEnd > issuer.notAfter.getTime()
  ) {
    throw new RangeError(
      "Issued certificate validity must be within the issuer certificate validity",
    );
  }
  const keys = options.publicKey ? undefined : await createKeyPair(algorithm);
  const certificate = await X509CertificateGenerator.create({
    subject: options.subject,
    issuer: issuer.subjectName,
    publicKey: options.publicKey ?? keys!.publicKey,
    signingKey: issuerPrivateKey,
    serialNumber: options.serialNumber ?? randomSerial(),
    notBefore: now,
    notAfter: new Date(requestedEnd),
    signingAlgorithm: signingAlgorithmForKey(issuerPrivateKey),
    extensions,
  });
  if (!await verifyCertificateSignature(certificate, issuer)) {
    throw new X509Error(
      "X509_FORMAT",
      "Issuer private key does not match issuer certificate public key",
    );
  }
  return { certificate, keys };
}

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
export async function createCertificateRequest(
  options: CertificateRequestOptions,
): Promise<{ request: Pkcs10CertificateRequest; keys: CryptoKeyPair }> {
  options = snapshotRequestOptions(options);
  if (!options.subject.trim()) {
    throw new X509Error("X509_FORMAT", "Certificate subject must not be empty");
  }
  if (options.subject.length > MAX_SUBJECT_LENGTH) {
    throw new RangeError(
      `Certificate subject must not exceed ${MAX_SUBJECT_LENGTH} characters`,
    );
  }
  validateRequestExtensions(options);
  const extensions = requestExtensions(options);
  const algorithm = options.algorithm ?? "ECDSA";
  const keys = await createKeyPair(algorithm);
  const request = await Pkcs10CertificateRequestGenerator.create({
    name: options.subject,
    keys,
    signingAlgorithm: signingAlgorithm(algorithm),
    extensions,
  });
  return { request, keys };
}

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
export async function verifyCertificateRequest(
  request: Pkcs10CertificateRequest,
): Promise<boolean> {
  return await request.verify();
}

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
export async function issueCertificateFromRequest(
  issuer: X509Certificate,
  issuerPrivateKey: CryptoKey,
  request: Pkcs10CertificateRequest,
  options: Omit<CertificateOptions, "publicKey" | "algorithm">,
): Promise<{ certificate: X509Certificate }> {
  const prepared = prepareIssueOptions(options);
  if (!await verifyCertificateRequest(request)) {
    throw new X509Error(
      "X509_FORMAT",
      "Certificate request proof-of-possession signature is invalid",
    );
  }
  const publicKey = await request.publicKey.export();
  const result = await issueCertificatePrepared(
    issuer,
    issuerPrivateKey,
    { ...prepared.options, publicKey },
    prepared.validityMs,
    prepared.extensions,
  );
  return { certificate: result.certificate };
}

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
export async function verifyCertificateSignature(
  certificate: X509Certificate,
  issuer: X509Certificate,
): Promise<boolean> {
  if (certificate.issuer !== issuer.subject) return false;
  return await certificate.verify({
    publicKey: issuer.publicKey,
    signatureOnly: true,
  });
}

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
export function inspectCertificateExtensions(
  certificate: X509Certificate,
): Array<{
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
}> {
  return certificate.extensions.map((extension) => {
    const result: ReturnType<typeof inspectCertificateExtensions>[number] = {
      oid: extension.type,
      critical: extension.critical,
    };
    if (extension.type === "2.5.29.17") {
      result.subjectAlternativeNames = certificate.getExtension(
        SubjectAlternativeNameExtension,
      )!.names.items.map(({ type, value }) => ({ type, value }));
    } else if (extension.type === "2.5.29.15") {
      const usage = certificate.getExtension(KeyUsagesExtension)!.usages;
      result.keyUsages = Object.entries(CertificateKeyUsage).filter((
        [, flag],
      ) => usage & flag).map(([name]) => name);
    } else if (extension.type === "2.5.29.37") {
      result.extendedKeyUsages = certificate.getExtension(
        ExtendedKeyUsageExtension,
      )!.usages.map(String);
    }
    return result;
  });
}

function randomSerial(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[0] &= 0x7f;
  bytes[0] |= 1;
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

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

function certificate(input: Uint8Array | string): X509Certificate {
  if (typeof input === "string") return new X509CertificateImpl(input);
  const copy = Uint8Array.from(input);
  const parsed = new X509CertificateImpl(copy.buffer);
  const der = new Uint8Array(parsed.rawData);
  if (
    der.length !== copy.length ||
    der.some((byte, index) => byte !== copy[index])
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "Certificate DER input contains trailing or non-canonical data",
    );
  }
  return parsed;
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
export function certificateToPem(input: Uint8Array | string): string {
  return certificate(input).toString("pem");
}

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
export function certificateToDer(input: Uint8Array | string): Uint8Array {
  return new Uint8Array(certificate(input).rawData);
}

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
export async function certificateSha256(
  input: Uint8Array | string,
): Promise<string> {
  const der = certificateToDer(input);
  const digest = await crypto.subtle.digest(
    "SHA-256",
    der.slice().buffer as ArrayBuffer,
  );
  return Array.from(
    new Uint8Array(digest),
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");
}
