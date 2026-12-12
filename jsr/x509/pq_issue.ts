import "reflect-metadata";
import { AsnConvert, OctetString } from "@peculiar/asn1-schema";
import {
  AlgorithmIdentifier,
  BasicConstraints,
  Extension,
  Extensions,
  KeyUsage,
  KeyUsageFlags,
  Name,
  SubjectPublicKeyInfo,
  TBSCertificate,
  Validity,
  Version,
} from "@peculiar/asn1-x509";
import { PQ_OIDS, verifyPqCertificateSignature } from "./pq.ts";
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

const PUBLIC_KEY_LENGTHS: Record<PqSubjectKeyAlgorithm, number> = {
  mldsa44: 1312,
  mldsa65: 1952,
  mldsa87: 2592,
  mlkem512: 800,
  mlkem768: 1184,
  mlkem1024: 1568,
};
const MAX_NAME_DER_BYTES = 16 * 1024;
const MAX_SPKI_DER_BYTES = 4 * 1024;
const MAX_SERIAL_VALUE = (1n << 159n) - 1n;
const SIGNATURE_LENGTHS: Record<MlDsaName, number> = {
  mldsa44: 2420,
  mldsa65: 3309,
  mldsa87: 4627,
};

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

function snapshotDer(input: Uint8Array, label: string, maxBytes: number): Uint8Array {
  if (!(input instanceof Uint8Array) || input.length === 0 || input.length > maxBytes) {
    throw new TypeError(`${label} must be non-empty DER no larger than ${maxBytes} bytes`);
  }
  return Uint8Array.from(input);
}

function derName(input: Uint8Array, label: string): Name {
  if (!(input instanceof Uint8Array) || input.length === 0 || input.length > MAX_NAME_DER_BYTES) {
    throw new TypeError(`${label} must be non-empty DER no larger than ${MAX_NAME_DER_BYTES} bytes`);
  }
  const name = AsnConvert.parse(input, Name);
  if (!bytesEqual(new Uint8Array(AsnConvert.serialize(name)), input)) {
    throw new TypeError(`${label} must be canonical DER`);
  }
  return name;
}

function algorithmIdentifier(algorithm: PqSubjectKeyAlgorithm): AlgorithmIdentifier {
  return new AlgorithmIdentifier({ algorithm: PQ_OIDS[algorithm] });
}

function parseSubjectPublicKeyInfo(
  algorithm: PqSubjectKeyAlgorithm,
  input: Uint8Array,
): { info: SubjectPublicKeyInfo; rawKey: Uint8Array } {
  if (!(input instanceof Uint8Array) || input.length === 0 || input.length > MAX_SPKI_DER_BYTES) {
    throw new TypeError(`subjectPublicKeyInfo must be DER no larger than ${MAX_SPKI_DER_BYTES} bytes`);
  }
  const info = AsnConvert.parse(input, SubjectPublicKeyInfo);
  if (!bytesEqual(new Uint8Array(AsnConvert.serialize(info)), input)) {
    throw new TypeError("subjectPublicKeyInfo must be canonical DER");
  }
  if (info.algorithm.algorithm !== PQ_OIDS[algorithm] || info.algorithm.parameters !== undefined) {
    throw new TypeError("subjectPublicKeyInfo algorithm or parameters do not match subjectKeyAlgorithm");
  }
  const expectedLength = PUBLIC_KEY_LENGTHS[algorithm];
  const rawKey = new Uint8Array(info.subjectPublicKey);
  if (rawKey.length !== expectedLength) {
    throw new TypeError(`${algorithm} public key must be ${expectedLength} bytes`);
  }
  return { info, rawKey };
}

function parseSignerInfo(signer: PqCertificateSigner): Uint8Array {
  if (!signer || typeof signer.sign !== "function") throw new TypeError("A signer with an opaque sign method is required");
  if (!["mldsa44", "mldsa65", "mldsa87"].includes(signer.algorithm)) {
    throw new TypeError("Signer algorithm must be ML-DSA-44, ML-DSA-65, or ML-DSA-87");
  }
  if (!(signer.publicKeyInfo instanceof Uint8Array) || signer.publicKeyInfo.length === 0 ||
    signer.publicKeyInfo.length > MAX_SPKI_DER_BYTES) {
    throw new TypeError(`Signer publicKeyInfo must be DER no larger than ${MAX_SPKI_DER_BYTES} bytes`);
  }
  const info = AsnConvert.parse(signer.publicKeyInfo, SubjectPublicKeyInfo);
  if (!bytesEqual(new Uint8Array(AsnConvert.serialize(info)), signer.publicKeyInfo)) {
    throw new TypeError("Signer publicKeyInfo must be canonical DER");
  }
  const expectedOid = PQ_OIDS[signer.algorithm];
  if (info.algorithm.algorithm !== expectedOid || info.algorithm.parameters !== undefined) {
    throw new TypeError("Signer publicKeyInfo algorithm or parameters do not match signer algorithm");
  }
  const rawPublicKey = new Uint8Array(info.subjectPublicKey);
  if (rawPublicKey.length !== PUBLIC_KEY_LENGTHS[signer.algorithm]) {
    throw new TypeError(`${signer.algorithm} signer public key must be ${PUBLIC_KEY_LENGTHS[signer.algorithm]} bytes`);
  }
  return rawPublicKey;
}

function positiveSerial(serialNumber: bigint): ArrayBuffer {
  if (typeof serialNumber !== "bigint" || serialNumber <= 0n) {
    throw new TypeError("serialNumber must be a positive bigint");
  }
  if (serialNumber > MAX_SERIAL_VALUE) throw new RangeError("serialNumber exceeds the 20-octet RFC 5280 limit");
  const encoded: number[] = [];
  for (let value = serialNumber; value > 0n; value >>= 8n) encoded.unshift(Number(value & 0xffn));
  if (encoded[0] & 0x80) encoded.unshift(0);
  return Uint8Array.from(encoded).buffer;
}

function der(tag: number, content: Uint8Array): Uint8Array {
  if (content.length < 128) return Uint8Array.from([tag, content.length, ...content]);
  const lengthBytes: number[] = [];
  for (let length = content.length; length > 0; length = Math.floor(length / 256)) {
    lengthBytes.unshift(length & 0xff);
  }
  return Uint8Array.from([tag, 0x80 | lengthBytes.length, ...lengthBytes, ...content]);
}

function certificateExtensions(subjectAlgorithm: PqSubjectKeyAlgorithm, isCa: boolean, pathLength?: number): Extensions {
  const extensions: Extension[] = [];
  if (isCa) {
    const constraints = new BasicConstraints({ cA: true, pathLenConstraint: pathLength });
    extensions.push(new Extension({
      extnID: "2.5.29.19",
      critical: true,
      extnValue: new OctetString(AsnConvert.serialize(constraints)),
    }));
  }
  const keyUsageValue = subjectAlgorithm.startsWith("mlkem")
    ? KeyUsageFlags.keyEncipherment
    : isCa
    ? KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign
    : KeyUsageFlags.digitalSignature;
  const keyUsage = new KeyUsage(keyUsageValue);
  extensions.push(new Extension({
    extnID: "2.5.29.15",
    critical: true,
    extnValue: new OctetString(AsnConvert.serialize(keyUsage)),
  }));
  return new Extensions(extensions);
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
export async function issuePqCertificate(options: IssuePqCertificateOptions): Promise<Uint8Array> {
  if (!options.signer || typeof options.signer.sign !== "function") {
    throw new TypeError("A signer with an opaque sign method is required");
  }
  if (!["mldsa44", "mldsa65", "mldsa87"].includes(options.signer.algorithm)) {
    throw new TypeError("Signer algorithm must be ML-DSA-44, ML-DSA-65, or ML-DSA-87");
  }
  if (options.isCertificateAuthority !== undefined && typeof options.isCertificateAuthority !== "boolean") {
    throw new TypeError("isCertificateAuthority must be a boolean");
  }
  const isCa = options.isCertificateAuthority ?? false;
  if (options.subjectKeyAlgorithm.startsWith("mlkem") && isCa) {
    throw new TypeError("ML-KEM subject keys cannot be issued as certificate authorities");
  }
  const signer = options.signer;
  const signerAlgorithm = signer.algorithm;
  const signerPublicKeyInfo = snapshotDer(signer.publicKeyInfo, "Signer publicKeyInfo", MAX_SPKI_DER_BYTES);
  const sign = signer.sign;
  const subjectAlgorithm = options.subjectKeyAlgorithm;
  const issuerNameBytes = snapshotDer(options.issuerName, "issuerName", MAX_NAME_DER_BYTES);
  const subjectNameBytes = snapshotDer(options.subjectName, "subjectName", MAX_NAME_DER_BYTES);
  const subjectSpkiBytes = snapshotDer(options.subjectPublicKeyInfo, "subjectPublicKeyInfo", MAX_SPKI_DER_BYTES);
  const notBefore = options.notBefore instanceof Date ? new Date(options.notBefore.getTime()) : options.notBefore;
  const notAfter = options.notAfter instanceof Date ? new Date(options.notAfter.getTime()) : options.notAfter;
  const serialNumber = options.serialNumber;
  if (options.pathLength !== undefined &&
    (!isCa || !Number.isSafeInteger(options.pathLength) || options.pathLength < 0)) {
    throw new TypeError("pathLength requires an ML-DSA CA certificate and a non-negative safe integer");
  }
  if (!(notBefore instanceof Date) || !(notAfter instanceof Date) ||
    !Number.isFinite(notBefore.getTime()) || !Number.isFinite(notAfter.getTime()) || notAfter <= notBefore) {
    throw new TypeError("Certificate validity dates must be valid and notAfter must follow notBefore");
  }
  const serial = positiveSerial(serialNumber);
  const issuer = derName(issuerNameBytes, "issuerName");
  const subject = derName(subjectNameBytes, "subjectName");
  const subjectPublicKey = parseSubjectPublicKeyInfo(subjectAlgorithm, subjectSpkiBytes);
  const stableSigner: PqCertificateSigner = {
    algorithm: signerAlgorithm,
    publicKeyInfo: signerPublicKeyInfo,
    sign: (message) => sign.call(signer, message),
  };
  const issuerPublicKey = parseSignerInfo(stableSigner);
  const signingAlgorithm = algorithmIdentifier(signerAlgorithm);
  const encodedAlgorithm = new Uint8Array(AsnConvert.serialize(signingAlgorithm));
  const extensions = certificateExtensions(subjectAlgorithm, isCa, options.pathLength);
  const tbs = new TBSCertificate({
    version: Version.v3,
    serialNumber: serial,
    signature: signingAlgorithm,
    issuer,
    validity: new Validity({ notBefore, notAfter }),
    subject,
    subjectPublicKeyInfo: subjectPublicKey.info,
    extensions,
  });
  const encodedTbs = new Uint8Array(AsnConvert.serialize(tbs));
  const providerSignature = await stableSigner.sign(encodedTbs.slice());
  if (!(providerSignature instanceof Uint8Array)) throw new TypeError("Signer must return signature bytes");
  if (providerSignature.length !== SIGNATURE_LENGTHS[signerAlgorithm]) {
    throw new TypeError(`${signerAlgorithm} signature must be ${SIGNATURE_LENGTHS[signerAlgorithm]} bytes`);
  }
  const signature = Uint8Array.from(providerSignature);
  const parsedSignature = {
    signatureAlgorithm: signerAlgorithm,
    subjectPublicKeyAlgorithm: subjectAlgorithm,
    tbsCertificate: encodedTbs,
    signature,
    subjectPublicKey: subjectPublicKey.rawKey.slice(),
  };
  if (!await verifyPqCertificateSignature(parsedSignature, signerAlgorithm, issuerPublicKey)) {
    throw new Error("Signer output did not verify against its declared public key");
  }
  const signatureBits = der(0x03, Uint8Array.from([0, ...signature]));
  return der(0x30, Uint8Array.from([...encodedTbs, ...encodedAlgorithm, ...signatureBits]));
}
