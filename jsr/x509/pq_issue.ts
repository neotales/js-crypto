import "reflect-metadata";
import { AsnConvert, OctetString } from "@peculiar/asn1-schema";
import {
  AlgorithmIdentifier,
  BasicConstraints,
  Certificate,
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

const PUBLIC_KEY_LENGTHS: Record<PqSubjectKeyAlgorithm, number> = {
  mldsa44: 1312,
  mldsa65: 1952,
  mldsa87: 2592,
  mlkem512: 800,
  mlkem768: 1184,
  mlkem1024: 1568,
};

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

function derName(input: Uint8Array, label: string): Name {
  if (!(input instanceof Uint8Array) || input.length === 0) throw new TypeError(`${label} must be non-empty DER`);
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
  if (!(input instanceof Uint8Array) || input.length === 0) {
    throw new TypeError("subjectPublicKeyInfo must be DER SubjectPublicKeyInfo");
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
  if (!(signer.publicKeyInfo instanceof Uint8Array) || signer.publicKeyInfo.length === 0) {
    throw new TypeError("Signer publicKeyInfo must be DER SubjectPublicKeyInfo");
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
  const encoded: number[] = [];
  for (let value = serialNumber; value > 0n; value >>= 8n) encoded.unshift(Number(value & 0xffn));
  if ((encoded.length + ((encoded[0] & 0x80) ? 1 : 0)) > 20) {
    throw new RangeError("serialNumber exceeds the 20-octet RFC 5280 limit");
  }
  if (encoded[0] & 0x80) encoded.unshift(0);
  return Uint8Array.from(encoded).buffer;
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
 * are accepted. The signer receives the exact DER-encoded TBSCertificate; its
 * result is checked against the signer SPKI before the certificate is returned.
 * ML-KEM keys are supported only as subject keys and cannot be marked as CAs.
 * Issuance does not validate the issuer certificate or establish a trust chain.
 */
export async function issuePqCertificate(options: IssuePqCertificateOptions): Promise<Uint8Array> {
  if (options.isCertificateAuthority !== undefined && typeof options.isCertificateAuthority !== "boolean") {
    throw new TypeError("isCertificateAuthority must be a boolean");
  }
  const isCa = options.isCertificateAuthority ?? false;
  if (options.subjectKeyAlgorithm.startsWith("mlkem") && isCa) {
    throw new TypeError("ML-KEM subject keys cannot be issued as certificate authorities");
  }
  if (options.pathLength !== undefined &&
    (!isCa || !Number.isSafeInteger(options.pathLength) || options.pathLength < 0)) {
    throw new TypeError("pathLength requires an ML-DSA CA certificate and a non-negative safe integer");
  }
  if (!(options.notBefore instanceof Date) || !(options.notAfter instanceof Date) ||
    !Number.isFinite(options.notBefore.getTime()) || !Number.isFinite(options.notAfter.getTime()) ||
    options.notAfter <= options.notBefore) {
    throw new TypeError("Certificate validity dates must be valid and notAfter must follow notBefore");
  }
  const issuer = derName(options.issuerName, "issuerName");
  const subject = derName(options.subjectName, "subjectName");
  const subjectPublicKey = parseSubjectPublicKeyInfo(options.subjectKeyAlgorithm, options.subjectPublicKeyInfo);
  const issuerPublicKey = parseSignerInfo(options.signer);
  const signingAlgorithm = algorithmIdentifier(options.signer.algorithm);
  const extensions = certificateExtensions(options.subjectKeyAlgorithm, isCa, options.pathLength);
  const tbs = new TBSCertificate({
    version: Version.v3,
    serialNumber: positiveSerial(options.serialNumber),
    signature: signingAlgorithm,
    issuer,
    validity: new Validity({ notBefore: options.notBefore, notAfter: options.notAfter }),
    subject,
    subjectPublicKeyInfo: subjectPublicKey.info,
    extensions,
  });
  const encodedTbs = new Uint8Array(AsnConvert.serialize(tbs));
  const signature = await options.signer.sign(encodedTbs.slice());
  if (!(signature instanceof Uint8Array)) throw new TypeError("Signer must return signature bytes");
  const parsedSignature = {
    signatureAlgorithm: options.signer.algorithm,
    subjectPublicKeyAlgorithm: options.subjectKeyAlgorithm,
    tbsCertificate: encodedTbs,
    signature: Uint8Array.from(signature),
    subjectPublicKey: subjectPublicKey.rawKey,
  };
  if (!await verifyPqCertificateSignature(parsedSignature, options.signer.algorithm, issuerPublicKey)) {
    throw new Error("Signer output did not verify against its declared public key");
  }
  const certificate = new Certificate({
    tbsCertificate: tbs,
    signatureAlgorithm: signingAlgorithm,
    signatureValue: Uint8Array.from(signature).buffer,
  });
  return new Uint8Array(AsnConvert.serialize(certificate));
}
