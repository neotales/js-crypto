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
import { X509Error } from "./errors.ts";
import type { MlDsaName, MlKemName } from "./pq.ts";

/** Supported post-quantum subject-key algorithms. */
export type PqSubjectKeyAlgorithm = MlDsaName | MlKemName;

/** Opaque ML-DSA signer and its public key. */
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
   *
   * @param message Exact DER TBSCertificate bytes to sign.
   * @returns RFC-sized ML-DSA signature bytes (synchronous or awaited).
   * @throws {Error} If the provider cannot sign the message.
   * @example
   * ```ts
   * import { type PqCertificateSigner } from "@neotales/x509";
   * declare const signer: PqCertificateSigner;
   * const signature = await signer.sign(new Uint8Array([1]));
   * ```
   */
  sign(message: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** Inputs to the low-level post-quantum certificate issuer. */
export interface IssuePqCertificateOptions {
  /** ASN.1 DER-encoded issuer Name. */
  issuerName: Uint8Array;
  /** ASN.1 DER-encoded subject Name. */
  subjectName: Uint8Array;
  /** Positive serial number; RFC 5280 limits its DER representation to 20 octets. */
  serialNumber: bigint;
  /** Beginning of certificate validity. */
  notBefore: Date;
  /** End of certificate validity, after `notBefore`. */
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

/** Issuance inputs including the issuer certificate for local checks. */
export interface IssuePqCertificateFromIssuerOptions
  extends Omit<IssuePqCertificateOptions, "issuerName"> {
  /** Canonical DER issuer certificate used for local authority and binding checks. */
  issuerCertificate: Uint8Array;
  /** Time at which to check issuer validity; defaults to the current time. */
  now?: Date;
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
const MAX_ISSUER_CERTIFICATE_DER_BYTES = 128 * 1024;
const MAX_ISSUER_DER_DEPTH = 32;
const MAX_ISSUER_DER_VALUES = 4096;
const SIGNATURE_LENGTHS: Record<MlDsaName, number> = {
  mldsa44: 2420,
  mldsa65: 3309,
  mldsa87: 4627,
};

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length &&
    left.every((byte, index) => byte === right[index]);
}

function snapshotDer(
  input: Uint8Array,
  label: string,
  maxBytes: number,
): Uint8Array {
  if (
    !(input instanceof Uint8Array) || input.length === 0 ||
    input.length > maxBytes
  ) {
    throw new X509Error(
      "X509_FORMAT",
      `${label} must be non-empty DER no larger than ${maxBytes} bytes`,
    );
  }
  return Uint8Array.from(input);
}

function validateIssuerDerShape(bytes: Uint8Array): void {
  let valueCount = 0;
  function scan(offset: number, limit: number, depth: number): number {
    if (
      depth > MAX_ISSUER_DER_DEPTH || ++valueCount > MAX_ISSUER_DER_VALUES ||
      offset + 2 > limit
    ) {
      throw new X509Error(
        "X509_FORMAT",
        "issuerCertificate exceeds DER structural limits",
      );
    }
    const tag = bytes[offset++];
    if ((tag & 0x1f) === 0x1f) {
      throw new X509Error(
        "X509_FORMAT",
        "issuerCertificate uses an unsupported DER tag",
      );
    }
    const firstLength = bytes[offset++];
    let length = firstLength;
    if (firstLength >= 0x80) {
      const count = firstLength & 0x7f;
      if (
        count === 0 || count > 4 || offset + count > limit ||
        bytes[offset] === 0
      ) {
        throw new X509Error(
          "X509_FORMAT",
          "issuerCertificate has an invalid DER length",
        );
      }
      length = 0;
      for (let index = 0; index < count; index++) {
        length = length * 256 + bytes[offset++];
      }
      if (length < 128) {
        throw new X509Error(
          "X509_FORMAT",
          "issuerCertificate has a non-minimal DER length",
        );
      }
    }
    const end = offset + length;
    if (end > limit) {
      throw new X509Error(
        "X509_FORMAT",
        "issuerCertificate DER value exceeds its container",
      );
    }
    if ((tag & 0x20) !== 0) {
      while (offset < end) offset = scan(offset, end, depth + 1);
      if (offset !== end) {
        throw new X509Error(
          "X509_FORMAT",
          "issuerCertificate has malformed constructed DER",
        );
      }
    }
    return end;
  }
  if (scan(0, bytes.length, 1) !== bytes.length) {
    throw new X509Error(
      "X509_FORMAT",
      "issuerCertificate must contain exactly one DER value",
    );
  }
}

function derName(input: Uint8Array, label: string): Name {
  if (
    !(input instanceof Uint8Array) || input.length === 0 ||
    input.length > MAX_NAME_DER_BYTES
  ) {
    throw new X509Error(
      "X509_FORMAT",
      `${label} must be non-empty DER no larger than ${MAX_NAME_DER_BYTES} bytes`,
    );
  }
  const name = AsnConvert.parse(input, Name);
  if (!bytesEqual(new Uint8Array(AsnConvert.serialize(name)), input)) {
    throw new X509Error("X509_FORMAT", `${label} must be canonical DER`);
  }
  return name;
}

function algorithmIdentifier(
  algorithm: PqSubjectKeyAlgorithm,
): AlgorithmIdentifier {
  return new AlgorithmIdentifier({ algorithm: PQ_OIDS[algorithm] });
}

function parseSubjectPublicKeyInfo(
  algorithm: PqSubjectKeyAlgorithm,
  input: Uint8Array,
): { info: SubjectPublicKeyInfo; rawKey: Uint8Array } {
  if (
    !(input instanceof Uint8Array) || input.length === 0 ||
    input.length > MAX_SPKI_DER_BYTES
  ) {
    throw new X509Error(
      "X509_FORMAT",
      `subjectPublicKeyInfo must be DER no larger than ${MAX_SPKI_DER_BYTES} bytes`,
    );
  }
  const info = AsnConvert.parse(input, SubjectPublicKeyInfo);
  if (!bytesEqual(new Uint8Array(AsnConvert.serialize(info)), input)) {
    throw new X509Error(
      "X509_FORMAT",
      "subjectPublicKeyInfo must be canonical DER",
    );
  }
  if (
    info.algorithm.algorithm !== PQ_OIDS[algorithm] ||
    info.algorithm.parameters !== undefined
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "subjectPublicKeyInfo algorithm or parameters do not match subjectKeyAlgorithm",
    );
  }
  const expectedLength = PUBLIC_KEY_LENGTHS[algorithm];
  const rawKey = new Uint8Array(info.subjectPublicKey);
  if (rawKey.length !== expectedLength) {
    throw new X509Error(
      "X509_FORMAT",
      `${algorithm} public key must be ${expectedLength} bytes`,
    );
  }
  return { info, rawKey };
}

function parseSignerInfo(signer: PqCertificateSigner): Uint8Array {
  if (!signer || typeof signer.sign !== "function") {
    throw new X509Error(
      "X509_FORMAT",
      "A signer with an opaque sign method is required",
    );
  }
  if (!["mldsa44", "mldsa65", "mldsa87"].includes(signer.algorithm)) {
    throw new X509Error(
      "X509_FORMAT",
      "Signer algorithm must be ML-DSA-44, ML-DSA-65, or ML-DSA-87",
    );
  }
  if (
    !(signer.publicKeyInfo instanceof Uint8Array) ||
    signer.publicKeyInfo.length === 0 ||
    signer.publicKeyInfo.length > MAX_SPKI_DER_BYTES
  ) {
    throw new X509Error(
      "X509_FORMAT",
      `Signer publicKeyInfo must be DER no larger than ${MAX_SPKI_DER_BYTES} bytes`,
    );
  }
  const info = AsnConvert.parse(signer.publicKeyInfo, SubjectPublicKeyInfo);
  if (
    !bytesEqual(
      new Uint8Array(AsnConvert.serialize(info)),
      signer.publicKeyInfo,
    )
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "Signer publicKeyInfo must be canonical DER",
    );
  }
  const expectedOid = PQ_OIDS[signer.algorithm];
  if (
    info.algorithm.algorithm !== expectedOid ||
    info.algorithm.parameters !== undefined
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "Signer publicKeyInfo algorithm or parameters do not match signer algorithm",
    );
  }
  const rawPublicKey = new Uint8Array(info.subjectPublicKey);
  if (rawPublicKey.length !== PUBLIC_KEY_LENGTHS[signer.algorithm]) {
    throw new X509Error(
      "X509_FORMAT",
      `${signer.algorithm} signer public key must be ${
        PUBLIC_KEY_LENGTHS[signer.algorithm]
      } bytes`,
    );
  }
  return rawPublicKey;
}

function positiveSerial(serialNumber: bigint): ArrayBuffer {
  if (typeof serialNumber !== "bigint" || serialNumber <= 0n) {
    throw new X509Error(
      "X509_FORMAT",
      "serialNumber must be a positive bigint",
    );
  }
  if (serialNumber > MAX_SERIAL_VALUE) {
    throw new RangeError("serialNumber exceeds the 20-octet RFC 5280 limit");
  }
  const encoded: number[] = [];
  for (let value = serialNumber; value > 0n; value >>= 8n) {
    encoded.unshift(Number(value & 0xffn));
  }
  if (encoded[0] & 0x80) encoded.unshift(0);
  return Uint8Array.from(encoded).buffer;
}

function der(tag: number, content: Uint8Array): Uint8Array {
  if (content.length < 128) {
    return Uint8Array.from([tag, content.length, ...content]);
  }
  const lengthBytes: number[] = [];
  for (
    let length = content.length;
    length > 0;
    length = Math.floor(length / 256)
  ) {
    lengthBytes.unshift(length & 0xff);
  }
  return Uint8Array.from([
    tag,
    0x80 | lengthBytes.length,
    ...lengthBytes,
    ...content,
  ]);
}

function certificateExtensions(
  subjectAlgorithm: PqSubjectKeyAlgorithm,
  isCa: boolean,
  pathLength?: number,
): Extensions {
  const extensions: Extension[] = [];
  if (isCa) {
    const constraints = new BasicConstraints({
      cA: true,
      pathLenConstraint: pathLength,
    });
    extensions.push(
      new Extension({
        extnID: "2.5.29.19",
        critical: true,
        extnValue: new OctetString(AsnConvert.serialize(constraints)),
      }),
    );
  }
  const keyUsageValue = subjectAlgorithm.startsWith("mlkem")
    ? KeyUsageFlags.keyEncipherment
    : isCa
    ? KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign
    : KeyUsageFlags.digitalSignature;
  const keyUsage = new KeyUsage(keyUsageValue);
  extensions.push(
    new Extension({
      extnID: "2.5.29.15",
      critical: true,
      extnValue: new OctetString(AsnConvert.serialize(keyUsage)),
    }),
  );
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
 *
 * @param options Certificate fields and signer.
 * @returns DER-encoded certificate.
 * @throws {X509Error} With code `X509_FORMAT` for invalid inputs or `X509_SIGNATURE` for a bad signature.
 * @throws {RangeError} If the serial exceeds the RFC 5280 limit.
 * @throws {Error} If ASN.1 parsing or the signer or verifier fails.
 * @example
 * ```ts
 * import { issuePqCertificate } from "@neotales/x509";
 * import type { IssuePqCertificateOptions } from "@neotales/x509";
 * declare const options: IssuePqCertificateOptions;
 * const der = await issuePqCertificate(options);
 * ```
 */
export async function issuePqCertificate(
  options: IssuePqCertificateOptions,
): Promise<Uint8Array> {
  if (!options.signer || typeof options.signer.sign !== "function") {
    throw new X509Error(
      "X509_FORMAT",
      "A signer with an opaque sign method is required",
    );
  }
  if (!["mldsa44", "mldsa65", "mldsa87"].includes(options.signer.algorithm)) {
    throw new X509Error(
      "X509_FORMAT",
      "Signer algorithm must be ML-DSA-44, ML-DSA-65, or ML-DSA-87",
    );
  }
  if (
    options.isCertificateAuthority !== undefined &&
    typeof options.isCertificateAuthority !== "boolean"
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "isCertificateAuthority must be a boolean",
    );
  }
  const isCa = options.isCertificateAuthority ?? false;
  if (options.subjectKeyAlgorithm.startsWith("mlkem") && isCa) {
    throw new X509Error(
      "X509_FORMAT",
      "ML-KEM subject keys cannot be issued as certificate authorities",
    );
  }
  const signer = options.signer;
  const signerAlgorithm = signer.algorithm;
  const signerPublicKeyInfo = snapshotDer(
    signer.publicKeyInfo,
    "Signer publicKeyInfo",
    MAX_SPKI_DER_BYTES,
  );
  const sign = signer.sign;
  const subjectAlgorithm = options.subjectKeyAlgorithm;
  const issuerNameBytes = snapshotDer(
    options.issuerName,
    "issuerName",
    MAX_NAME_DER_BYTES,
  );
  const subjectNameBytes = snapshotDer(
    options.subjectName,
    "subjectName",
    MAX_NAME_DER_BYTES,
  );
  const subjectSpkiBytes = snapshotDer(
    options.subjectPublicKeyInfo,
    "subjectPublicKeyInfo",
    MAX_SPKI_DER_BYTES,
  );
  const notBefore = options.notBefore instanceof Date
    ? new Date(options.notBefore.getTime())
    : options.notBefore;
  const notAfter = options.notAfter instanceof Date
    ? new Date(options.notAfter.getTime())
    : options.notAfter;
  const serialNumber = options.serialNumber;
  if (
    options.pathLength !== undefined &&
    (!isCa || !Number.isSafeInteger(options.pathLength) ||
      options.pathLength < 0)
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "pathLength requires an ML-DSA CA certificate and a non-negative safe integer",
    );
  }
  if (
    !(notBefore instanceof Date) || !(notAfter instanceof Date) ||
    !Number.isFinite(notBefore.getTime()) ||
    !Number.isFinite(notAfter.getTime()) || notAfter <= notBefore
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "Certificate validity dates must be valid and notAfter must follow notBefore",
    );
  }
  const serial = positiveSerial(serialNumber);
  const issuer = derName(issuerNameBytes, "issuerName");
  const subject = derName(subjectNameBytes, "subjectName");
  const subjectPublicKey = parseSubjectPublicKeyInfo(
    subjectAlgorithm,
    subjectSpkiBytes,
  );
  const stableSigner: PqCertificateSigner = {
    algorithm: signerAlgorithm,
    publicKeyInfo: signerPublicKeyInfo,
    sign: (message) => sign.call(signer, message),
  };
  const issuerPublicKey = parseSignerInfo(stableSigner);
  const signingAlgorithm = algorithmIdentifier(signerAlgorithm);
  const encodedAlgorithm = new Uint8Array(
    AsnConvert.serialize(signingAlgorithm),
  );
  const extensions = certificateExtensions(
    subjectAlgorithm,
    isCa,
    options.pathLength,
  );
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
  if (!(providerSignature instanceof Uint8Array)) {
    throw new X509Error("X509_FORMAT", "Signer must return signature bytes");
  }
  if (providerSignature.length !== SIGNATURE_LENGTHS[signerAlgorithm]) {
    throw new X509Error(
      "X509_FORMAT",
      `${signerAlgorithm} signature must be ${
        SIGNATURE_LENGTHS[signerAlgorithm]
      } bytes`,
    );
  }
  const signature = Uint8Array.from(providerSignature);
  const parsedSignature = {
    signatureAlgorithm: signerAlgorithm,
    subjectPublicKeyAlgorithm: subjectAlgorithm,
    tbsCertificate: encodedTbs,
    signature,
    subjectPublicKey: subjectPublicKey.rawKey.slice(),
  };
  if (
    !await verifyPqCertificateSignature(
      parsedSignature,
      signerAlgorithm,
      issuerPublicKey,
    )
  ) {
    throw new X509Error(
      "X509_SIGNATURE",
      "Signer output did not verify against its declared public key",
    );
  }
  const signatureBits = der(0x03, Uint8Array.from([0, ...signature]));
  return der(
    0x30,
    Uint8Array.from([...encodedTbs, ...encodedAlgorithm, ...signatureBits]),
  );
}

/**
 * Issues with local checks against an explicitly supplied issuer certificate:
 * critical CA BasicConstraints and KeyUsage with keyCertSign, issuer current
 * validity, child validity containment, exact issuer subject-name and signer
 * SPKI binding, and conservative subordinate-CA path-length bounds. A parent
 * path length N requires an explicit child CA path length no greater than N-1.
 *
 * The issuer certificate is bounded to 128 KiB and structurally limited before
 * parsing. The helper does not verify the issuer certificate's signature,
 * validate its chain, check revocation, or establish trust. Its path-length and
 * critical-extension requirements are a conservative local issuance profile,
 * not general RFC 5280 path validation.
 *
 * @param options Certificate fields, issuer certificate, and signer.
 * @returns DER-encoded certificate.
 * @throws {X509Error} With code `X509_FORMAT` for invalid inputs or issuer policy, or `X509_SIGNATURE` for a bad signature.
 * @throws {RangeError} If the serial exceeds the RFC 5280 limit.
 * @throws {Error} If ASN.1 parsing or the signer or verifier fails.
 * @example
 * ```ts
 * import { issuePqCertificateFromIssuer } from "@neotales/x509";
 * import type { IssuePqCertificateFromIssuerOptions } from "@neotales/x509";
 * declare const options: IssuePqCertificateFromIssuerOptions;
 * const der = await issuePqCertificateFromIssuer(options);
 * ```
 */
export async function issuePqCertificateFromIssuer(
  options: IssuePqCertificateFromIssuerOptions,
): Promise<Uint8Array> {
  const issuerBytes = snapshotDer(
    options.issuerCertificate,
    "issuerCertificate",
    MAX_ISSUER_CERTIFICATE_DER_BYTES,
  );
  validateIssuerDerShape(issuerBytes);
  const certificate = AsnConvert.parse(issuerBytes, Certificate);
  if (
    !bytesEqual(new Uint8Array(AsnConvert.serialize(certificate)), issuerBytes)
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "issuerCertificate must be canonical DER",
    );
  }

  const signer = options.signer;
  if (!signer || typeof signer.sign !== "function") {
    throw new X509Error(
      "X509_FORMAT",
      "A signer with an opaque sign method is required",
    );
  }
  const signerAlgorithm = signer.algorithm;
  const signerPublicKeyInfo = snapshotDer(
    signer.publicKeyInfo,
    "Signer publicKeyInfo",
    MAX_SPKI_DER_BYTES,
  );
  const signerMethod = signer.sign;
  const signerObject = signer;
  const issuerSpki = new Uint8Array(
    AsnConvert.serialize(certificate.tbsCertificate.subjectPublicKeyInfo),
  );
  if (!bytesEqual(issuerSpki, signerPublicKeyInfo)) {
    throw new X509Error(
      "X509_FORMAT",
      "Signer public key does not match issuer certificate subject key",
    );
  }
  parseSignerInfo({
    algorithm: signerAlgorithm,
    publicKeyInfo: signerPublicKeyInfo,
    sign: signerMethod,
  });

  const extensions = certificate.tbsCertificate.extensions ?? [];
  const constraintsExtensions = extensions.filter((extension) =>
    extension.extnID === "2.5.29.19"
  );
  const usageExtensions = extensions.filter((extension) =>
    extension.extnID === "2.5.29.15"
  );
  if (constraintsExtensions.length > 1 || usageExtensions.length > 1) {
    throw new X509Error(
      "X509_FORMAT",
      "Issuer certificate contains duplicate BasicConstraints or KeyUsage extensions",
    );
  }
  const constraintsExtension = constraintsExtensions[0];
  const usageExtension = usageExtensions[0];
  if (!constraintsExtension?.critical || !usageExtension?.critical) {
    throw new X509Error(
      "X509_FORMAT",
      "Issuer certificate must contain critical BasicConstraints and KeyUsage",
    );
  }
  const constraints = AsnConvert.parse(
    new Uint8Array(constraintsExtension.extnValue.buffer),
    BasicConstraints,
  );
  const usage = AsnConvert.parse(
    new Uint8Array(usageExtension.extnValue.buffer),
    KeyUsage,
  );
  if (!constraints.cA || (usage.toNumber() & KeyUsageFlags.keyCertSign) === 0) {
    throw new X509Error(
      "X509_FORMAT",
      "Issuer must be a CA with keyCertSign usage",
    );
  }

  const childNotBefore = options.notBefore instanceof Date
    ? new Date(options.notBefore.getTime())
    : null;
  const childNotAfter = options.notAfter instanceof Date
    ? new Date(options.notAfter.getTime())
    : null;
  const now = options.now === undefined
    ? new Date()
    : options.now instanceof Date
    ? new Date(options.now.getTime())
    : null;
  if (
    !childNotBefore || !childNotAfter || !now ||
    !Number.isFinite(childNotBefore.getTime()) ||
    !Number.isFinite(childNotAfter.getTime()) ||
    !Number.isFinite(now.getTime()) ||
    childNotAfter <= childNotBefore
  ) {
    throw new X509Error(
      "X509_FORMAT",
      "Validity dates and now must be valid Date values",
    );
  }
  const issuerNotBefore = certificate.tbsCertificate.validity.notBefore
    .getTime();
  const issuerNotAfter = certificate.tbsCertificate.validity.notAfter.getTime();
  if (now < issuerNotBefore || now > issuerNotAfter) {
    throw new X509Error(
      "X509_FORMAT",
      "Issuer certificate is not currently valid",
    );
  }
  if (childNotBefore < issuerNotBefore || childNotAfter > issuerNotAfter) {
    throw new X509Error(
      "X509_FORMAT",
      "Child validity must be contained within issuer validity",
    );
  }

  const isCa = options.isCertificateAuthority ?? false;
  if (isCa && constraints.pathLenConstraint !== undefined) {
    if (constraints.pathLenConstraint === 0) {
      throw new X509Error(
        "X509_FORMAT",
        "Issuer path length does not permit a subordinate CA",
      );
    }
    const maximumChildPathLength = constraints.pathLenConstraint - 1;
    if (
      options.pathLength === undefined ||
      options.pathLength > maximumChildPathLength
    ) {
      throw new X509Error(
        "X509_FORMAT",
        "Child pathLength exceeds issuer path-length authority",
      );
    }
  }

  const {
    issuerCertificate: _issuerCertificate,
    now: _now,
    signer: _signer,
    ...issueOptions
  } = options;
  return issuePqCertificate({
    ...issueOptions,
    issuerName: new Uint8Array(
      AsnConvert.serialize(certificate.tbsCertificate.subject),
    ),
    notBefore: childNotBefore,
    notAfter: childNotAfter,
    signer: {
      algorithm: signerAlgorithm,
      publicKeyInfo: signerPublicKeyInfo,
      sign: (message) => signerMethod.call(signerObject, message),
    },
  });
}
