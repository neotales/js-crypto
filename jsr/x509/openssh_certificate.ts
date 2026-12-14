import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { X509Error } from "./errors.ts";
import { asciiBytes, base64UrlEncode, utf8Decode, utf8Encode } from "./text.ts";

/**
 * Bounded parser and verifier for public OpenSSH user/host certificates.
 *
 * Verification is deliberately against a caller-supplied CA key: parsing
 * alone does not establish trust. Unknown critical options are rejected.
 */
export type OpenSshCertificateType = "user" | "host";

/** Parsed public OpenSSH certificate fields; parsing alone does not establish trust. */
export interface OpenSshCertificate {
  /** Certificate public-key algorithm name. */
  readonly algorithm: string;
  /** Certificate serial number as a bigint. */
  readonly serial: bigint;
  /** Whether this is a user or host certificate. */
  readonly type: OpenSshCertificateType;
  /** Issuer-specified key identifier. */
  readonly keyId: string;
  /** Authorized principal names. */
  readonly principals: readonly string[];
  /** Inclusive validity start in Unix seconds as a bigint. */
  readonly validAfter: bigint;
  /** Exclusive validity end in Unix seconds as a bigint. */
  readonly validBefore: bigint;
  /** Sorted critical option names; their values are not exposed. */
  readonly criticalOptions: readonly string[];
  /** Sorted extension names; their values are not exposed. */
  readonly extensions: readonly string[];
  /** Signature algorithm name. */
  readonly signatureAlgorithm: string;
  /** Subject key encoded as its ordinary, non-certificate SSH key blob. */
  readonly subjectPublicKey: Uint8Array;
  /** CA key encoded as its ordinary, non-certificate SSH key blob. */
  readonly signatureKey: Uint8Array;
}

/** Stable OpenSSH parsing, policy, and verification error codes. */
export type CertificateErrorCode =
  | "INVALID_FORMAT"
  | "LIMIT_EXCEEDED"
  | "UNSUPPORTED_ALGORITHM"
  | "INVALID_POLICY"
  | "POLICY_REJECTED"
  | "INVALID_SIGNATURE";

/** Stable, non-sensitive parse, policy, and verification failure. */
export class OpenSshCertificateError extends X509Error {
  /** Stable failure code. */
  override readonly code: CertificateErrorCode;
  /**
   * Creates an OpenSSH certificate error.
   *
   * @param code Stable failure code.
   * @param message Description of the failure.
   * @example
   * ```ts
   * import { OpenSshCertificateError } from "@neotales/x509";
   * const error = new OpenSshCertificateError("INVALID_FORMAT", "Invalid certificate");
   * ```
   */
  constructor(code: CertificateErrorCode, message: string) {
    super(code, message);
    this.name = "OpenSshCertificateError";
    this.code = code;
  }
}

/** Caller-supplied identity, time, and critical-option verification policy. */
export interface OpenSshVerificationPolicy {
  /** Required certificate type. */
  readonly type: OpenSshCertificateType;
  /** Required principal, which must occur in the certificate. */
  readonly principal: string;
  /** Unix epoch seconds. */
  readonly now: bigint;
  /** Explicitly recognized critical option names. Empty by default. */
  readonly allowedCriticalOptions?: readonly string[];
}

const MAX_CERTIFICATE_BYTES = 1_048_576;
const MAX_FIELD_BYTES = 262_144;
const MAX_ENTRIES = 1024;

function invalid(message: string): never {
  throw new OpenSshCertificateError("INVALID_FORMAT", message);
}

class Reader {
  offset = 0;
  readonly data: Uint8Array;
  readonly end: number;
  constructor(data: Uint8Array, end = data.length) {
    this.data = data;
    this.end = end;
  }
  take(length: number): Uint8Array {
    if (
      !Number.isSafeInteger(length) || length < 0 ||
      this.offset + length > this.end
    ) {
      invalid("Truncated OpenSSH certificate");
    }
    const result = this.data.subarray(this.offset, this.offset + length);
    this.offset += length;
    return result;
  }
  u32(): number {
    const b = this.take(4);
    return new DataView(b.buffer, b.byteOffset, 4).getUint32(0, false);
  }
  u64(): bigint {
    const b = this.take(8);
    return new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, false);
  }
  string(): Uint8Array {
    const length = this.u32();
    if (length > MAX_FIELD_BYTES) {
      throw new OpenSshCertificateError(
        "LIMIT_EXCEEDED",
        "OpenSSH field exceeds size limit",
      );
    }
    return this.take(length);
  }
  text(): string {
    try {
      return utf8Decode(this.string(), true);
    } catch {
      invalid("Invalid UTF-8 in OpenSSH certificate");
    }
  }
  done(): boolean {
    return this.offset === this.end;
  }
}

function blob(...fields: Uint8Array[]): Uint8Array {
  const length = fields.reduce((sum, field) => sum + 4 + field.length, 0);
  const output = new Uint8Array(length);
  const view = new DataView(output.buffer);
  let offset = 0;
  for (const field of fields) {
    view.setUint32(offset, field.length, false);
    offset += 4;
    output.set(field, offset);
    offset += field.length;
  }
  return output;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(
    parts.reduce((sum, part) => sum + part.length, 0),
  );
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function same(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

function parseList(data: Uint8Array): string[] {
  const reader = new Reader(data);
  const result: string[] = [];
  while (!reader.done()) {
    if (result.length === MAX_ENTRIES) {
      throw new OpenSshCertificateError(
        "LIMIT_EXCEEDED",
        "Too many certificate entries",
      );
    }
    result.push(reader.text());
  }
  return result;
}

function parseOptions(data: Uint8Array): string[] {
  const reader = new Reader(data);
  const names: string[] = [];
  let previous = "";
  while (!reader.done()) {
    if (names.length === MAX_ENTRIES) {
      throw new OpenSshCertificateError(
        "LIMIT_EXCEEDED",
        "Too many certificate options",
      );
    }
    const name = reader.text();
    reader.string(); // Preserve the opaque value in the signed bytes; caller policy is fail-closed.
    if (!name || name <= previous) {
      invalid("Certificate options must be unique and sorted");
    }
    names.push(name);
    previous = name;
  }
  return names;
}

function parseKeyBlob(data: Uint8Array): string {
  const reader = new Reader(data);
  const algorithm = reader.text();
  if (algorithm.endsWith("-cert-v01@openssh.com")) {
    invalid("CA key must not be a certificate");
  }
  if (algorithm === "ssh-ed25519") {
    if (reader.string().length !== 32) {
      invalid("Invalid Ed25519 public key length");
    }
  } else if (algorithm === "ssh-rsa") {
    reader.string(); // exponent mpint
    reader.string(); // modulus mpint
  } else if (algorithm === "ecdsa-sha2-nistp256") {
    if (reader.text() !== "nistp256" || reader.string().length !== 65) {
      invalid("Invalid P-256 key");
    }
  } else if (algorithm === "ecdsa-sha2-nistp384") {
    if (reader.text() !== "nistp384" || reader.string().length !== 97) {
      invalid("Invalid P-384 key");
    }
  } else if (algorithm === "ecdsa-sha2-nistp521") {
    if (reader.text() !== "nistp521" || reader.string().length !== 133) {
      invalid("Invalid P-521 key");
    }
  } else if (
    ["ssh-mldsa-44", "ssh-mldsa-65", "ssh-mldsa-87"].includes(algorithm)
  ) {
    const expected = algorithm === "ssh-mldsa-44"
      ? 1312
      : algorithm === "ssh-mldsa-65"
      ? 1952
      : 2592;
    if (reader.string().length !== expected) {
      invalid("Invalid ML-DSA key length");
    }
  } else if (algorithm === "ssh-mldsa44-ed25519") {
    if (reader.string().length !== 1344) {
      invalid("Invalid ML-DSA-44/Ed25519 key length");
    }
  } else if (algorithm === "ssh-mldsa87-p384") {
    const packed = new Reader(reader.string());
    if (
      packed.take(2592).length !== 2592 || packed.string().length !== 97 ||
      !packed.done()
    ) {
      invalid("Invalid ML-DSA-87/P-384 key");
    }
  } else {
    throw new OpenSshCertificateError(
      "UNSUPPORTED_ALGORITHM",
      `Unsupported key algorithm: ${algorithm}`,
    );
  }
  if (!reader.done()) invalid("Trailing bytes in public key");
  return algorithm;
}

const verificationData = new WeakMap<OpenSshCertificate, {
  signed: Uint8Array;
  signature: Uint8Array;
  signatureAlgorithm: string;
  caAlgorithm: string;
}>();

/**
 * Parses a binary SSH certificate public-key blob with strict field bounds.
 * No trust or signature claim is made by this function.
 *
 * @param input Binary OpenSSH certificate blob, at most 1 MiB.
 * @returns Parsed certificate with private verification data retained.
 * @throws {OpenSshCertificateError} With `INVALID_FORMAT`, `LIMIT_EXCEEDED`, or
 * `UNSUPPORTED_ALGORITHM` for malformed, oversized, or unsupported input.
 * @example
 * ```ts
 * import { parseOpenSshCertificate } from "@neotales/x509";
 * const parse = (blob: Uint8Array) => parseOpenSshCertificate(blob);
 * ```
 */
export function parseOpenSshCertificate(input: Uint8Array): OpenSshCertificate {
  if (!(input instanceof Uint8Array)) invalid("Certificate must be bytes");
  if (input.length > MAX_CERTIFICATE_BYTES) {
    throw new OpenSshCertificateError(
      "LIMIT_EXCEEDED",
      "Certificate exceeds size limit",
    );
  }
  input = input.slice();
  const r = new Reader(input);
  const algorithm = r.text();
  const baseAlgorithm = certificateBaseAlgorithm(algorithm);
  if (!baseAlgorithm) {
    throw new OpenSshCertificateError(
      "UNSUPPORTED_ALGORITHM",
      `Unsupported certificate algorithm: ${algorithm}`,
    );
  }
  r.string(); // nonce
  const subjectStart = r.offset;
  if (baseAlgorithm === "ssh-ed25519") {
    if (r.string().length !== 32) invalid("Invalid Ed25519 subject key");
  } else if (baseAlgorithm === "ssh-rsa") {
    r.string();
    r.string();
  } else if (baseAlgorithm === "ecdsa-sha2-nistp256") {
    if (r.text() !== "nistp256" || r.string().length !== 65) {
      invalid("Invalid P-256 subject key");
    }
  } else if (baseAlgorithm === "ecdsa-sha2-nistp384") {
    if (r.text() !== "nistp384" || r.string().length !== 97) {
      invalid("Invalid P-384 subject key");
    }
  } else if (baseAlgorithm === "ecdsa-sha2-nistp521") {
    if (r.text() !== "nistp521" || r.string().length !== 133) {
      invalid("Invalid P-521 subject key");
    }
  } else if (baseAlgorithm === "ssh-mldsa44-ed25519") {
    if (r.string().length !== 1344) invalid("Invalid composite subject key");
  } else if (baseAlgorithm === "ssh-mldsa87-p384") {
    const packed = new Reader(r.string());
    packed.take(2592);
    if (packed.string().length !== 97 || !packed.done()) {
      invalid("Invalid composite subject key");
    }
  } else {
    const expected = baseAlgorithm === "ssh-mldsa-44"
      ? 1312
      : baseAlgorithm === "ssh-mldsa-65"
      ? 1952
      : 2592;
    if (r.string().length !== expected) invalid("Invalid ML-DSA subject key");
  }
  const subjectKey = concat(
    blob(utf8Encode(baseAlgorithm)),
    input.subarray(subjectStart, r.offset),
  );
  const serial = r.u64();
  const typeValue = r.u32();
  if (typeValue !== 1 && typeValue !== 2) {
    invalid("Certificate type must be user or host");
  }
  const keyId = r.text();
  const principals = parseList(r.string());
  const validAfter = r.u64();
  const validBefore = r.u64();
  if (validBefore <= validAfter) {
    invalid("Certificate validity interval is empty");
  }
  const criticalOptions = parseOptions(r.string());
  const extensions = parseOptions(r.string());
  if (r.string().length !== 0) {
    invalid("Reserved certificate field is not empty");
  }
  const signatureKey = r.string();
  const signedEnd = r.offset;
  const caAlgorithm = parseKeyBlob(signatureKey);
  const signatureBlob = new Reader(r.string());
  const signatureAlgorithm = signatureBlob.text();
  const signature = signatureBlob.string();
  if (!signatureBlob.done() || !r.done()) {
    invalid("Trailing or malformed signature data");
  }
  const output: OpenSshCertificate = Object.freeze({
    algorithm,
    serial,
    type: typeValue === 1 ? "user" : "host",
    keyId,
    principals: Object.freeze(principals),
    validAfter,
    validBefore,
    criticalOptions: Object.freeze(criticalOptions),
    extensions: Object.freeze(extensions),
    signatureAlgorithm,
    subjectPublicKey: subjectKey,
    signatureKey,
  });
  verificationData.set(output, {
    signed: input.slice(0, signedEnd),
    signature,
    signatureAlgorithm,
    caAlgorithm,
  });
  return output;
}

function certificateBaseAlgorithm(name: string): string | undefined {
  const known: Record<string, string> = {
    "ssh-ed25519-cert-v01@openssh.com": "ssh-ed25519",
    "ssh-rsa-cert-v01@openssh.com": "ssh-rsa",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com": "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com": "ecdsa-sha2-nistp521",
    "ssh-mldsa-44-cert-v01@golang.org": "ssh-mldsa-44",
    "ssh-mldsa-65-cert-v01@golang.org": "ssh-mldsa-65",
    "ssh-mldsa-87-cert-v01@golang.org": "ssh-mldsa-87",
    "ssh-mldsa44-ed25519-cert": "ssh-mldsa44-ed25519",
    "ssh-mldsa87-p384-cert": "ssh-mldsa87-p384",
  };
  return known[name];
}

/**
 * Validate a canonical positive SSH mpint and return it unchanged.
 * Rejects negative encodings (leading byte >= 0x80) and non-canonical
 * zero-padding (a leading 0x00 not required by the next byte's top bit,
 * or a padded zero). Empty input is the canonical zero.
 */
function mpintBytes(value: Uint8Array): Uint8Array {
  if (value.length === 0) return value;
  if (value[0] & 0x80) invalid("Negative SSH mpint is not supported");
  if (value[0] === 0 && (value.length === 1 || !(value[1] & 0x80))) {
    invalid("Non-canonical SSH mpint encoding");
  }
  return value;
}

/** Strip the single canonical leading zero of a padded positive mpint, if present. */
function unpaddedMpint(value: Uint8Array): Uint8Array {
  const canonical = mpintBytes(value);
  return canonical[0] === 0 ? canonical.subarray(1) : canonical;
}

/**
 * Convert a canonical mpint scalar to exactly `scalarLength` big-endian bytes,
 * asserting that an over-length encoding has exactly one leading zero byte.
 */
function scalarBytes(value: Uint8Array, scalarLength: number): Uint8Array {
  const canonical = mpintBytes(value);
  let magnitude = canonical;
  if (canonical.length === scalarLength + 1) {
    if (canonical[0] !== 0) invalid("Invalid ECDSA signature scalar length");
    magnitude = canonical.subarray(1);
  } else if (canonical.length > scalarLength) {
    invalid("Invalid ECDSA signature scalar length");
  }
  const output = new Uint8Array(scalarLength);
  output.set(magnitude, scalarLength - magnitude.length);
  return output;
}

function sshSignatureToRaw(
  signatureBlob: Uint8Array,
  scalarLength: number,
): Uint8Array {
  const r = new Reader(signatureBlob);
  const first = r.string();
  const second = r.string();
  if (!r.done()) invalid("Invalid ECDSA signature");
  const output = new Uint8Array(scalarLength * 2);
  output.set(scalarBytes(first, scalarLength));
  output.set(scalarBytes(second, scalarLength), scalarLength);
  return output;
}

function rsaSignatureAlgorithm(name: string): "SHA-256" | "SHA-512" {
  if (name === "rsa-sha2-256") return "SHA-256";
  if (name === "rsa-sha2-512") return "SHA-512";
  throw new OpenSshCertificateError(
    "UNSUPPORTED_ALGORITHM",
    `Unsupported RSA signature: ${name}`,
  );
}

/**
 * Verifies signature and caller-supplied type/principal/time policy using the
 * explicitly supplied normal SSH CA public-key blob. `now` is Unix seconds.
 * Critical options are denied unless their names occur in the explicit allowlist.
 */
async function verifyOpenSshCertificateInternal(
  certificate: OpenSshCertificate,
  caPublicKey: Uint8Array,
  policy: OpenSshVerificationPolicy,
): Promise<void> {
  const data = verificationData.get(certificate);
  if (!data) invalid("Certificate was not produced by this parser");
  if (
    !(caPublicKey instanceof Uint8Array) ||
    !same(caPublicKey, certificate.signatureKey)
  ) {
    throw new OpenSshCertificateError(
      "POLICY_REJECTED",
      "Supplied CA key does not match certificate CA key",
    );
  }
  if (
    policy.type !== certificate.type ||
    !certificate.principals.includes(policy.principal)
  ) {
    throw new OpenSshCertificateError(
      "POLICY_REJECTED",
      "Certificate type or principal does not match policy",
    );
  }
  if (policy.now < 0n) {
    throw new OpenSshCertificateError(
      "INVALID_POLICY",
      "Certificate policy time must not be negative",
    );
  }
  if (policy.now < certificate.validAfter) {
    throw new OpenSshCertificateError(
      "POLICY_REJECTED",
      "Certificate is not yet valid",
    );
  }
  if (policy.now >= certificate.validBefore) {
    throw new OpenSshCertificateError(
      "POLICY_REJECTED",
      "Certificate has expired",
    );
  }
  const allowed = new Set(policy.allowedCriticalOptions ?? []);
  if (certificate.criticalOptions.some((name) => !allowed.has(name))) {
    throw new OpenSshCertificateError(
      "POLICY_REJECTED",
      "Certificate has an unrecognized critical option",
    );
  }

  const key = new Reader(caPublicKey);
  const algorithm = key.text();
  let cryptoKey: CryptoKey;
  let importAlgorithm:
    | AlgorithmIdentifier
    | RsaHashedImportParams
    | EcKeyImportParams;
  let verifyAlgorithm: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
  let signature = data.signature;
  const pureMldsa = algorithm === "ssh-mldsa-44" ||
    algorithm === "ssh-mldsa-65" ||
    algorithm === "ssh-mldsa-87";
  if (pureMldsa) {
    if (data.signatureAlgorithm !== algorithm) {
      throw new OpenSshCertificateError(
        "UNSUPPORTED_ALGORITHM",
        "ML-DSA signature algorithm does not match CA",
      );
    }
    const publicKey = key.string();
    if (!key.done()) invalid("Trailing bytes in ML-DSA CA key");
    const verifier = algorithm === "ssh-mldsa-44"
      ? ml_dsa44
      : algorithm === "ssh-mldsa-65"
      ? ml_dsa65
      : ml_dsa87;
    let valid: boolean;
    try {
      valid = verifier.verify(signature, data.signed, publicKey);
    } catch {
      valid = false;
    }
    if (!valid) {
      throw new OpenSshCertificateError(
        "INVALID_SIGNATURE",
        "ML-DSA certificate signature is invalid",
      );
    }
    return;
  } else if (
    algorithm === "ssh-mldsa44-ed25519" && data.signatureAlgorithm === algorithm
  ) {
    const packed = key.string();
    if (packed.length !== 1344 || !key.done() || signature.length !== 2484) {
      invalid("Invalid ML-DSA-44/Ed25519 key or signature");
    }
    const mlKey = packed.subarray(0, 1312);
    const edKey = packed.subarray(1312);
    const representative = await compositeRepresentative(
      "COMPSIG-MLDSA44-Ed25519-SHA512",
      data.signed,
    );
    const mlValid = ml_dsa44.verify(
      signature.subarray(0, 2420),
      representative,
      mlKey,
      { context: asciiBytes("COMPSIG-MLDSA44-Ed25519-SHA512") },
    );
    const edCryptoKey = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(edKey).buffer,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const edValid = await crypto.subtle.verify(
      { name: "Ed25519" },
      edCryptoKey,
      new Uint8Array(signature.subarray(2420)).buffer,
      new Uint8Array(representative).buffer,
    );
    if (!mlValid || !edValid) {
      throw new OpenSshCertificateError(
        "INVALID_SIGNATURE",
        "Composite certificate signature is invalid",
      );
    }
    return;
  } else if (
    algorithm === "ssh-mldsa87-p384" && data.signatureAlgorithm === algorithm
  ) {
    const packed = new Reader(key.string());
    if (!key.done()) invalid("Trailing bytes in composite CA key");
    const mlKey = packed.take(2592);
    const point = packed.string();
    if (
      !packed.done() || point.length !== 97 || point[0] !== 4 ||
      signature.length <= 4627
    ) {
      invalid("Invalid ML-DSA-87/P-384 key or signature");
    }
    const representative = await compositeRepresentative(
      "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
      data.signed,
    );
    const mlValid = ml_dsa87.verify(
      signature.subarray(0, 4627),
      representative,
      mlKey,
      {
        context: asciiBytes("COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
      },
    );
    const scalars = new Reader(signature.subarray(4627));
    const rScalar = scalars.string();
    const sScalar = scalars.string();
    if (!scalars.done()) invalid("Invalid P-384 signature scalars");
    const raw = new Uint8Array(96);
    raw.set(scalarBytes(rScalar, 48));
    raw.set(scalarBytes(sScalar, 48), 48);
    const p384Key = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(point).buffer,
      { name: "ECDSA", namedCurve: "P-384" },
      false,
      ["verify"],
    );
    const ecValid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-384" },
      p384Key,
      new Uint8Array(raw).buffer,
      new Uint8Array(representative).buffer,
    );
    if (!mlValid || !ecValid) {
      throw new OpenSshCertificateError(
        "INVALID_SIGNATURE",
        "Composite certificate signature is invalid",
      );
    }
    return;
  } else if (
    algorithm === "ssh-ed25519" && data.signatureAlgorithm === "ssh-ed25519"
  ) {
    const raw = key.string();
    if (raw.length !== 32) invalid("Invalid Ed25519 CA key");
    importAlgorithm = { name: "Ed25519" };
    verifyAlgorithm = { name: "Ed25519" };
    cryptoKey = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(raw).buffer,
      importAlgorithm,
      false,
      ["verify"],
    );
  } else if (algorithm === "ssh-rsa" && data.caAlgorithm === "ssh-rsa") {
    const exponent = key.string();
    const modulus = key.string();
    {
      const magnitude = unpaddedMpint(modulus);
      // Require at least a 2048-bit modulus: 256 bytes with the top bit set.
      if (
        magnitude.length < 256 ||
        (magnitude.length === 256 && !(magnitude[0] & 0x80))
      ) {
        throw new OpenSshCertificateError(
          "INVALID_FORMAT",
          "RSA CA modulus is below the 2048-bit minimum",
        );
      }
      unpaddedMpint(exponent);
    }
    if (
      data.signatureAlgorithm !== "rsa-sha2-256" &&
      data.signatureAlgorithm !== "rsa-sha2-512"
    ) {
      throw new OpenSshCertificateError(
        "UNSUPPORTED_ALGORITHM",
        "RSA certificate signature algorithm is unsupported",
      );
    }
    const hash = rsaSignatureAlgorithm(data.signatureAlgorithm);
    importAlgorithm = { name: "RSASSA-PKCS1-v1_5", hash };
    verifyAlgorithm = { name: "RSASSA-PKCS1-v1_5" };
    cryptoKey = await crypto.subtle.importKey(
      "jwk",
      {
        kty: "RSA",
        n: base64Url(modulus),
        e: base64Url(exponent),
        ext: true,
        key_ops: ["verify"],
      },
      importAlgorithm,
      false,
      ["verify"],
    );
  } else if (
    (algorithm === "ecdsa-sha2-nistp256" ||
      algorithm === "ecdsa-sha2-nistp384" ||
      algorithm === "ecdsa-sha2-nistp521") &&
    data.signatureAlgorithm === algorithm
  ) {
    const curve = algorithm === "ecdsa-sha2-nistp256"
      ? {
        sshName: "nistp256",
        webName: "P-256",
        hash: "SHA-256",
        scalarLength: 32,
      }
      : algorithm === "ecdsa-sha2-nistp384"
      ? {
        sshName: "nistp384",
        webName: "P-384",
        hash: "SHA-384",
        scalarLength: 48,
      }
      : {
        sshName: "nistp521",
        webName: "P-521",
        hash: "SHA-512",
        scalarLength: 66,
      };
    if (key.text() !== curve.sshName) {
      invalid("ECDSA CA curve does not match its algorithm");
    }
    const point = key.string();
    if (point.length !== 1 + curve.scalarLength * 2 || point[0] !== 4) {
      invalid("Invalid ECDSA CA point");
    }
    importAlgorithm = { name: "ECDSA", namedCurve: curve.webName };
    verifyAlgorithm = { name: "ECDSA", hash: curve.hash };
    signature = sshSignatureToRaw(data.signature, curve.scalarLength);
    cryptoKey = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(point).buffer,
      importAlgorithm,
      false,
      ["verify"],
    );
  } else {
    throw new OpenSshCertificateError(
      "UNSUPPORTED_ALGORITHM",
      "CA and certificate signature algorithms do not match",
    );
  }
  if (!key.done()) invalid("Trailing bytes in supplied CA key");
  let valid = false;
  try {
    valid = await crypto.subtle.verify(
      verifyAlgorithm,
      cryptoKey,
      new Uint8Array(signature).buffer,
      new Uint8Array(data.signed).buffer,
    );
  } catch {
    throw new OpenSshCertificateError(
      "UNSUPPORTED_ALGORITHM",
      "Runtime does not support this signature algorithm",
    );
  }
  if (!valid) {
    throw new OpenSshCertificateError(
      "INVALID_SIGNATURE",
      "OpenSSH certificate signature is invalid",
    );
  }
}

/**
 * Verifies an OpenSSH certificate, wrapping raw Web Crypto / ML-DSA backend
 * failures (importKey, verify) into `OpenSshCertificateError` so callers
 * never see bare `DOMException`s from this API.
 *
 * @param certificate Certificate returned by `parseOpenSshCertificate`.
 * @param caPublicKey Trusted ordinary SSH CA public-key blob.
 * @param policy Required type, principal, Unix time, and allowed critical options.
 * @returns Resolves without a value on successful verification.
 * @throws {OpenSshCertificateError} With `INVALID_FORMAT`, `LIMIT_EXCEEDED`,
 * `INVALID_POLICY`, `POLICY_REJECTED`, `UNSUPPORTED_ALGORITHM`, or
 * `INVALID_SIGNATURE` for malformed data, rejected policy, unsupported algorithms,
 * or failed signature verification. Unknown critical options are policy rejections.
 * @example
 * ```ts
 * import { parseOpenSshCertificate, verifyOpenSshCertificate } from "@neotales/x509";
 * const verify = (blob: Uint8Array, ca: Uint8Array) =>
 *   verifyOpenSshCertificate(parseOpenSshCertificate(blob), ca, { type: "user", principal: "alice", now: 1700000000n });
 * ```
 */
export async function verifyOpenSshCertificate(
  certificate: OpenSshCertificate,
  caPublicKey: Uint8Array,
  policy: OpenSshVerificationPolicy,
): Promise<void> {
  try {
    await verifyOpenSshCertificateInternal(certificate, caPublicKey, policy);
  } catch (error) {
    if (error instanceof OpenSshCertificateError) throw error;
    // Backend failures from `crypto.subtle.importKey`/`verify` (e.g. a
    // runtime without Ed25519 or P-384 support) are capability failures,
    // not malformed certificates: report them as UNSUPPORTED_ALGORITHM so
    // callers can distinguish "format invalid" from "backend unsupported".
    const name = error instanceof Error ? error.name : "";
    const message = error instanceof Error ? error.message : "";
    if (
      name === "NotSupportedError" || /not supported|unsupported/i.test(message)
    ) {
      throw new OpenSshCertificateError(
        "UNSUPPORTED_ALGORITHM",
        "Runtime does not support this signature algorithm",
      );
    }
    throw new OpenSshCertificateError(
      "INVALID_FORMAT",
      "OpenSSH certificate verification failed",
    );
  }
}

async function compositeRepresentative(
  label: string,
  message: Uint8Array,
): Promise<Uint8Array> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-512", new Uint8Array(message).buffer),
  );
  return concat(
    asciiBytes("CompositeAlgorithmSignatures2025"),
    utf8Encode(label),
    new Uint8Array([0]),
    digest,
  );
}

function base64Url(bytes: Uint8Array): string {
  let first = 0;
  while (first < bytes.length - 1 && bytes[first] === 0) first++;
  return base64UrlEncode(bytes.subarray(first));
}
