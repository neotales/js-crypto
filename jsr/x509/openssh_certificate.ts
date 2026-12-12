/**
 * Bounded parser and verifier for public OpenSSH user/host certificates.
 *
 * Verification is deliberately against a caller-supplied CA key: parsing
 * alone does not establish trust. Unknown critical options are rejected.
 */
export type OpenSshCertificateType = "user" | "host";

export interface OpenSshCertificate {
  readonly algorithm: string;
  readonly serial: bigint;
  readonly type: OpenSshCertificateType;
  readonly keyId: string;
  readonly principals: readonly string[];
  readonly validAfter: bigint;
  readonly validBefore: bigint;
  readonly criticalOptions: readonly string[];
  readonly extensions: readonly string[];
  readonly signatureAlgorithm: string;
  /** Subject key encoded as its ordinary, non-certificate SSH key blob. */
  readonly subjectPublicKey: Uint8Array;
  /** CA key encoded as its ordinary, non-certificate SSH key blob. */
  readonly signatureKey: Uint8Array;
}

export type CertificateErrorCode =
  | "INVALID_FORMAT"
  | "LIMIT_EXCEEDED"
  | "UNSUPPORTED_ALGORITHM"
  | "INVALID_POLICY"
  | "POLICY_REJECTED"
  | "INVALID_SIGNATURE";

/** Stable, non-sensitive parse, policy, and verification failure. */
export class OpenSshCertificateError extends Error {
  constructor(readonly code: CertificateErrorCode, message: string) {
    super(message);
    this.name = "OpenSshCertificateError";
  }
}

export interface OpenSshVerificationPolicy {
  readonly type: OpenSshCertificateType;
  readonly principal: string;
  /** Unix epoch seconds. */
  readonly now: bigint;
  /** Explicitly recognized critical option names. Empty by default. */
  readonly allowedCriticalOptions?: readonly string[];
}

const MAX_CERTIFICATE_BYTES = 1_048_576;
const MAX_FIELD_BYTES = 262_144;
const MAX_ENTRIES = 1024;
const decoder = new TextDecoder("utf-8", { fatal: true });

function invalid(message: string): never {
  throw new OpenSshCertificateError("INVALID_FORMAT", message);
}

class Reader {
  offset = 0;
  constructor(readonly data: Uint8Array, readonly end = data.length) {}
  take(length: number): Uint8Array {
    if (!Number.isSafeInteger(length) || length < 0 || this.offset + length > this.end) {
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
      throw new OpenSshCertificateError("LIMIT_EXCEEDED", "OpenSSH field exceeds size limit");
    }
    return this.take(length);
  }
  text(): string {
    try {
      return decoder.decode(this.string());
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
  const output = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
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
      throw new OpenSshCertificateError("LIMIT_EXCEEDED", "Too many certificate entries");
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
      throw new OpenSshCertificateError("LIMIT_EXCEEDED", "Too many certificate options");
    }
    const name = reader.text();
    reader.string(); // Preserve the opaque value in the signed bytes; caller policy is fail-closed.
    if (!name || name <= previous) invalid("Certificate options must be unique and sorted");
    names.push(name);
    previous = name;
  }
  return names;
}

function parseKeyBlob(data: Uint8Array): string {
  const reader = new Reader(data);
  const algorithm = reader.text();
  if (algorithm.endsWith("-cert-v01@openssh.com")) invalid("CA key must not be a certificate");
  if (algorithm === "ssh-ed25519") {
    if (reader.string().length !== 32) invalid("Invalid Ed25519 public key length");
  } else if (algorithm === "ssh-rsa") {
    reader.string(); // exponent mpint
    reader.string(); // modulus mpint
  } else if (algorithm === "ecdsa-sha2-nistp256") {
    if (reader.text() !== "nistp256" || reader.string().length !== 65) invalid("Invalid P-256 key");
  } else {
    throw new OpenSshCertificateError("UNSUPPORTED_ALGORITHM", `Unsupported key algorithm: ${algorithm}`);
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
 */
export function parseOpenSshCertificate(input: Uint8Array): OpenSshCertificate {
  if (!(input instanceof Uint8Array)) invalid("Certificate must be bytes");
  if (input.length > MAX_CERTIFICATE_BYTES) {
    throw new OpenSshCertificateError("LIMIT_EXCEEDED", "Certificate exceeds size limit");
  }
  input = input.slice();
  const r = new Reader(input);
  const algorithm = r.text();
  if (!algorithm.endsWith("-cert-v01@openssh.com")) {
    throw new OpenSshCertificateError("UNSUPPORTED_ALGORITHM", `Unsupported certificate algorithm: ${algorithm}`);
  }
  const baseAlgorithm = algorithm.slice(0, -"-cert-v01@openssh.com".length);
  if (!["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256"].includes(baseAlgorithm)) {
    throw new OpenSshCertificateError("UNSUPPORTED_ALGORITHM", `Unsupported certificate algorithm: ${algorithm}`);
  }
  r.string(); // nonce
  const subjectStart = r.offset;
  if (baseAlgorithm === "ssh-ed25519") {
    if (r.string().length !== 32) invalid("Invalid Ed25519 subject key");
  } else if (baseAlgorithm === "ssh-rsa") {
    r.string();
    r.string();
  } else {
    if (r.text() !== "nistp256" || r.string().length !== 65) invalid("Invalid P-256 subject key");
  }
  const subjectKey = concat(blob(new TextEncoder().encode(baseAlgorithm)), input.subarray(subjectStart, r.offset));
  const serial = r.u64();
  const typeValue = r.u32();
  if (typeValue !== 1 && typeValue !== 2) invalid("Certificate type must be user or host");
  const keyId = r.text();
  const principals = parseList(r.string());
  const validAfter = r.u64();
  const validBefore = r.u64();
  if (validBefore <= validAfter) invalid("Certificate validity interval is empty");
  const criticalOptions = parseOptions(r.string());
  const extensions = parseOptions(r.string());
  if (r.string().length !== 0) invalid("Reserved certificate field is not empty");
  const signatureKey = r.string();
  const signedEnd = r.offset;
  const caAlgorithm = parseKeyBlob(signatureKey);
  const signatureBlob = new Reader(r.string());
  const signatureAlgorithm = signatureBlob.text();
  const signature = signatureBlob.string();
  if (!signatureBlob.done() || !r.done()) invalid("Trailing or malformed signature data");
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

function mpintBytes(value: Uint8Array): Uint8Array {
  if (value.length === 0 || (value[0] & 0x80) === 0) return value;
  const padded = new Uint8Array(value.length + 1);
  padded.set(value, 1);
  return padded;
}

function sshSignatureToRaw(signatureBlob: Uint8Array): Uint8Array {
  const r = new Reader(signatureBlob);
  const first = mpintBytes(r.string());
  const second = mpintBytes(r.string());
  if (!r.done() || first.length > 33 || second.length > 33) invalid("Invalid P-256 signature");
  const output = new Uint8Array(64);
  output.set(first.subarray(Math.max(0, first.length - 32)), 32 - Math.min(32, first.length));
  output.set(second.subarray(Math.max(0, second.length - 32)), 64 - Math.min(32, second.length));
  return output;
}

function rsaSignatureAlgorithm(name: string): "SHA-256" | "SHA-512" {
  if (name === "rsa-sha2-256") return "SHA-256";
  if (name === "rsa-sha2-512") return "SHA-512";
  throw new OpenSshCertificateError("UNSUPPORTED_ALGORITHM", `Unsupported RSA signature: ${name}`);
}

/**
 * Verifies signature and caller-supplied type/principal/time policy using the
 * explicitly supplied normal SSH CA public-key blob. `now` is Unix seconds.
 * Critical options are denied unless their names occur in the explicit allowlist.
 */
export async function verifyOpenSshCertificate(
  certificate: OpenSshCertificate,
  caPublicKey: Uint8Array,
  policy: OpenSshVerificationPolicy,
): Promise<void> {
  const data = verificationData.get(certificate);
  if (!data) invalid("Certificate was not produced by this parser");
  if (!(caPublicKey instanceof Uint8Array) || !same(caPublicKey, certificate.signatureKey)) {
    throw new OpenSshCertificateError("POLICY_REJECTED", "Supplied CA key does not match certificate CA key");
  }
  if (policy.type !== certificate.type || !certificate.principals.includes(policy.principal)) {
    throw new OpenSshCertificateError("POLICY_REJECTED", "Certificate type or principal does not match policy");
  }
  if (policy.now < certificate.validAfter) {
    throw new OpenSshCertificateError("POLICY_REJECTED", "Certificate is not yet valid");
  }
  if (policy.now >= certificate.validBefore) {
    throw new OpenSshCertificateError("POLICY_REJECTED", "Certificate has expired");
  }
  const allowed = new Set(policy.allowedCriticalOptions ?? []);
  if (certificate.criticalOptions.some((name) => !allowed.has(name))) {
    throw new OpenSshCertificateError("POLICY_REJECTED", "Certificate has an unrecognized critical option");
  }

  const key = new Reader(caPublicKey);
  const algorithm = key.text();
  let cryptoKey: CryptoKey;
  let importAlgorithm: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams;
  let verifyAlgorithm: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
  let signature = data.signature;
  if (algorithm === "ssh-ed25519" && data.signatureAlgorithm === "ssh-ed25519") {
    const raw = key.string();
    if (raw.length !== 32) invalid("Invalid Ed25519 CA key");
    importAlgorithm = { name: "Ed25519" };
    verifyAlgorithm = { name: "Ed25519" };
    cryptoKey = await crypto.subtle.importKey("raw", new Uint8Array(raw).buffer, importAlgorithm, false, ["verify"]);
  } else if (algorithm === "ssh-rsa" && data.caAlgorithm === "ssh-rsa") {
    const exponent = key.string();
    const modulus = key.string();
    if (data.signatureAlgorithm !== "rsa-sha2-256" && data.signatureAlgorithm !== "rsa-sha2-512") {
      throw new OpenSshCertificateError("UNSUPPORTED_ALGORITHM", "RSA certificate signature algorithm is unsupported");
    }
    const hash = rsaSignatureAlgorithm(data.signatureAlgorithm);
    importAlgorithm = { name: "RSASSA-PKCS1-v1_5", hash };
    verifyAlgorithm = { name: "RSASSA-PKCS1-v1_5" };
    cryptoKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: base64Url(modulus), e: base64Url(exponent), ext: true, key_ops: ["verify"] },
      importAlgorithm,
      false,
      ["verify"],
    );
  } else if (algorithm === "ecdsa-sha2-nistp256" && data.signatureAlgorithm === "ecdsa-sha2-nistp256") {
    if (key.text() !== "nistp256") invalid("Invalid P-256 CA curve");
    const point = key.string();
    if (point.length !== 65 || point[0] !== 4) invalid("Invalid P-256 CA point");
    importAlgorithm = { name: "ECDSA", namedCurve: "P-256" };
    verifyAlgorithm = { name: "ECDSA", hash: "SHA-256" };
    signature = sshSignatureToRaw(data.signature);
    cryptoKey = await crypto.subtle.importKey("raw", new Uint8Array(point).buffer, importAlgorithm, false, ["verify"]);
  } else {
    throw new OpenSshCertificateError("UNSUPPORTED_ALGORITHM", "CA and certificate signature algorithms do not match");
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
    throw new OpenSshCertificateError("UNSUPPORTED_ALGORITHM", "Runtime does not support this signature algorithm");
  }
  if (!valid) throw new OpenSshCertificateError("INVALID_SIGNATURE", "OpenSSH certificate signature is invalid");
}

function base64Url(bytes: Uint8Array): string {
  let first = 0;
  while (first < bytes.length - 1 && bytes[first] === 0) first++;
  let binary = "";
  for (const byte of bytes.subarray(first)) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

