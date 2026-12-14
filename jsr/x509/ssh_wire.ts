import { certificateToDer } from "./mod.ts";
import { X509Error } from "./errors.ts";
import { asciiBytes, utf8Decode } from "./text.ts";

/** SSH public-key algorithm names supported by the X.509 wire converters. */
export type SshX509KeyType =
  | "x509v3-ssh-rsa"
  | "x509v3-ecdsa-sha2-nistp256"
  | "x509v3-ssh-ed25519";

/** RFC 6187 certificate and OCSP collections, retained byte-for-byte. */
export interface Rfc6187PublicKey {
  /** SSH algorithm name matching the first certificate. */
  keyType: SshX509KeyType;
  /** Certificate chain entries as DER bytes, leaf first. */
  certificates: Uint8Array[];
  /** OCSP response bytes, no more numerous than certificates. */
  ocspResponses: Uint8Array[];
}

const MAX_CERT_BYTES = 16 * 1024 * 1024;
const MAX_CHAIN_ENTRIES = 64;
const MAX_WIRE_BYTES = 32 * 1024 * 1024;
const RSA_OID = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC_OID = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256_OID = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const ED25519_OID = [0x2b, 0x65, 0x70];

function fail(message: string): never {
  throw new X509Error("X509_FORMAT", message);
}

function readTlv(
  input: Uint8Array,
  offset: number,
): { tag: number; content: number; end: number } {
  if (offset >= input.length) return fail("Invalid X.509 DER");
  const tag = input[offset];
  let cursor = offset + 1;
  if ((tag & 0x1f) === 0x1f) return fail("Unsupported X.509 DER tag");
  const first = input[cursor++];
  if (first === undefined || first === 0x80) {
    return fail("Invalid X.509 DER length");
  }
  let length = first;
  if (first > 0x80) {
    const count = first & 0x7f;
    if (
      count === 0 || count > 4 || cursor + count > input.length ||
      input[cursor] === 0
    ) {
      return fail("Invalid X.509 DER length");
    }
    length = 0;
    for (let index = 0; index < count; index++) {
      length = length * 256 + input[cursor++];
    }
    if (length < 128) return fail("Non-canonical X.509 DER length");
  }
  const end = cursor + length;
  if (end > input.length) return fail("Truncated X.509 DER");
  return { tag, content: cursor, end };
}

function children(
  input: Uint8Array,
  start: number,
  end: number,
): { tag: number; content: number; end: number }[] {
  const result = [];
  for (let cursor = start; cursor < end;) {
    const item = readTlv(input, cursor);
    result.push(item);
    cursor = item.end;
  }
  return result;
}

function sameBytes(actual: Uint8Array, expected: number[]): boolean {
  return actual.length === expected.length &&
    actual.every((byte, index) => byte === expected[index]);
}

function keyType(certificate: Uint8Array): SshX509KeyType {
  const root = readTlv(certificate, 0);
  if (root.tag !== 0x30 || root.end !== certificate.length) {
    return fail("Invalid X.509 certificate DER");
  }
  const certFields = children(certificate, root.content, root.end);
  if (certFields.length !== 3 || certFields[0].tag !== 0x30) {
    return fail("Invalid X.509 certificate DER");
  }
  const tbsFields = children(
    certificate,
    certFields[0].content,
    certFields[0].end,
  );
  let index = tbsFields[0]?.tag === 0xa0 ? 1 : 0;
  const spki = tbsFields[index + 5];
  if (spki?.tag !== 0x30) return fail("Invalid X.509 SubjectPublicKeyInfo");
  const fields = children(certificate, spki.content, spki.end);
  if (fields.length !== 2 || fields[0].tag !== 0x30) {
    return fail("Invalid X.509 SubjectPublicKeyInfo");
  }
  const algorithm = children(certificate, fields[0].content, fields[0].end);
  if (algorithm[0]?.tag !== 0x06) {
    return fail("Invalid X.509 public-key algorithm");
  }
  const oid = certificate.subarray(algorithm[0].content, algorithm[0].end);
  if (sameBytes(oid, RSA_OID)) {
    if (
      algorithm.length > 2 ||
      (algorithm[1] &&
        (algorithm[1].tag !== 0x05 ||
          algorithm[1].content !== algorithm[1].end))
    ) {
      return fail("Invalid RSA algorithm parameters");
    }
    return "x509v3-ssh-rsa";
  }
  if (sameBytes(oid, EC_OID)) {
    if (
      algorithm.length !== 2 || algorithm[1].tag !== 0x06 ||
      !sameBytes(
        certificate.subarray(algorithm[1].content, algorithm[1].end),
        P256_OID,
      )
    ) {
      return fail("Unsupported X.509 elliptic-curve algorithm");
    }
    return "x509v3-ecdsa-sha2-nistp256";
  }
  if (sameBytes(oid, ED25519_OID)) {
    if (algorithm.length !== 1) {
      return fail("Invalid Ed25519 algorithm parameters");
    }
    return "x509v3-ssh-ed25519";
  }
  return fail("Unsupported X.509 public-key algorithm");
}

function writeU32(out: number[], value: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) {
    fail("SSH field length is out of range");
  }
  out.push(value >>> 24, value >>> 16 & 255, value >>> 8 & 255, value & 255);
}

function writeString(out: number[], value: Uint8Array): void {
  writeU32(out, value.length);
  for (const byte of value) out.push(byte);
}

function readU32(input: Uint8Array, cursor: { value: number }): number {
  if (cursor.value + 4 > input.length) return fail("Truncated SSH uint32");
  const value = new DataView(input.buffer, input.byteOffset + cursor.value, 4)
    .getUint32(0);
  cursor.value += 4;
  return value;
}

function readString(input: Uint8Array, cursor: { value: number }): Uint8Array {
  const length = readU32(input, cursor);
  const end = cursor.value + length;
  if (end > input.length || length > MAX_CERT_BYTES) {
    return fail("Invalid or oversized SSH string");
  }
  const result = input.slice(cursor.value, end);
  cursor.value = end;
  return result;
}

function der(input: Uint8Array | string): Uint8Array {
  const bytes = certificateToDer(input);
  if (bytes.length === 0 || bytes.length > MAX_CERT_BYTES) {
    fail("Certificate length is out of range");
  }
  return bytes;
}

function checkedEntries(
  values: readonly Uint8Array[],
  allowEmpty: boolean,
): Uint8Array[] {
  if (
    values.length > MAX_CHAIN_ENTRIES || (!allowEmpty && values.length === 0)
  ) {
    fail("RFC 6187 collection count is out of range");
  }
  return values.map((value) => {
    if (
      !(value instanceof Uint8Array) || value.length === 0 ||
      value.length > MAX_CERT_BYTES
    ) {
      fail("RFC 6187 entry length is out of range");
    }
    return value.slice();
  });
}

/**
 * Encodes one DER/PEM certificate using the repository's legacy two-SSH-string
 * frame (algorithm name, certificate). This is not RFC 6187's chain/OCSP frame.
 *
 * @param input Certificate in DER or PEM form.
 * @returns Legacy SSH wire frame.
 * @throws {X509Error} With `X509_FORMAT` for invalid, oversized, or unsupported certificate data.
 * @throws {Error} If the underlying certificate parser rejects the input.
 * @example
 * ```ts
 * import { certificateToLegacySshWire } from "@neotales/x509";
 * const encode = (der: Uint8Array) => certificateToLegacySshWire(der);
 * ```
 */
export function certificateToLegacySshWire(
  input: Uint8Array | string,
): Uint8Array {
  const certificate = der(input);
  const type = keyType(certificate);
  const out: number[] = [];
  writeString(out, asciiBytes(type));
  writeString(out, certificate);
  return Uint8Array.from(out);
}

/**
 * Decodes the legacy two-string frame, rejecting trailing bytes and type mismatch.
 *
 * @param input Legacy SSH wire frame.
 * @returns Certificate DER bytes.
 * @throws {X509Error} With `X509_FORMAT` for malformed framing, unsupported keys, or type mismatch.
 * @throws {TypeError} If the algorithm name is not valid UTF-8.
 * @throws {Error} If the underlying certificate parser rejects the input.
 * @example
 * ```ts
 * import { certificateFromLegacySshWire } from "@neotales/x509";
 * const decode = (wire: Uint8Array) => certificateFromLegacySshWire(wire);
 * ```
 */
export function certificateFromLegacySshWire(input: Uint8Array): Uint8Array {
  if (input.length > MAX_WIRE_BYTES) fail("SSH wire value is too large");
  const cursor = { value: 0 };
  const type = utf8Decode(readString(input, cursor), true);
  const certificate = readString(input, cursor);
  der(certificate);
  if (cursor.value !== input.length || type !== keyType(certificate)) {
    fail("Invalid legacy X.509 SSH wire value");
  }
  return certificate;
}

/**
 * Encodes RFC 6187's certificate chain followed by its optional OCSP response list.
 *
 * @param value Key type, certificate chain, and OCSP responses.
 * @returns RFC 6187 SSH wire frame.
 * @throws {X509Error} With `X509_FORMAT` for invalid counts, sizes, DER, or mismatched or unsupported key type.
 * @example
 * ```ts
 * import { certificateChainToRfc6187Wire } from "@neotales/x509";
 * const encode = (leaf: Uint8Array) => certificateChainToRfc6187Wire({ keyType: "x509v3-ssh-ed25519", certificates: [leaf], ocspResponses: [] });
 * ```
 */
export function certificateChainToRfc6187Wire(
  value: Rfc6187PublicKey,
): Uint8Array {
  const certificates = checkedEntries(value.certificates, false);
  const responses = checkedEntries(value.ocspResponses, true);
  if (responses.length > certificates.length) {
    fail("RFC 6187 has more OCSP responses than certificates");
  }
  const totalBytes = certificates.reduce((sum, item) => sum + item.length, 0) +
    responses.reduce((sum, item) => sum + item.length, 0);
  if (totalBytes > MAX_WIRE_BYTES) fail("RFC 6187 wire value is too large");
  const type = keyType(certificates[0]);
  if (value.keyType !== type) {
    fail("RFC 6187 key type does not match the first certificate");
  }
  const out: number[] = [];
  writeString(out, asciiBytes(type));
  writeU32(out, certificates.length);
  for (const certificate of certificates) writeString(out, certificate);
  writeU32(out, responses.length);
  for (const response of responses) writeString(out, response);
  return Uint8Array.from(out);
}

/**
 * Decodes RFC 6187 framing without validating trust, chain links, or OCSP semantics.
 *
 * @param input RFC 6187 SSH wire frame.
 * @returns Key type and retained certificate and response bytes.
 * @throws {X509Error} With `X509_FORMAT` for malformed, oversized, or unsupported wire data.
 * @throws {TypeError} If the algorithm name is not valid UTF-8.
 * @throws {Error} If the underlying certificate parser rejects the first certificate.
 * @example
 * ```ts
 * import { certificateChainFromRfc6187Wire } from "@neotales/x509";
 * const decode = (wire: Uint8Array) => certificateChainFromRfc6187Wire(wire);
 * ```
 */
export function certificateChainFromRfc6187Wire(
  input: Uint8Array,
): Rfc6187PublicKey {
  if (input.length > MAX_WIRE_BYTES) fail("RFC 6187 wire value is too large");
  const cursor = { value: 0 };
  const type = utf8Decode(readString(input, cursor), true) as SshX509KeyType;
  if (
    !["x509v3-ssh-rsa", "x509v3-ecdsa-sha2-nistp256", "x509v3-ssh-ed25519"]
      .includes(type)
  ) {
    fail("Unsupported RFC 6187 key type");
  }
  const count = readU32(input, cursor);
  if (count === 0 || count > MAX_CHAIN_ENTRIES) {
    fail("RFC 6187 certificate count is out of range");
  }
  const certificates = Array.from(
    { length: count },
    () => readString(input, cursor),
  );
  const responseCount = readU32(input, cursor);
  if (
    responseCount > certificates.length || responseCount > MAX_CHAIN_ENTRIES
  ) {
    fail("RFC 6187 OCSP response count is out of range");
  }
  const ocspResponses = Array.from(
    { length: responseCount },
    () => readString(input, cursor),
  );
  der(certificates[0]);
  if (cursor.value !== input.length || keyType(certificates[0]) !== type) {
    fail("Invalid RFC 6187 wire value");
  }
  return { keyType: type, certificates, ocspResponses };
}

const BASE64 =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function encodeBase64(input: Uint8Array): string {
  let output = "";
  for (let index = 0; index < input.length; index += 3) {
    const a = input[index];
    const b = input[index + 1];
    const c = input[index + 2];
    output += BASE64[a >> 2] + BASE64[(a & 3) << 4 | (b ?? 0) >> 4] +
      (b === undefined ? "==" : BASE64[(b & 15) << 2 | (c ?? 0) >> 6] +
        (c === undefined ? "=" : BASE64[c & 63]));
  }
  return output;
}

function decodeBase64(input: string): Uint8Array {
  if (input.length > Math.ceil(MAX_WIRE_BYTES / 3) * 4) {
    fail("Invalid standard base64");
  }
  if (
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      input,
    )
  ) {
    fail("Invalid standard base64");
  }
  const output: number[] = [];
  for (let index = 0; index < input.length; index += 4) {
    const a = BASE64.indexOf(input[index]);
    const b = BASE64.indexOf(input[index + 1]);
    const c = input[index + 2] === "=" ? 0 : BASE64.indexOf(input[index + 2]);
    const d = input[index + 3] === "=" ? 0 : BASE64.indexOf(input[index + 3]);
    output.push(a << 2 | b >> 4);
    if (input[index + 2] !== "=") output.push((b & 15) << 4 | c >> 2);
    if (input[index + 3] !== "=") output.push((c & 3) << 6 | d);
  }
  return Uint8Array.from(output);
}

/**
 * Formats the legacy wire value as `key-type base64`, without comment or newline.
 *
 * @param input Certificate in DER or PEM form.
 * @returns Authorized-key line without a comment or newline.
 * @throws {X509Error} With `X509_FORMAT` for invalid, oversized, or unsupported certificate data.
 * @throws {Error} If the underlying certificate parser rejects the input.
 * @example
 * ```ts
 * import { certificateToAuthorizedKey } from "@neotales/x509";
 * const format = (der: Uint8Array) => certificateToAuthorizedKey(der);
 * ```
 */
export function certificateToAuthorizedKey(input: Uint8Array | string): string {
  const wire = certificateToLegacySshWire(input);
  return `${keyType(der(input))} ${encodeBase64(wire)}`;
}

/**
 * Parses an authorized-key line and returns its exact original DER certificate.
 *
 * @param line Authorized-key line, optionally followed by a comment.
 * @returns Certificate DER bytes.
 * @throws {X509Error} With `X509_FORMAT` for malformed base64 or framing, unsupported keys, or type mismatch.
 * @throws {TypeError} If the encoded algorithm name is not valid UTF-8.
 * @throws {Error} If the underlying certificate parser rejects the certificate.
 * @example
 * ```ts
 * import { certificateFromAuthorizedKey } from "@neotales/x509";
 * const parse = (line: string) => certificateFromAuthorizedKey(line);
 * ```
 */
export function certificateFromAuthorizedKey(line: string): Uint8Array {
  if (/[\r\n\0]/.test(line)) fail("Invalid authorized-key line");
  const fields = line.trim().split(/\s+/);
  if (fields.length < 2) fail("Invalid authorized-key line");
  const certificate = certificateFromLegacySshWire(decodeBase64(fields[1]));
  if (fields[0] !== keyType(certificate)) {
    fail("Authorized-key type does not match certificate");
  }
  return certificate;
}
