import type { Recipient } from "age-encryption";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { AgeError } from "./errors.ts";
import { asciiBytes, base64Decode, base64Encode } from "./text.ts";
const ED_LABEL = asciiBytes("age-encryption.org/v1/ssh-ed25519");
const RSA_LABEL = asciiBytes("age-encryption.org/v1/ssh-rsa");
const MAX_LINE_BYTES = 16 * 1024;
const MAX_RSA_BYTES = 2048;
const MAX_WIRE_BYTES = 4096;

type PublicParts =
  | { kind: "ssh-ed25519"; key: Uint8Array; wire: Uint8Array }
  | { kind: "ssh-rsa"; key: CryptoKey; wire: Uint8Array; size: number };

/** An age v1 SSH recipient parsed from one `authorized_keys` public-key line.
 * SSH identities, private-key parsing, passphrases and hybrid/PQ combinations
 * are deliberately outside this API.
 */
export class SshRecipient implements Recipient {
  readonly #parts: PublicParts;
  private constructor(parts: PublicParts) {
    this.#parts = parts;
  }

  /** Parse a bounded OpenSSH public recipient line. Only ssh-ed25519 and
   * ssh-rsa are accepted; RSA is limited to 2048–16384-bit moduli.
   */
  static async parse(line: string): Promise<SshRecipient> {
    if (line.length > MAX_LINE_BYTES || /[\r\n\0]/.test(line)) {
      throw new AgeError(
        "AGE_RECIPIENT",
        "SSH recipient line exceeds 16384 bytes.",
      );
    }
    const fields = line.trim().split(/\s+/);
    if (fields.length < 2) {
      throw new AgeError("AGE_RECIPIENT", "SSH recipient line is invalid.");
    }
    const [kind, encoded] = fields;
    if (kind !== "ssh-ed25519" && kind !== "ssh-rsa") {
      throw new AgeError(
        "AGE_RECIPIENT",
        "Only ssh-ed25519 and ssh-rsa recipients are supported.",
      );
    }
    if (encoded.length > Math.ceil(MAX_WIRE_BYTES / 3) * 4) {
      throw new AgeError(
        "AGE_RECIPIENT",
        "SSH public key exceeds the maximum wire size.",
      );
    }
    const wire = decodeBase64(encoded);
    const wireReader = new WireReader(wire);
    const wireKind = wireReader.string();
    if (ascii(wireKind) !== kind) {
      throw new AgeError(
        "AGE_RECIPIENT",
        "SSH key type does not match its wire key.",
      );
    }
    if (kind === "ssh-ed25519") {
      const key = wireReader.string();
      if (key.length !== 32 || !wireReader.done) {
        throw new AgeError(
          "AGE_RECIPIENT",
          "SSH Ed25519 public key is invalid.",
        );
      }
      edToMontgomery(key); // Validate canonical Edwards encoding.
      return new SshRecipient({ kind, key, wire });
    }
    const exponent = wireReader.mpint();
    const modulus = wireReader.mpint();
    if (
      !wireReader.done || modulus.length < 256 ||
      modulus.length > MAX_RSA_BYTES ||
      (modulus[0] & 0x80) === 0 || exponent.length > 3 ||
      BigInt(`0x${hex(exponent)}`) < 3n ||
      (exponent[exponent.length - 1] & 1) === 0
    ) {
      throw new AgeError(
        "AGE_RECIPIENT",
        "SSH RSA public key is invalid or outside the supported bounds.",
      );
    }
    const key = await crypto.subtle.importKey(
      "spki",
      owned(rsaSpki(modulus, exponent)),
      {
        name: "RSA-OAEP",
        hash: "SHA-256",
      },
      false,
      ["encrypt"],
    );
    return new SshRecipient({ kind, key, wire, size: modulus.length });
  }

  async wrapFileKey(fileKey: Uint8Array) {
    if (fileKey.length !== 16) {
      throw new AgeError("AGE_RECIPIENT", "Age file key must be 16 bytes.");
    }
    const parts = this.#parts;
    const fingerprint = ageBase64(sha256(parts.wire).subarray(0, 4));
    if (parts.kind === "ssh-rsa") {
      const body = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: "RSA-OAEP",
            label: RSA_LABEL,
          },
          parts.key,
          owned(fileKey),
        ),
      );
      if (body.length !== parts.size) {
        throw new AgeError(
          "AGE_INTERNAL",
          "SSH RSA encryption returned an invalid ciphertext length.",
        );
      }
      return [{ args: ["ssh-rsa", fingerprint], body }];
    }
    const secret = crypto.getRandomValues(new Uint8Array(32));
    let shared: Uint8Array | undefined;
    let tweak: Uint8Array | undefined;
    let tweaked: Uint8Array | undefined;
    let key: Uint8Array | undefined;
    try {
      const ephemeral = x25519.getPublicKey(secret);
      const curvePublic = edToMontgomery(parts.key);
      shared = x25519.getSharedSecret(secret, curvePublic);
      if (shared.every((byte) => byte === 0)) {
        throw new AgeError(
          "AGE_INTERNAL",
          "SSH Ed25519 recipient produced an invalid shared secret.",
        );
      }
      tweak = hkdf(sha256, new Uint8Array(), parts.wire, ED_LABEL, 32);
      tweaked = x25519.getSharedSecret(tweak, shared);
      if (tweaked.every((byte) => byte === 0)) {
        throw new AgeError(
          "AGE_INTERNAL",
          "SSH Ed25519 tweak produced an invalid shared secret.",
        );
      }
      key = hkdf(sha256, tweaked, concat(ephemeral, curvePublic), ED_LABEL, 32);
      const body = chacha20poly1305(key, new Uint8Array(12)).encrypt(fileKey);
      return [{
        args: ["ssh-ed25519", fingerprint, ageBase64(ephemeral)],
        body,
      }];
    } finally {
      secret.fill(0);
      shared?.fill(0);
      tweak?.fill(0);
      tweaked?.fill(0);
      key?.fill(0);
    }
  }
}

class WireReader {
  #offset = 0;
  readonly bytes: Uint8Array;
  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }
  get done(): boolean {
    return this.#offset === this.bytes.length;
  }
  string(): Uint8Array {
    if (this.bytes.length - this.#offset < 4) {
      throw new AgeError("AGE_RECIPIENT", "SSH wire key is truncated.");
    }
    const length = new DataView(
      this.bytes.buffer,
      this.bytes.byteOffset + this.#offset,
      4,
    ).getUint32(0);
    this.#offset += 4;
    if (length > this.bytes.length - this.#offset) {
      throw new AgeError("AGE_RECIPIENT", "SSH wire key is truncated.");
    }
    const out = this.bytes.slice(this.#offset, this.#offset + length);
    this.#offset += length;
    return out;
  }
  mpint(): Uint8Array {
    const value = this.string();
    if (
      !value.length || value[0] & 0x80 ||
      (value.length > 1 && value[0] === 0 && !(value[1] & 0x80))
    ) {
      throw new AgeError("AGE_RECIPIENT", "SSH RSA integer is invalid.");
    }
    return value[0] === 0 ? value.slice(1) : value;
  }
}

function edToMontgomery(key: Uint8Array): Uint8Array {
  const encoded = key.slice();
  const sign = encoded[31] >>> 7;
  encoded[31] &= 0x7f;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(encoded[i]);
  const p = (1n << 255n) - 19n;
  if (y >= p) {
    throw new AgeError(
      "AGE_RECIPIENT",
      "SSH Ed25519 public key is non-canonical.",
    );
  }
  const y2 = y * y % p;
  const d =
    37095705934669439343138083508754565189542113879843219016388785533085940283555n;
  const x2 = mod((y2 - 1n) * inv(mod(d * y2 + 1n, p), p), p);
  let x = pow(x2, (p + 3n) / 8n, p);
  if (x * x % p !== x2) x = x * pow(2n, (p - 1n) / 4n, p) % p;
  if (x * x % p !== x2 || (x === 0n && sign === 1)) {
    throw new AgeError("AGE_RECIPIENT", "SSH Ed25519 public key is invalid.");
  }
  const u = mod((1n + y) * inv(1n - y, p), p);
  if (u === 0n) {
    throw new AgeError(
      "AGE_RECIPIENT",
      "SSH Ed25519 public key has no X25519 conversion.",
    );
  }
  return little32(u);
}
function mod(n: bigint, p: bigint): bigint {
  const r = n % p;
  return r < 0n ? r + p : r;
}
function pow(n: bigint, e: bigint, p: bigint): bigint {
  let a = mod(n, p), o = 1n;
  while (e) {
    if (e & 1n) o = o * a % p;
    a = a * a % p;
    e >>= 1n;
  }
  return o;
}
function inv(n: bigint, p: bigint): bigint {
  if (mod(n, p) === 0n) {
    throw new AgeError("AGE_RECIPIENT", "SSH Ed25519 public key is invalid.");
  }
  return pow(n, p - 2n, p);
}
function little32(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(n & 255n);
    n >>= 8n;
  }
  return out;
}
function concat(...items: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(items.reduce((n, x) => n + x.length, 0));
  let at = 0;
  for (const x of items) {
    out.set(x, at);
    at += x.length;
  }
  return out;
}
function owned(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy;
}
function ascii(bytes: Uint8Array): string {
  if (bytes.some((x) => x > 127)) {
    throw new AgeError("AGE_RECIPIENT", "SSH wire key is not ASCII.");
  }
  return String.fromCharCode(...bytes);
}
function decodeBase64(value: string): Uint8Array {
  if (value.length > Math.ceil(MAX_WIRE_BYTES / 3) * 4) {
    throw new AgeError(
      "AGE_RECIPIENT",
      "SSH public key base64 exceeds the maximum wire size.",
    );
  }
  try {
    return base64Decode(value);
  } catch {
    throw new AgeError("AGE_RECIPIENT", "SSH public key base64 is invalid.");
  }
}
function sshBase64(value: Uint8Array): string {
  return base64Encode(value);
}
function ageBase64(value: Uint8Array): string {
  return sshBase64(value).replace(/=+$/, "");
}
function hex(value: Uint8Array): string {
  return Array.from(value, (b) => b.toString(16).padStart(2, "0")).join("");
}
function derLength(n: number): Uint8Array {
  if (n < 128) return Uint8Array.of(n);
  const a = [] as number[];
  while (n) {
    a.unshift(n & 255);
    n >>= 8;
  }
  return Uint8Array.of(0x80 | a.length, ...a);
}
function tlv(tag: number, content: Uint8Array): Uint8Array {
  return concat(Uint8Array.of(tag), derLength(content.length), content);
}
function derInteger(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  const b = bytes.slice(start);
  return tlv(2, b[0] & 128 ? concat(Uint8Array.of(0), b) : b);
}
function rsaSpki(n: Uint8Array, e: Uint8Array): Uint8Array {
  const oid = Uint8Array.of(
    0x30,
    0x0d,
    0x06,
    0x09,
    0x2a,
    0x86,
    0x48,
    0x86,
    0xf7,
    0x0d,
    0x01,
    0x01,
    0x01,
    0x05,
    0x00,
  );
  const rsa = tlv(0x30, concat(derInteger(n), derInteger(e)));
  return tlv(0x30, concat(oid, tlv(3, concat(Uint8Array.of(0), rsa))));
}
