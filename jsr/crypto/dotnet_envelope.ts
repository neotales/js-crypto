/**
 * MIT-licensed Neotales .NET password-envelope implementation.
 * The matching notice is included in this package's LICENSE.md.
 */
const GCM_HEADER = 16;
const CBC_HEADER = 18;
const SALT_BYTES = 32;
const MAX_ITERATIONS = 1_000_000;
const MAX_INPUT_BYTES = 64 * 1024 * 1024;
const MAX_METADATA_BYTES = 1024 * 1024;

import { CryptoError } from "./errors.ts";
export type { CryptoErrorCode } from "./errors.ts";

/** A deliberately non-specific error for malformed, unsupported, or unauthenticated envelopes. */
export class DotNetEnvelopeError extends CryptoError {
  /** Stable code `DOTNET_ENVELOPE_INVALID`. */
  override readonly code = "DOTNET_ENVELOPE_INVALID" as const;
  /**
   * Create a rejected-envelope error with a non-specific message.
   *
   * @example
   * ```ts
   * import { DotNetEnvelopeError } from "@neotales/crypto";
   * const error = new DotNetEnvelopeError();
   * ```
   */
  constructor() {
    super("CRYPTO_AUTH", "Invalid or unauthenticated .NET password envelope");
    this.name = "DotNetEnvelopeError";
  }
}

/** A Web Crypto backend or operational failure, distinct from rejected envelope data. */
export class DotNetEnvelopeBackendError extends CryptoError {
  /** Stable code `DOTNET_ENVELOPE_BACKEND`. */
  override readonly code = "DOTNET_ENVELOPE_BACKEND" as const;
  /**
   * Create a backend/operational failure error.
   *
   * @example
   * ```ts
   * import { DotNetEnvelopeBackendError } from "@neotales/crypto";
   * const error = new DotNetEnvelopeBackendError();
   * ```
   */
  constructor() {
    super("CRYPTO_BACKEND", "Web Crypto backend is unavailable or failed");
    this.name = "DotNetEnvelopeBackendError";
  }
}

function invalid(): never {
  throw new DotNetEnvelopeError();
}

function cryptoFailure(error: unknown): never {
  if (error instanceof DotNetEnvelopeError) throw error;
  if (
    typeof error === "object" && error !== null && "name" in error &&
    error.name === "OperationError"
  ) {
    invalid();
  }
  throw new DotNetEnvelopeBackendError();
}

function checkInput(bytes: Uint8Array, max = MAX_INPUT_BYTES): void {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > max) invalid();
}

function writeI16(view: DataView, offset: number, value: number): void {
  view.setInt16(offset, value, true);
}

function writeI32(view: DataView, offset: number, value: number): void {
  view.setInt32(offset, value, true);
}

function readI16(view: DataView, offset: number): number {
  return view.getInt16(offset, true);
}

function readI32(view: DataView, offset: number): number {
  return view.getInt32(offset, true);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const size = parts.reduce((total, part) => total + part.byteLength, 0);
  const result = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.byteLength;
  }
  return result;
}

function cryptoSource(bytes: Uint8Array): ArrayBuffer {
  const buffer = bytes.buffer;
  if (bytes.byteOffset === 0 && bytes.byteLength === buffer.byteLength) {
    return buffer as ArrayBuffer;
  }
  return buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength,
  ) as ArrayBuffer;
}

function cryptoApi(): Crypto {
  if (!globalThis.crypto?.subtle || !globalThis.crypto.getRandomValues) {
    throw new DotNetEnvelopeBackendError();
  }
  return globalThis.crypto;
}

async function derive(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
): Promise<CryptoKey> {
  const crypto = cryptoApi();
  try {
    const material = await crypto.subtle.importKey(
      "raw",
      cryptoSource(password),
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt: cryptoSource(salt), iterations },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } catch {
    throw new DotNetEnvelopeBackendError();
  }
}

function randomBytes(length: number): Uint8Array {
  try {
    return Uint8Array.from(cryptoApi().getRandomValues(new Uint8Array(length)));
  } catch {
    throw new DotNetEnvelopeBackendError();
  }
}

/**
 * Encrypts with the current .NET AES-GCM password envelope (profile 1/32/32/4/12/16, PBKDF2-SHA-256/60,000).
 * Password is raw bytes (encode .NET strings as UTF-8); output is header, salt, nonce, tag, ciphertext.
 * Generates fresh random salt and nonce internally per call. Input/envelope is bounded to 64 MiB.
 * This is a compatibility profile, not a configurable password KDF or general .NET serialization API.
 *
 * @param password Raw password bytes (UTF-8 encode .NET strings).
 * @param plaintext Bytes to encrypt.
 * @returns Header, salt, nonce, tag, and ciphertext bytes.
 * @throws {DotNetEnvelopeError} If an input or the resulting envelope exceeds the 64 MiB bound.
 * @throws {DotNetEnvelopeBackendError} If Web Crypto is unavailable or fails.
 * @example
 * ```ts
 * import { encryptDotNetAesGcm } from "@neotales/crypto";
 * const envelope = await encryptDotNetAesGcm(new TextEncoder().encode("pw"), new Uint8Array(4));
 * ```
 */
export async function encryptDotNetAesGcm(
  password: Uint8Array,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  checkInput(password);
  checkInput(plaintext);
  password = Uint8Array.from(password);
  plaintext = Uint8Array.from(plaintext);
  const _wipe: Uint8Array[] = [password, plaintext];
  try {
    if (
      GCM_HEADER + SALT_BYTES + 12 + 16 + plaintext.byteLength > MAX_INPUT_BYTES
    ) invalid();
    const salt = randomBytes(32);
    _wipe.push(salt);
    const nonce = randomBytes(12);
    _wipe.push(nonce);
    const header = new Uint8Array(GCM_HEADER);
    const headerView = new DataView(header.buffer);
    [1, 32, 32, 4, 12, 16].forEach((value, index) =>
      writeI16(headerView, index * 2, value)
    );
    writeI32(headerView, 12, 60_000);
    const key = await derive(password, salt, 60_000);
    let sealed: Uint8Array;
    try {
      sealed = new Uint8Array(
        await cryptoApi().subtle.encrypt(
          { name: "AES-GCM", iv: cryptoSource(nonce), tagLength: 128 },
          key,
          cryptoSource(plaintext),
        ),
      );
    } catch {
      throw new DotNetEnvelopeBackendError();
    }
    const result = new Uint8Array(
      GCM_HEADER + SALT_BYTES + 12 + sealed.byteLength,
    );
    result.set(header);
    result.set(salt, GCM_HEADER);
    result.set(nonce, GCM_HEADER + SALT_BYTES);
    result.set(sealed.subarray(-16), GCM_HEADER + SALT_BYTES + 12);
    result.set(sealed.subarray(0, -16), GCM_HEADER + SALT_BYTES + 12 + 16);
    return result;
  } finally {
    for (const b of _wipe) b.fill(0);
  }
}

/**
 * Opens only .NET AES-GCM profile 1/32/32/4/12/16 with PBKDF2-SHA-256/60,000.
 * Rejects unsupported headers and KDF costs before deriving; malformed input, wrong passwords,
 * and authentication failures share one error. No historical or fallback profiles are tried.
 * Envelope input is bounded to 64 MiB; password is raw bytes (UTF-8 encode .NET strings).
 *
 * @param password Raw password bytes (UTF-8 encode .NET strings).
 * @param envelope Envelope bytes produced by the matching .NET profile.
 * @returns Decrypted plaintext bytes.
 * @throws {DotNetEnvelopeError} If the envelope is malformed, unsupported, over the 64 MiB bound, or unauthenticated.
 * @throws {DotNetEnvelopeBackendError} If Web Crypto is unavailable or fails.
 * @example
 * ```ts
 * import { decryptDotNetAesGcm, encryptDotNetAesGcm } from "@neotales/crypto";
 * const password = new TextEncoder().encode("pw");
 * const envelope = await encryptDotNetAesGcm(password, new Uint8Array(4));
 * const plaintext = await decryptDotNetAesGcm(password, envelope);
 * ```
 */
export async function decryptDotNetAesGcm(
  password: Uint8Array,
  envelope: Uint8Array,
): Promise<Uint8Array> {
  checkInput(password);
  checkInput(envelope);
  password = Uint8Array.from(password);
  envelope = Uint8Array.from(envelope);
  const _wipe: Uint8Array[] = [password, envelope];
  try {
    if (envelope.byteLength < GCM_HEADER + SALT_BYTES + 12 + 16) invalid();
    const view = new DataView(
      envelope.buffer,
      envelope.byteOffset,
      envelope.byteLength,
    );
    if (
      [0, 2, 4, 6, 8, 10].map((offset) => readI16(view, offset)).join(",") !==
        "1,32,32,4,12,16"
    ) invalid();
    const iterations = readI32(view, 12);
    if (iterations !== 60_000 || iterations > MAX_ITERATIONS) invalid();
    const salt = envelope.subarray(16, 48);
    const nonce = envelope.subarray(48, 60);
    const tag = envelope.subarray(60, 76);
    const ciphertext = envelope.subarray(76);
    const key = await derive(password, salt, iterations);
    try {
      const combined = concat(ciphertext, tag);
      _wipe.push(combined);
      return new Uint8Array(
        await cryptoApi().subtle.decrypt(
          { name: "AES-GCM", iv: cryptoSource(nonce), tagLength: 128 },
          key,
          cryptoSource(combined),
        ),
      );
    } catch (error) {
      cryptoFailure(error);
    }
  } finally {
    for (const b of _wipe) b.fill(0);
  }

  throw new DotNetEnvelopeError();
}

/**
 * Security note: the derived 256-bit PBKDF2 output is imported for both
 * AES-CBC and HMAC-SHA-256. This intentionally matches the verified .NET
 * wire format (profile 1/8/32/4/4); changing it would break cross-language
 * interoperability. Do not reuse this derivation for new formats -- prefer
 * AES-GCM or HKDF-expanded separate enc/mac keys there.
 */
async function deriveCbcKeys(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
): Promise<{ aes: CryptoKey; mac: CryptoKey }> {
  const crypto = cryptoApi();
  let material: CryptoKey;
  try {
    material = await crypto.subtle.importKey(
      "raw",
      cryptoSource(password),
      "PBKDF2",
      false,
      ["deriveBits"],
    );
  } catch {
    throw new DotNetEnvelopeBackendError();
  }
  let bits: ArrayBuffer;
  try {
    bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: cryptoSource(salt), iterations },
      material,
      256,
    );
  } catch {
    throw new DotNetEnvelopeBackendError();
  }
  const raw = new Uint8Array(bits);
  try {
    const [aes, mac] = await Promise.all([
      crypto.subtle.importKey("raw", raw, { name: "AES-CBC" }, false, [
        "encrypt",
        "decrypt",
      ]),
      crypto.subtle.importKey(
        "raw",
        raw,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign", "verify"],
      ),
    ]);
    return { aes, mac };
  } catch {
    throw new DotNetEnvelopeBackendError();
  } finally {
    raw.fill(0);
  }
}

/**
 * Encrypts using the current .NET profile 1/8/32/4/4: AES-256-CBC/HMAC-SHA-256,
 * PBKDF2-SHA-256/60,000, and an 8-byte salt. The tag covers BE metadata length, IV,
 * metadata, then ciphertext. Salt/IV are generated with Web Crypto per call.
 * Password is raw bytes (UTF-8 encode .NET strings); metadata is copied. Metadata
 * is limited to 1 MiB and envelope input/output to 64 MiB. Compatibility profile only.
 * Security note: the single PBKDF2 key shared by AES-CBC and HMAC-SHA-256
 * matches the .NET wire format exactly (see deriveCbcKeys); it is retained
 * for interoperability, not as a recommendation for new formats.
 *
 * @param password Raw password bytes (UTF-8 encode .NET strings).
 * @param plaintext Bytes to encrypt.
 * @param metadata Optional metadata authenticated with the ciphertext (max 1 MiB).
 * @returns Header, salt, IV, metadata, HMAC tag, and ciphertext bytes.
 * @throws {DotNetEnvelopeError} If metadata or the envelope exceeds size bounds.
 * @throws {DotNetEnvelopeBackendError} If Web Crypto is unavailable or fails.
 * @example
 * ```ts
 * import { encryptDotNetAes256CbcHmac } from "@neotales/crypto";
 * const envelope = await encryptDotNetAes256CbcHmac(new Uint8Array(3), new Uint8Array(4));
 * ```
 */
export async function encryptDotNetAes256CbcHmac(
  password: Uint8Array,
  plaintext: Uint8Array,
  metadata: Uint8Array = new Uint8Array(),
): Promise<Uint8Array> {
  checkInput(password);
  checkInput(plaintext);
  checkInput(metadata, MAX_METADATA_BYTES);
  password = Uint8Array.from(password);
  plaintext = Uint8Array.from(plaintext);
  metadata = Uint8Array.from(metadata);
  const _wipe: Uint8Array[] = [password, plaintext, metadata];
  try {
    if (metadata.byteLength > 0x7fffffff) invalid();
    const cipherLength = (Math.floor(plaintext.byteLength / 16) + 1) * 16;
    if (
      CBC_HEADER + 8 + 16 + metadata.byteLength + 32 + cipherLength >
        MAX_INPUT_BYTES
    ) invalid();
    const salt = randomBytes(8);
    _wipe.push(salt);
    const iv = randomBytes(16);
    _wipe.push(iv);
    const iterations = 60_000;
    const header = new Uint8Array(CBC_HEADER);
    const headerView = new DataView(header.buffer);
    [1, 8, 32, 4, 4].forEach((value, index) =>
      writeI16(headerView, index * 2, value)
    );
    writeI32(headerView, 10, iterations);
    writeI32(headerView, 14, metadata.byteLength);
    const keys = await deriveCbcKeys(password, salt, iterations);
    let ciphertext: Uint8Array;
    try {
      ciphertext = new Uint8Array(
        await cryptoApi().subtle.encrypt(
          { name: "AES-CBC", iv: cryptoSource(iv) },
          keys.aes,
          cryptoSource(plaintext),
        ),
      );
    } catch {
      throw new DotNetEnvelopeBackendError();
    }
    const metadataLength = new Uint8Array(4);
    new DataView(metadataLength.buffer).setUint32(
      0,
      metadata.byteLength,
      false,
    );
    const macInput = concat(metadataLength, iv, metadata, ciphertext);
    _wipe.push(macInput);
    let tag: Uint8Array;
    try {
      tag = Uint8Array.from(
        new Uint8Array(
          await cryptoApi().subtle.sign(
            "HMAC",
            keys.mac,
            cryptoSource(macInput),
          ),
        ),
      );
    } catch {
      throw new DotNetEnvelopeBackendError();
    }
    return concat(header, salt, iv, metadata, tag, ciphertext);
  } finally {
    for (const b of _wipe) b.fill(0);
  }
}

/**
 * Opens only .NET profile 1/8/32/4/4 with PBKDF2-SHA-256/60,000.
 * Validates framing before KDF and verifies HMAC via Web Crypto before decryption.
 * Metadata is limited to 1 MiB and envelope input to 64 MiB; password is raw bytes.
 * Historical MAC profiles are rejected, with no fallback.
 *
 * @param password Raw password bytes (UTF-8 encode .NET strings).
 * @param envelope Envelope bytes produced by the matching .NET profile.
 * @returns Decrypted plaintext and the authenticated metadata.
 * @throws {DotNetEnvelopeError} If framing, metadata length, HMAC, or the 64 MiB bound is invalid.
 * @throws {DotNetEnvelopeBackendError} If Web Crypto is unavailable or fails.
 * @example
 * ```ts
 * import { decryptDotNetAes256CbcHmac, encryptDotNetAes256CbcHmac } from "@neotales/crypto";
 * const envelope = await encryptDotNetAes256CbcHmac(new Uint8Array(3), new Uint8Array(4));
 * const { plaintext, metadata } = await decryptDotNetAes256CbcHmac(new Uint8Array(3), envelope);
 * ```
 */
export async function decryptDotNetAes256CbcHmac(
  password: Uint8Array,
  envelope: Uint8Array,
): Promise<{ plaintext: Uint8Array; metadata: Uint8Array }> {
  checkInput(password);
  checkInput(envelope);
  password = Uint8Array.from(password);
  envelope = Uint8Array.from(envelope);
  const _wipe: Uint8Array[] = [password, envelope];
  try {
    if (envelope.byteLength < CBC_HEADER + 8 + 16 + 32 + 16) invalid();
    const view = new DataView(
      envelope.buffer,
      envelope.byteOffset,
      envelope.byteLength,
    );
    if (
      [0, 2, 4, 6, 8].map((offset) => readI16(view, offset)).join(",") !==
        "1,8,32,4,4"
    ) invalid();
    const iterations = readI32(view, 10);
    const metadataLength = readI32(view, 14);
    if (
      iterations !== 60_000 || iterations > MAX_ITERATIONS ||
      metadataLength < 0 || metadataLength > MAX_METADATA_BYTES
    ) invalid();
    const fixedLength = CBC_HEADER + 8 + 16 + metadataLength + 32;
    const ciphertextLength = envelope.byteLength - fixedLength;
    if (ciphertextLength < 16 || ciphertextLength % 16 !== 0) invalid();
    const salt = envelope.subarray(18, 26);
    const iv = envelope.subarray(26, 42);
    const metadata = envelope.subarray(42, 42 + metadataLength);
    const tag = envelope.subarray(42 + metadataLength, fixedLength);
    const ciphertext = envelope.subarray(fixedLength);
    const keys = await deriveCbcKeys(password, salt, iterations);
    const length = new Uint8Array(4);
    new DataView(length.buffer).setUint32(0, metadataLength, false);
    const macInput = concat(length, iv, metadata, ciphertext);
    _wipe.push(macInput);
    let authenticated: boolean;
    try {
      authenticated = await cryptoApi().subtle.verify(
        "HMAC",
        keys.mac,
        cryptoSource(tag),
        cryptoSource(macInput),
      );
    } catch {
      throw new DotNetEnvelopeBackendError();
    }
    if (!authenticated) invalid();
    try {
      return {
        plaintext: new Uint8Array(
          await cryptoApi().subtle.decrypt(
            { name: "AES-CBC", iv: cryptoSource(iv) },
            keys.aes,
            cryptoSource(ciphertext),
          ),
        ),
        metadata: Uint8Array.from(metadata),
      };
    } catch (error) {
      cryptoFailure(error);
    }
  } finally {
    for (const b of _wipe) b.fill(0);
  }

  throw new DotNetEnvelopeError();
}
