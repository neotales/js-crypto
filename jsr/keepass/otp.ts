/** HMAC digest supported by HOTP and TOTP. */
export type OtpAlgorithm = "SHA1" | "SHA256" | "SHA512";
/** Output alphabet. Steam's five-character encoding is TOTP-only. */
export type OtpEncoder = "standard" | "steam";

/** Common HOTP/TOTP parameters. */
export interface OtpOptions {
  readonly algorithm?: OtpAlgorithm;
  readonly digits?: number;
  readonly encoder?: OtpEncoder;
}

/** TOTP parameters; time is always supplied explicitly in Unix milliseconds. */
export interface TotpOptions extends OtpOptions {
  readonly period?: number;
}

/** Parsed or serializable otpauth URI data. */
export interface OtpUri {
  readonly type: "hotp" | "totp";
  readonly secret: string;
  readonly label: string;
  readonly issuer?: string;
  readonly algorithm?: OtpAlgorithm;
  readonly digits?: number;
  readonly counter?: bigint;
  readonly period?: number;
  readonly image?: string;
  readonly encoder?: OtpEncoder;
}

/** Validation failure with a stable code and value-free message. */
export class OtpError extends Error {
  readonly code: "INVALID_INPUT" | "INVALID_URI" | "CRYPTO_UNAVAILABLE";
  constructor(code: OtpError["code"], message: string) {
    super(message);
    this.name = "OtpError";
    this.code = code;
  }
}

const MAX_COUNTER = (1n << 64n) - 1n;
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/**
 * Computes an RFC 4226 HOTP value using the available HMAC backend.
 * Counter must be an unsigned 64-bit integer. Digits defaults to 6; supported
 * digests are SHA1, SHA256, and SHA512. The secret is raw key bytes.
 */
export async function hotp(
  secret: Uint8Array,
  counter: bigint,
  options: OtpOptions = {},
): Promise<string> {
  return await generateHotp(secret, counter, options, false);
}

async function generateHotp(
  secret: Uint8Array,
  counter: bigint,
  options: OtpOptions,
  allowSteam: boolean,
): Promise<string> {
  validateSecret(secret);
  if (typeof counter !== "bigint" || counter < 0n || counter > MAX_COUNTER) {
    invalid("Counter must be an unsigned 64-bit integer.");
  }
  const algorithm = checkAlgorithm(options.algorithm);
  const encoder = checkEncoder(options.encoder);
  if (!allowSteam && encoder !== "standard") {
    invalid("HOTP supports only standard numeric codes.");
  }
  const digits = options.digits ?? (encoder === "steam" ? 5 : 6);
  if (encoder === "steam" && digits !== 5) {
    invalid("Steam codes require exactly five characters.");
  }
  if (encoder === "standard") checkDigits(digits);
  try {
    const vael = (globalThis as typeof globalThis & {
      Vael?: { getBuiltInModule?: (specifier: string) => unknown };
    }).Vael;
    if (typeof vael?.getBuiltInModule === "function") {
      const native = vael.getBuiltInModule("vael:crypto") as {
        hmacAsync?: (algorithm: string, key: Uint8Array, data: Uint8Array) => Promise<Uint8Array>;
      } | undefined;
      const name = algorithm.toLowerCase();
      if (typeof native?.hmacAsync === "function") {
        const message = counterBytes(counter);
        const mac = await native.hmacAsync(name, new Uint8Array(secret), message);
        return formatMac(mac, digits, encoder);
      }
      type NodeCryptoModule = {
        createHmac?: (name: string, key: Uint8Array) => {
          update(data: Uint8Array): unknown;
          digest(): Uint8Array;
        };
      };
      const nodeCrypto = vael.getBuiltInModule(
        "node:crypto",
      ) as NodeCryptoModule | undefined;
      if (nodeCrypto === undefined) {
        const processModule = (globalThis as typeof globalThis & {
          process?: {
            getBuiltinModule?: (specifier: string) => unknown;
          };
        }).process;
        if (typeof processModule?.getBuiltinModule === "function") {
          const processCrypto = processModule.getBuiltinModule(
            "node:crypto",
          ) as NodeCryptoModule | undefined;
          if (processCrypto !== undefined) {
            if (typeof processCrypto.createHmac !== "function") {
              throw new OtpError(
                "CRYPTO_UNAVAILABLE",
                "Node HMAC capability is unavailable.",
              );
            }
            const mac = processCrypto.createHmac(
              algorithm,
              new Uint8Array(secret),
            );
            mac.update(counterBytes(counter));
            return formatMac(mac.digest(), digits, encoder);
          }
        }
      } else if (typeof nodeCrypto.createHmac === "function") {
        const mac = nodeCrypto.createHmac(algorithm, new Uint8Array(secret));
        mac.update(counterBytes(counter));
        return formatMac(mac.digest(), digits, encoder);
      } else {
        throw new OtpError(
          "CRYPTO_UNAVAILABLE",
          "Node HMAC capability is unavailable.",
        );
      }
    }
    const cryptoApi = globalThis.crypto;
    if (!cryptoApi?.subtle) {
      throw new OtpError("CRYPTO_UNAVAILABLE", "WebCrypto is unavailable.");
    }
    const key = await cryptoApi.subtle.importKey(
      "raw",
      Uint8Array.from(secret),
      { name: "HMAC", hash: { name: webCryptoHash(algorithm) } },
      false,
      ["sign"],
    );
    const message = counterBytes(counter);
    const mac = new Uint8Array(
      await cryptoApi.subtle.sign(
        { name: "HMAC" },
        key,
        message as BufferSource,
      ),
    );
    return formatMac(mac, digits, encoder);
  } catch (error) {
    if (error instanceof OtpError) throw error;
    throw new OtpError(
      "CRYPTO_UNAVAILABLE",
      "HMAC operation failed.",
    );
  }
}

function counterBytes(counter: bigint): Uint8Array {
  const message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, counter, false);
  return message;
}

function formatMac(
  mac: Uint8Array,
  digits: number,
  encoder: OtpEncoder,
): string {
  const offset = mac[mac.length - 1] & 0x0f;
  const binary = ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  return formatCode(binary, digits, encoder);
}

/**
 * Computes an RFC 6238 TOTP value at the supplied Unix time in milliseconds.
 * Period defaults to 30 seconds, digits to 6, and algorithm to SHA1. No clock
 * is read; timestamps before the Unix epoch are rejected.
 */
export async function totp(
  secret: Uint8Array,
  timeMs: number,
  options: TotpOptions = {},
): Promise<string> {
  const period = checkPeriod(options.period);
  const encoder = checkEncoder(options.encoder);
  const digits = options.digits ?? (encoder === "steam" ? 5 : 6);
  if (encoder === "steam" && digits !== 5) {
    invalid("Steam codes require exactly five characters.");
  }
  if (encoder === "standard") checkDigits(digits);
  if (!Number.isSafeInteger(timeMs) || timeMs < 0) {
    invalid("Time must be a non-negative safe integer in Unix milliseconds.");
  }
  return await generateHotp(
    secret,
    BigInt(Math.floor(timeMs / (period * 1000))),
    { ...options, digits, encoder },
    true,
  );
}

/** Encodes bytes as unpadded RFC 4648 Base32 for otpauth URIs. */
export function encodeOtpSecret(secret: Uint8Array): string {
  validateSecret(secret);
  let bits = 0;
  let value = 0;
  let result = "";
  for (const byte of secret) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      result += BASE32[(value >>> (bits -= 5)) & 31];
    }
  }
  if (bits > 0) result += BASE32[(value << (5 - bits)) & 31];
  return result;
}

/** Decodes strict, case-insensitive RFC 4648 Base32; padding is optional. */
export function decodeOtpSecret(encoded: string): Uint8Array {
  if (typeof encoded !== "string") {
    throw new OtpError("INVALID_INPUT", "Secret is not valid Base32.");
  }
  const compact = encoded.replace(/[ \t\r\n\f\v]/g, "");
  if (!/^[A-Za-z2-7]+={0,6}$/.test(compact)) {
    throw new OtpError("INVALID_INPUT", "Secret is not valid Base32.");
  }
  const unpadded = compact.replace(/=+$/, "").toUpperCase();
  if (![0, 2, 4, 5, 7].includes(unpadded.length % 8)) {
    throw new OtpError("INVALID_INPUT", "Secret is not valid Base32.");
  }
  const suppliedPadding = compact.length - compact.replace(/=+$/, "").length;
  const requiredPadding = (8 - (unpadded.length % 8)) % 8;
  if (
    suppliedPadding !== 0 &&
    (compact.length % 8 !== 0 || suppliedPadding !== requiredPadding)
  ) {
    throw new OtpError("INVALID_INPUT", "Secret has invalid Base32 padding.");
  }
  let bits = 0;
  let value = 0;
  const output: number[] = [];
  for (const char of unpadded) {
    value = (value << 5) | BASE32.indexOf(char);
    bits += 5;
    if (bits >= 8) output.push((value >>> (bits -= 8)) & 255);
  }
  if (bits && (value & ((1 << bits) - 1)) !== 0) {
    throw new OtpError("INVALID_INPUT", "Secret is not canonical Base32.");
  }
  const bytes = Uint8Array.from(output);
  validateSecret(bytes);
  return bytes;
}

/** Parses a strictly validated otpauth://hotp or otpauth://totp URI. */
export function parseOtpUri(input: string): OtpUri {
  try {
    const url = new URL(input);
    if (
      url.protocol !== "otpauth:" || !["hotp", "totp"].includes(url.hostname) ||
      url.username || url.password || url.port || url.hash
    ) {
      throw new Error();
    }
    const params = new Map<string, string>();
    for (const [key, value] of url.searchParams) {
      if (params.has(key)) throw new Error();
      params.set(key, value);
    }
    const secretText = params.get("secret");
    const rawLabel = url.pathname.slice(1);
    const labelParts = rawLabel.split(":");
    if (labelParts.length > 2) throw new Error();
    const labelIssuer = labelParts.length === 2
      ? decodeURIComponent(labelParts[0])
      : undefined;
    const label = decodeURIComponent(labelParts.at(-1)!);
    if (
      !secretText || !label || label.includes("/") ||
      !/^[\x20-\x7e]+$/.test(label)
    ) {
      throw new Error();
    }
    const issuer = params.get("issuer");
    const account = label;
    if (
      !account ||
      (labelIssuer !== undefined && !labelIssuer) ||
      (issuer !== undefined &&
        (!issuer || (labelIssuer !== undefined && issuer !== labelIssuer)))
    ) {
      throw new Error();
    }
    const algorithm = params.has("algorithm")
      ? checkAlgorithm(params.get("algorithm") as OtpAlgorithm)
      : undefined;
    const type = url.hostname as OtpUri["type"];
    const encoder = params.has("encoder")
      ? parseEncoder(params.get("encoder")!)
      : undefined;
    const digits = params.has("digits")
      ? parseInteger(
        params.get("digits") ?? null,
        6,
        8,
        encoder === "steam" ? 5 : 6,
      )
      : undefined;
    const counter = type === "hotp"
      ? parseBigInt(params.get("counter") ?? null)
      : undefined;
    const period = type === "totp"
      ? parseInteger(params.get("period") ?? null, 30, 1_000_000)
      : undefined;
    const image = params.get("image");
    for (const key of params.keys()) {
      if (
        ![
          "secret",
          "issuer",
          "algorithm",
          "digits",
          "counter",
          "period",
          "image",
          "encoder",
        ]
          .includes(key)
      ) {
        throw new Error();
      }
    }
    if (
      !secretText ||
      (type === "hotp" &&
        (counter === undefined || params.has("period") ||
          encoder === "steam")) ||
      (type === "totp" && params.has("counter"))
    ) throw new Error();
    if (image !== undefined && (!image || !/^[\x21-\x7e]+$/.test(image))) {
      throw new Error();
    }
    if (
      encoder === "steam" &&
      (type !== "totp" || (digits !== undefined && digits !== 5))
    ) throw new Error();
    if (encoder !== "steam" && digits === 5) throw new Error();
    decodeOtpSecret(secretText);
    return {
      type,
      secret: secretText.toUpperCase().replace(/=+$/, ""),
      label: account,
      ...(issuer ? { issuer } : labelIssuer ? { issuer: labelIssuer } : {}),
      ...(algorithm ? { algorithm } : {}),
      ...(digits !== undefined ? { digits } : {}),
      ...(counter !== undefined ? { counter } : {}),
      ...(period !== undefined ? { period } : {}),
      ...(image !== undefined ? { image } : {}),
      ...(encoder !== undefined ? { encoder } : {}),
    };
  } catch {
    throw new OtpError("INVALID_URI", "Invalid otpauth URI.");
  }
}

/** Serializes validated OTP fields to a canonical, percent-encoded otpauth URI. */
export function formatOtpUri(otp: OtpUri): string {
  try {
    if (
      !otp || !["hotp", "totp"].includes(otp.type) ||
      typeof otp.label !== "string" || !otp.label.trim() ||
      !/^[\x20-\x7e]+$/.test(otp.label) || otp.label.includes("/") ||
      (otp.issuer !== undefined &&
        (!otp.issuer || !/^[\x20-\x7e]+$/.test(otp.issuer))) ||
      (otp.type === "hotp"
        ? otp.counter === undefined || otp.period !== undefined ||
          otp.encoder === "steam"
        : otp.counter !== undefined)
    ) {
      throw new Error();
    }
    if (typeof otp.secret !== "string") throw new Error();
    const secret = encodeOtpSecret(decodeOtpSecret(otp.secret));
    const algorithm = otp.algorithm === undefined
      ? undefined
      : checkAlgorithm(otp.algorithm);
    const encoder = otp.encoder === undefined
      ? undefined
      : checkEncoder(otp.encoder);
    const digits = otp.digits === undefined
      ? undefined
      : checkDigits(otp.digits, encoder === "steam");
    const period = otp.period === undefined
      ? undefined
      : checkPeriod(otp.period);
    if (otp.type === "totp" && encoder === "steam" && (digits ?? 5) !== 5) {
      throw new Error();
    }
    if (otp.type === "totp" && encoder !== "steam" && digits === 5) {
      throw new Error();
    }
    if (
      otp.image !== undefined &&
      (!otp.image || !/^[\x21-\x7e]+$/.test(otp.image))
    ) throw new Error();
    if (
      otp.type === "hotp" &&
      (typeof otp.counter !== "bigint" || otp.counter < 0n ||
        otp.counter > MAX_COUNTER)
    ) {
      throw new Error();
    }
    const encodeLabelPart = (value: string) =>
      encodeURIComponent(value).replaceAll(":", "%3A");
    const label = otp.issuer
      ? `${encodeLabelPart(otp.issuer)}:${encodeLabelPart(otp.label)}`
      : encodeLabelPart(otp.label);
    const params = new URLSearchParams({ secret });
    if (otp.issuer) params.set("issuer", otp.issuer);
    if (algorithm) params.set("algorithm", algorithm);
    if (digits !== undefined) params.set("digits", String(digits));
    if (otp.type === "hotp") params.set("counter", String(otp.counter));
    if (period !== undefined) params.set("period", String(period));
    if (otp.image !== undefined) params.set("image", otp.image);
    if (encoder !== undefined) params.set("encoder", encoder);
    return `otpauth://${otp.type}/${label}?${params}`;
  } catch {
    throw new OtpError("INVALID_INPUT", "OTP URI fields are invalid.");
  }
}

function validateSecret(secret: Uint8Array): void {
  if (!(secret instanceof Uint8Array) || secret.length === 0) {
    invalid("Secret must be a non-empty byte array.");
  }
}
function checkAlgorithm(value: OtpAlgorithm | undefined): OtpAlgorithm {
  const algorithm = value ?? "SHA1";
  if (!["SHA1", "SHA256", "SHA512"].includes(algorithm)) {
    invalid("Unsupported HMAC algorithm.");
  }
  return algorithm;
}
function checkDigits(value: number | undefined, allowSteam = false): number {
  const digits = value ?? 6;
  if (
    !Number.isInteger(digits) || digits < (allowSteam ? 5 : 6) || digits > 8
  ) {
    invalid("Digits must be an integer from 6 through 8.");
  }
  return digits;
}
function checkEncoder(value: OtpEncoder | undefined): OtpEncoder {
  const encoder = value ?? "standard";
  if (encoder !== "standard" && encoder !== "steam") {
    invalid("Unsupported OTP encoder.");
  }
  return encoder;
}
function parseEncoder(value: string): OtpEncoder {
  if (value !== "standard" && value !== "steam") throw new Error();
  return value;
}
function formatCode(
  binary: number,
  digits: number,
  encoder: OtpEncoder,
): string {
  if (encoder === "steam") {
    const alphabet = "23456789BCDFGHJKMNPQRTVWXY";
    let remaining = binary;
    let output = "";
    for (let index = 0; index < 5; index++) {
      output += alphabet[remaining % alphabet.length];
      remaining = Math.floor(remaining / alphabet.length);
    }
    return output;
  }
  return String(binary % (10 ** digits)).padStart(digits, "0");
}
function checkPeriod(value: number | undefined): number {
  const period = value ?? 30;
  if (!Number.isSafeInteger(period) || period <= 0 || period > 1_000_000) {
    invalid(
      "Period must be a positive integer no greater than one million seconds.",
    );
  }
  return period;
}
function webCryptoHash(algorithm: OtpAlgorithm): string {
  return algorithm === "SHA1"
    ? "SHA-1"
    : algorithm === "SHA256"
    ? "SHA-256"
    : "SHA-512";
}
function parseInteger(
  value: string | null,
  fallback: number,
  max: number,
  min = 1,
): number {
  if (value === null) return fallback;
  if (!/^\d+$/.test(value)) throw new Error();
  const number = Number(value);
  if (
    !Number.isSafeInteger(number) || number < min || number > max
  ) {
    throw new Error();
  }
  return number;
}
function parseBigInt(value: string | null): bigint | undefined {
  if (value === null || !/^\d+$/.test(value)) throw new Error();
  const number = BigInt(value);
  if (number > MAX_COUNTER) throw new Error();
  return number;
}
function invalid(message: string): never {
  throw new OtpError("INVALID_INPUT", message);
}
