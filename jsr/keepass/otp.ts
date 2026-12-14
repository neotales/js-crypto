import { hmacSha1, hmacSha256, hmacSha512 } from "@neotales/crypto";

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

/** Parameter-object form accepted by {@link verifyHotp} (secret may be Base32 text). */
export interface HotpParams extends OtpOptions {
  readonly secret: Uint8Array | string;
  readonly counter: bigint | number;
}
/** Parameter-object form accepted by {@link verifyTotp}; `timeMs` is Unix milliseconds, `timestamp` (vael:keepass style) is Unix seconds. */
export interface TotpParams extends TotpOptions {
  readonly secret: Uint8Array | string;
  readonly timeMs?: number;
  readonly timestamp?: number;
}

/** Validation failure with a stable code and value-free message. */
export class OtpError extends Error {
  readonly code: "INVALID_INPUT" | "INVALID_URI" | "CRYPTO_UNAVAILABLE" | "KEEPASS_INVALID" | "KEEPASS_MALFORMED";
  constructor(code: OtpError["code"], message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "OtpError";
    this.code = code;
  }
}

const MAX_COUNTER = (1n << 64n) - 1n;
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function hmacSync(algorithm: OtpAlgorithm, secret: Uint8Array, message: Uint8Array): Uint8Array {
  try {
    return algorithm === "SHA1" ? hmacSha1(secret, message)
      : algorithm === "SHA256" ? hmacSha256(secret, message)
      : hmacSha512(secret, message);
  } catch (cause) {
    throw new OtpError("CRYPTO_UNAVAILABLE", "HMAC operation failed.", cause);
  }
}

/**
 * Computes an RFC 4226 HOTP value synchronously using `@neotales/crypto`
 * pure-JS HMAC (no WebCrypto, Node, or Vael builtin probing, so it behaves
 * identically on every runtime). Counter must be an unsigned 64-bit integer.
 */
export function hotp(
  secret: Uint8Array,
  counter: bigint,
  options: OtpOptions = {},
): string {
  return generateHotp(secret, counter, options, false);
}

function generateHotp(
  secret: Uint8Array,
  counter: bigint,
  options: OtpOptions,
  allowSteam: boolean,
): string {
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
  const message = counterBytes(counter);
  let mac: Uint8Array | undefined;
  try {
    mac = hmacSync(algorithm, secret, message);
    return formatMac(mac, digits, encoder);
  } finally {
    message.fill(0);
    mac?.fill(0);
  }
}

function counterBytes(counter: bigint): Uint8Array {
  const message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, counter, false);
  return message;
}

function formatMac(mac: Uint8Array, digits: number, encoder: OtpEncoder): string {
  const offset = mac[mac.length - 1] & 0x0f;
  const binary = ((mac[offset] & 0x7f) << 24) | ((mac[offset + 1] & 0xff) << 16) | ((mac[offset + 2] & 0xff) << 8) | (mac[offset + 3] & 0xff);
  return formatCode(binary, digits, encoder);
}

/**
 * Computes an RFC 6238 TOTP value at the supplied Unix time in milliseconds.
 * Period defaults to 30 seconds, digits to 6, and algorithm to SHA1. No clock
 * is read; timestamps before the Unix epoch are rejected.
 */
export function totp(
  secret: Uint8Array,
  timeMs: number,
  options: TotpOptions = {},
): string {
  const period = checkPeriod(options.period);
  const encoder = checkEncoder(options.encoder);
  const digits = options.digits ?? (encoder === "steam" ? 5 : 6);
  if (encoder === "steam" && digits !== 5) invalid("Steam codes require exactly five characters.");
  if (encoder === "standard") checkDigits(digits);
  if (!Number.isSafeInteger(timeMs) || timeMs < 0) {
    invalid("Time must be a non-negative safe integer in Unix milliseconds.");
  }
  return generateHotp(secret, BigInt(Math.floor(timeMs / (period * 1000))), { ...options, digits, encoder }, true);
}

function codesEqual(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

function secretBytesOf(value: Uint8Array | string): Uint8Array {
  return typeof value === "string" ? decodeOtpSecret(value) : value;
}

/**
 * Verifies an HOTP code within a forward `lookahead` (default 0, max 10).
 * Accepts `(code, secret, counter, options?)` or the parameter-object form
 * `(code, params, lookahead?)`.
 */
export function verifyHotp(code: string, secret: Uint8Array, counter: bigint | number, options?: OtpOptions & { lookahead?: number }): boolean;
export function verifyHotp(code: string, params: HotpParams, lookahead?: number): boolean;
export function verifyHotp(code: string, secretOrParams: Uint8Array | HotpParams, counterOrLookahead?: bigint | number, options?: OtpOptions & { lookahead?: number }): boolean {
  if (typeof code !== "string") return false;
  let secret: Uint8Array; let counter: bigint; let opts: OtpOptions & { lookahead?: number } = {};
  // Only a secret decoded here from Base32 text is owned by this call and
  // wiped on exit; caller-supplied Uint8Array secrets are never modified.
  let ownedSecret: Uint8Array | undefined;
  if (secretOrParams instanceof Uint8Array) {
    secret = secretOrParams;
    counter = typeof counterOrLookahead === "bigint" ? counterOrLookahead : BigInt(counterOrLookahead ?? 0);
    opts = options ?? {};
  } else {
    secret = secretBytesOf(secretOrParams.secret);
    if (typeof secretOrParams.secret === "string") ownedSecret = secret;
    counter = typeof secretOrParams.counter === "bigint" ? secretOrParams.counter : BigInt(secretOrParams.counter);
    opts = { ...secretOrParams, lookahead: typeof counterOrLookahead === "number" ? counterOrLookahead : (secretOrParams as { lookahead?: number }).lookahead };
  }
  try {
    const lookahead = opts.lookahead ?? 0;
    if (!Number.isSafeInteger(lookahead) || lookahead < 0 || lookahead > 10) invalid("Lookahead must be an integer from 0 through 10.");
    for (let i = 0; i <= lookahead; i++) {
      const c = counter + BigInt(i);
      if (c > MAX_COUNTER) break;
      if (codesEqual(code, generateHotp(secret, c, opts, false))) return true;
    }
    return false;
  } finally {
    ownedSecret?.fill(0);
  }
}

/**
 * Verifies a TOTP code within a +/- `window` of period steps (default 1, max 5).
 * Accepts `(code, secret, timeMs, options?)`, `(code, secret, timeMs, window?)`,
 * or the parameter-object form `(code, params, window?)` where `params.timeMs`
 * is Unix milliseconds and `params.timestamp` is Unix seconds (vael:keepass style).
 */
export function verifyTotp(code: string, secret: Uint8Array, timeMs: number, options?: TotpOptions & { window?: number }): boolean;
export function verifyTotp(code: string, secret: Uint8Array, timeMs: number, window?: number): boolean;
export function verifyTotp(code: string, params: TotpParams, window?: number): boolean;
export function verifyTotp(code: string, secretOrParams: Uint8Array | TotpParams, timeMsOrWindow?: number, optionsOrWindow?: (TotpOptions & { window?: number }) | number): boolean {
  if (typeof code !== "string") return false;
  let secret: Uint8Array; let timeMs: number; let opts: TotpOptions & { window?: number } = {};
  let ownedSecret: Uint8Array | undefined;
  if (secretOrParams instanceof Uint8Array) {
    secret = secretOrParams;
    timeMs = timeMsOrWindow ?? 0;
    opts = typeof optionsOrWindow === "number" ? { window: optionsOrWindow } : (optionsOrWindow ?? {});
  } else {
    secret = secretBytesOf(secretOrParams.secret);
    if (typeof secretOrParams.secret === "string") ownedSecret = secret;
    if (secretOrParams.timeMs !== undefined) timeMs = secretOrParams.timeMs;
    else if (secretOrParams.timestamp !== undefined) timeMs = secretOrParams.timestamp * 1000;
    else timeMs = typeof timeMsOrWindow === "number" ? timeMsOrWindow : 0;
    opts = { ...secretOrParams, window: typeof timeMsOrWindow === "number" && secretOrParams.timeMs === undefined && secretOrParams.timestamp === undefined ? optionsOrWindow as number : (typeof optionsOrWindow === "number" ? optionsOrWindow : (secretOrParams as { window?: number }).window) };
    if (typeof timeMsOrWindow === "number" && (secretOrParams.timeMs !== undefined || secretOrParams.timestamp !== undefined)) opts.window = timeMsOrWindow;
  }
  try {
    const windowSteps = opts.window ?? 1;
    if (!Number.isSafeInteger(windowSteps) || windowSteps < 0 || windowSteps > 5) invalid("Window must be an integer from 0 through 5.");
    const period = checkPeriod(opts.period);
    if (!Number.isSafeInteger(timeMs) || timeMs < 0) invalid("Time must be a non-negative safe integer in Unix milliseconds.");
    const step = Math.floor(timeMs / (period * 1000));
    for (let d = -windowSteps; d <= windowSteps; d++) {
      const c = step + d;
      if (c < 0) continue;
      if (codesEqual(code, generateHotp(secret, BigInt(c), opts, true))) return true;
    }
    return false;
  } finally {
    ownedSecret?.fill(0);
  }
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
  try {
    validateSecret(bytes);
  } catch (error) {
    bytes.fill(0);
    throw error;
  }
  return bytes;
}


function formDecode(value: string): string {
  return decodeURIComponent(value.replaceAll("+", " "));
}

function parseQuery(query: string): Map<string, string> {
  const params = new Map<string, string>();
  for (const pair of query.split("&")) {
    if (pair.length === 0) continue;
    const eq = pair.indexOf("=");
    const key = formDecode(eq < 0 ? pair : pair.slice(0, eq));
    const value = formDecode(eq < 0 ? "" : pair.slice(eq + 1));
    if (params.has(key)) throw new Error();
    params.set(key, value);
  }
  return params;
}

/** Parses a strictly validated otpauth://hotp or otpauth://totp URI (pure JS, no `URL`). */
export function parseOtpUri(input: string): OtpUri {
  try {
    if (typeof input !== "string" || input.length === 0) throw new Error();
    if (/[\x00-\x20\x7f\\#]/.test(input)) throw new Error();
    const schemeEnd = input.indexOf("://");
    if (schemeEnd < 0 || input.slice(0, schemeEnd).toLowerCase() !== "otpauth") throw new Error();
    const rest = input.slice(schemeEnd + 3);
    const slash = rest.indexOf("/");
    if (slash < 0) throw new Error();
    const typeRaw = rest.slice(0, slash).toLowerCase();
    if (typeRaw !== "hotp" && typeRaw !== "totp") throw new Error();
    const after = rest.slice(slash + 1);
    const q = after.indexOf("?");
    if (q < 0) throw new Error();
    const rawLabel = after.slice(0, q);
    if (!rawLabel || rawLabel.includes("/")) throw new Error();
    const params = parseQuery(after.slice(q + 1));
    const secretText = params.get("secret");
    const labelParts = rawLabel.split(":");
    if (labelParts.length > 2) throw new Error();
    const labelIssuer = labelParts.length === 2 ? decodeURIComponent(labelParts[0]) : undefined;
    const label = decodeURIComponent(labelParts[labelParts.length - 1]);
    if (!secretText || !label || label.includes("/") || !/^[\x20-\x7e]+$/.test(label)) throw new Error();
    const issuer = params.get("issuer");
    const account = label;
    if (!account || (labelIssuer !== undefined && !labelIssuer) ||
      (issuer !== undefined && (!issuer || (labelIssuer !== undefined && issuer !== labelIssuer)))) throw new Error();
    const algorithm = params.has("algorithm") ? checkAlgorithm(params.get("algorithm") as OtpAlgorithm) : undefined;
    const type = typeRaw as OtpUri["type"];
    const encoder = params.has("encoder") ? parseEncoder(params.get("encoder")!) : undefined;
    const digits = params.has("digits") ? parseInteger(params.get("digits") ?? null, 6, 8, encoder === "steam" ? 5 : 6) : undefined;
    const counter = type === "hotp" ? parseBigInt(params.get("counter") ?? null) : undefined;
    const period = type === "totp" ? parseInteger(params.get("period") ?? null, 30, 1_000_000) : undefined;
    const image = params.get("image");
    for (const key of params.keys()) {
      if (!["secret", "issuer", "algorithm", "digits", "counter", "period", "image", "encoder"].includes(key)) throw new Error();
    }
    if (!secretText || (type === "hotp" && (counter === undefined || params.has("period") || encoder === "steam")) || (type === "totp" && params.has("counter"))) throw new Error();
    if (image !== undefined && (!image || !/^[\x21-\x7e]+$/.test(image))) throw new Error();
    if (encoder === "steam" && (type !== "totp" || (digits !== undefined && digits !== 5))) throw new Error();
    if (encoder !== "steam" && digits === 5) throw new Error();
    decodeOtpSecret(secretText).fill(0);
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

/** Serializes validated OTP fields to a canonical, percent-encoded otpauth URI (pure JS, no `URLSearchParams`). */
export function formatOtpUri(otp: OtpUri): string {
  try {
    if (!otp || !["hotp", "totp"].includes(otp.type) || typeof otp.label !== "string" || !otp.label.trim() ||
      !/^[\x20-\x7e]+$/.test(otp.label) || otp.label.includes("/") ||
      (otp.issuer !== undefined && (!otp.issuer || !/^[\x20-\x7e]+$/.test(otp.issuer))) ||
      (otp.type === "hotp" ? otp.counter === undefined || otp.period !== undefined || otp.encoder === "steam" : otp.counter !== undefined)) throw new Error();
    if (typeof otp.secret !== "string") throw new Error();
    const decodedSecret = decodeOtpSecret(otp.secret);
    let secret: string;
    try {
      secret = encodeOtpSecret(decodedSecret);
    } finally {
      decodedSecret.fill(0);
    }
    const algorithm = otp.algorithm === undefined ? undefined : checkAlgorithm(otp.algorithm);
    const encoder = otp.encoder === undefined ? undefined : checkEncoder(otp.encoder);
    const digits = otp.digits === undefined ? undefined : checkDigits(otp.digits, encoder === "steam");
    const period = otp.period === undefined ? undefined : checkPeriod(otp.period);
    if (otp.type === "totp" && encoder === "steam" && (digits ?? 5) !== 5) throw new Error();
    if (otp.type === "totp" && encoder !== "steam" && digits === 5) throw new Error();
    if (otp.image !== undefined && (!otp.image || !/^[\x21-\x7e]+$/.test(otp.image))) throw new Error();
    if (otp.type === "hotp" && (typeof otp.counter !== "bigint" || otp.counter < 0n || otp.counter > MAX_COUNTER)) throw new Error();
    const encodeLabelPart = (value: string) => encodeURIComponent(value).replaceAll(":", "%3A");
    const label = otp.issuer ? `${encodeLabelPart(otp.issuer)}:${encodeLabelPart(otp.label)}` : encodeLabelPart(otp.label);
    const pairs: Array<[string, string]> = [["secret", secret]];
    if (otp.issuer) pairs.push(["issuer", otp.issuer]);
    if (algorithm) pairs.push(["algorithm", algorithm]);
    if (digits !== undefined) pairs.push(["digits", String(digits)]);
    if (otp.type === "hotp") pairs.push(["counter", String(otp.counter)]);
    if (period !== undefined) pairs.push(["period", String(period)]);
    if (otp.image !== undefined) pairs.push(["image", otp.image]);
    if (encoder !== undefined) pairs.push(["encoder", encoder]);
    const query = pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
    return `otpauth://${otp.type}/${label}?${query}`;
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
