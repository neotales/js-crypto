import { base64Decode, base64Encode } from "./text.ts";
import { PemError, X509Error } from "./errors.ts";

/** Maximum accepted decoded block size. */
export const DEFAULT_MAX_PEM_BYTES = 1_048_576;
const MAX_DER_DEPTH = 64;
const LABEL = "[A-Z0-9](?:[A-Z0-9 -]*[A-Z0-9])?";
type Base64Uint8Array = Uint8Array & {
  toBase64?: () => string;
};
type Base64Uint8ArrayConstructor = Uint8ArrayConstructor & {
  fromBase64?: (input: string) => Uint8Array;
};

function decodeBase64(encoded: string): Uint8Array {
  try {
    return base64Decode(encoded);
  } catch {
    throw new PemError("PEM payload is not canonical base64");
  }
}

function encodeBase64(bytes: Uint8Array): string {
  return base64Encode(bytes);
}

/** A decoded, single PEM block and the source offsets of its label and payload. */
export interface PemBlock {
  /** PEM label. */
  label: string;
  /** Decoded DER bytes. */
  der: Uint8Array;
  /** Label start offset in the input string. */
  labelStart: number;
  /** Payload start offset in the input string. */
  payloadStart: number;
  /** Exclusive payload end offset in the input string. */
  payloadEnd: number;
}

function maxBytesOption(maxBytes: number | undefined): number {
  const resolved = maxBytes ?? DEFAULT_MAX_PEM_BYTES;
  if (!Number.isSafeInteger(resolved) || resolved < 0) {
    throw new RangeError("maxBytes must be a non-negative safe integer");
  }
  return resolved;
}

/**
 * Decodes exactly one PEM block. Lines are parsed separately; surrounding ASCII
 * whitespace is accepted. Size is bounded before parsing or base64 allocation.
 *
 * @param input PEM text containing a single block.
 * @param options Optional decoded size limit and expected label.
 * @returns Decoded block and source offsets.
 * @throws {PemError} If framing, label, base64, or DER is invalid.
 * @throws {RangeError} If the size limit is invalid or exceeded.
 * @example
 * ```ts
 * import { decodePem } from "@neotales/x509/pem";
 * const block = decodePem("-----BEGIN DATA-----\nAgEB\n-----END DATA-----");
 * ```
 */
export function decodePem(
  input: string,
  options: { maxBytes?: number; expectedLabel?: string } = {},
): PemBlock {
  const maxBytes = maxBytesOption(options.maxBytes);
  const maxEncodedLength = Math.ceil(maxBytes / 3) * 4;
  // Permit framing and modest surrounding whitespace, but never scan arbitrarily
  // large input under a small decoded-size bound.
  if (input.length > maxEncodedLength + 1024) {
    throw new RangeError("PEM input exceeds bounded framing size");
  }
  const lines = input.split(/\r?\n/);
  let first = 0;
  while (first < lines.length && /^[ \t]*$/.test(lines[first])) first++;
  let last = lines.length - 1;
  while (last >= first && /^[ \t]*$/.test(lines[last])) last--;
  const header = new RegExp(`^-----BEGIN (${LABEL})-----[ \\t]*$`);
  const footer = new RegExp(`^-----END (${LABEL})-----[ \\t]*$`);
  const begin = header.exec(lines[first] ?? "");
  const end = footer.exec(lines[last] ?? "");
  if (!begin || !end || begin[1] !== end[1] || last <= first + 1) {
    throw new PemError(
      "Expected one PEM block with matching labels and separate framing lines",
    );
  }
  if (
    options.expectedLabel !== undefined && begin[1] !== options.expectedLabel
  ) throw new PemError("PEM label does not match expectedLabel");
  const bodyLines = lines.slice(first + 1, last);
  if (
    bodyLines.some((line) =>
      !line || line.length > 64 || !/^[A-Za-z0-9+/=]+$/.test(line)
    )
  ) {
    throw new PemError(
      "PEM body must contain base64 on lines of at most 64 characters",
    );
  }
  const encodedLength = bodyLines.reduce(
    (total, line) => total + line.length,
    0,
  );
  if (encodedLength > maxEncodedLength) {
    throw new RangeError("PEM payload exceeds maxBytes");
  }
  const encoded = bodyLines.join("");
  if (
    !encoded || encoded.length % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      encoded,
    )
  ) {
    throw new PemError("PEM payload is not canonical base64");
  }
  const decodedLength = encoded.length / 4 * 3 -
    (encoded.endsWith("==") ? 2 : encoded.endsWith("=") ? 1 : 0);
  if (decodedLength > maxBytes) {
    throw new RangeError("PEM payload exceeds maxBytes");
  }
  const der = decodeBase64(encoded);
  try {
    validateDer(der, { maxBytes });
  } catch (e) {
    if (e instanceof RangeError) throw e;
    throw new PemError(e instanceof Error ? e.message : "Invalid DER");
  }
  const lineOffsets: number[] = [];
  let sourceOffset = 0;
  for (const line of lines) {
    lineOffsets.push(sourceOffset);
    sourceOffset += line.length +
      (input.slice(
          sourceOffset + line.length,
          sourceOffset + line.length + 2,
        ) === "\r\n"
        ? 2
        : sourceOffset + line.length < input.length
        ? 1
        : 0);
  }
  return {
    label: begin[1],
    der,
    labelStart: lineOffsets[first] + 11,
    payloadStart: lineOffsets[first + 1],
    payloadEnd: lineOffsets[last - 1] + bodyLines[bodyLines.length - 1].length,
  };
}

/**
 * Encodes one DER value as a conventional PEM block with 64-column base64 lines.
 *
 * @param label Uppercase PEM label.
 * @param input One DER value.
 * @returns PEM text.
 * @throws {PemError} If the label is invalid.
 * @throws {X509Error} With code `X509_FORMAT` if the DER is invalid.
 * @throws {RangeError} If the DER exceeds the default size limit.
 * @example
 * ```ts
 * import { encodePem } from "@neotales/x509/pem";
 * const pem = encodePem("DATA", new Uint8Array([2, 1, 1]));
 * ```
 */
export function encodePem(label: string, input: Uint8Array): string {
  if (!new RegExp(`^${LABEL}$`).test(label)) {
    throw new PemError("PEM label must be uppercase words");
  }
  const der = validateDer(input);
  const encoded = encodeBase64(der);
  const lines = encoded.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${
    lines.join("\n")
  }\n-----END ${label}-----`;
}

/**
 * Checks that input contains one well-formed DER TLV tree with definite,
 * minimally encoded lengths. It does not fully validate DER canonicality:
 * primitive semantics and the ASN.1 schema are not known generically.
 *
 * @param input DER bytes.
 * @param options Optional maximum input size in bytes.
 * @returns A copy of the validated bytes.
 * @throws {RangeError} If the limit is invalid or exceeded.
 * @throws {X509Error} With code `X509_FORMAT` for malformed or unsupported DER.
 * @example
 * ```ts
 * import { validateDer } from "@neotales/x509/pem";
 * const bytes = validateDer(new Uint8Array([2, 1, 1]));
 * ```
 */
export function validateDer(
  input: Uint8Array,
  options: { maxBytes?: number } = {},
): Uint8Array {
  const maxBytes = maxBytesOption(options.maxBytes);
  if (input.length > maxBytes) {
    throw new RangeError("DER input exceeds maxBytes");
  }
  const bytes = input;
  function value(start: number, limit: number, depth: number): number {
    if (depth > MAX_DER_DEPTH) {
      throw new X509Error(
        "X509_FORMAT",
        `DER nesting exceeds limit at offset ${start}`,
      );
    }
    if (start + 2 > limit) {
      throw new X509Error("X509_FORMAT", `Invalid DER at offset ${start}`);
    }
    let offset = start;
    const tag = bytes[offset++];
    if ((tag & 0x1f) === 0x1f) {
      throw new X509Error(
        "X509_FORMAT",
        `High-tag DER is unsupported at offset ${start}`,
      );
    }
    const firstLength = bytes[offset++];
    let length = firstLength;
    if (firstLength & 0x80) {
      const count = firstLength & 0x7f;
      if (
        !count || count > 4 || offset + count > limit || bytes[offset] === 0
      ) {
        throw new X509Error(
          "X509_FORMAT",
          `Non-canonical DER length at offset ${start}`,
        );
      }
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + bytes[offset++];
      if (length < 128 || !Number.isSafeInteger(length)) {
        throw new X509Error(
          "X509_FORMAT",
          `Non-canonical DER length at offset ${start}`,
        );
      }
    }
    const end = offset + length;
    if (end > limit) {
      throw new X509Error(
        "X509_FORMAT",
        `Truncated DER value at offset ${start}`,
      );
    }
    if ((tag & 0x20) !== 0) {
      while (offset < end) offset = value(offset, end, depth + 1);
    } else {
      const redundantPositiveSign = length > 1 && bytes[offset] === 0 &&
        !(bytes[offset + 1] & 0x80);
      const redundantNegativeSign = length > 1 && bytes[offset] === 0xff &&
        (bytes[offset + 1] & 0x80) !== 0;
      if (
        (tag === 0x02 || tag === 0x0a) &&
        (length === 0 || redundantPositiveSign || redundantNegativeSign)
      ) {
        throw new X509Error(
          "X509_FORMAT",
          `Non-canonical DER integer at offset ${start}`,
        );
      }
      if (tag === 0x05 && length !== 0) {
        throw new X509Error(
          "X509_FORMAT",
          `Invalid DER NULL at offset ${start}`,
        );
      }
      if (tag === 0x03 && (length === 0 || bytes[offset] > 7)) {
        throw new X509Error(
          "X509_FORMAT",
          `Invalid DER bit string at offset ${start}`,
        );
      }
    }
    return end;
  }
  if (!bytes.length || value(0, bytes.length, 0) !== bytes.length) {
    throw new X509Error(
      "X509_FORMAT",
      "DER input must contain exactly one value",
    );
  }
  // Uint8Array.from copies even Node Buffer inputs (whose slice() aliases).
  return Uint8Array.from(input);
}
