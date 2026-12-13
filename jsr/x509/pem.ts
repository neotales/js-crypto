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
  const fromBase64 = (Uint8Array as Base64Uint8ArrayConstructor).fromBase64;
  if (fromBase64) {
    const bytes = fromBase64.call(Uint8Array, encoded);
    if ((bytes as Base64Uint8Array).toBase64?.() !== encoded) throw new TypeError("PEM payload is not canonical base64");
    return bytes;
  }
  const binary = atob(encoded);
  if (btoa(binary) !== encoded) throw new TypeError("PEM payload is not canonical base64");
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function encodeBase64(bytes: Uint8Array): string {
  const toBase64 = (bytes as Base64Uint8Array).toBase64;
  if (toBase64) return toBase64.call(bytes);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** A decoded, single PEM block and the source offsets of its label and payload. */
export interface PemBlock {
  label: string;
  der: Uint8Array;
  labelStart: number;
  payloadStart: number;
  payloadEnd: number;
}

function maxBytesOption(maxBytes: number | undefined): number {
  const resolved = maxBytes ?? DEFAULT_MAX_PEM_BYTES;
  if (!Number.isSafeInteger(resolved) || resolved < 0) throw new RangeError("maxBytes must be a non-negative safe integer");
  return resolved;
}

/**
 * Decodes exactly one PEM block. Lines are parsed separately; surrounding ASCII
 * whitespace is accepted. Size is bounded before parsing or base64 allocation.
 */
export function decodePem(input: string, options: { maxBytes?: number } = {}): PemBlock {
  const maxBytes = maxBytesOption(options.maxBytes);
  const maxEncodedLength = Math.ceil(maxBytes / 3) * 4;
  // Permit framing and modest surrounding whitespace, but never scan arbitrarily
  // large input under a small decoded-size bound.
  if (input.length > maxEncodedLength + 1024) throw new RangeError("PEM input exceeds bounded framing size");
  const lines = input.split(/\r?\n/);
  let first = 0;
  while (first < lines.length && /^[ \t]*$/.test(lines[first])) first++;
  let last = lines.length - 1;
  while (last >= first && /^[ \t]*$/.test(lines[last])) last--;
  const header = new RegExp(`^-----BEGIN (${LABEL})-----[ \\t]*$`);
  const footer = new RegExp(`^-----END (${LABEL})-----[ \\t]*$`);
  const begin = header.exec(lines[first] ?? "");
  const end = footer.exec(lines[last] ?? "");
  if (!begin || !end || begin[1] !== end[1] || last <= first + 1) throw new TypeError("Expected one PEM block with matching labels and separate framing lines");
  const bodyLines = lines.slice(first + 1, last);
  if (bodyLines.some((line) => !line || line.length > 64 || !/^[A-Za-z0-9+/=]+$/.test(line))) {
    throw new TypeError("PEM body must contain base64 on lines of at most 64 characters");
  }
  const encodedLength = bodyLines.reduce((total, line) => total + line.length, 0);
  if (encodedLength > maxEncodedLength) throw new RangeError("PEM payload exceeds maxBytes");
  const encoded = bodyLines.join("");
  if (!encoded || encoded.length % 4 !== 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
    throw new TypeError("PEM payload is not canonical base64");
  }
  const decodedLength = encoded.length / 4 * 3 - (encoded.endsWith("==") ? 2 : encoded.endsWith("=") ? 1 : 0);
  if (decodedLength > maxBytes) throw new RangeError("PEM payload exceeds maxBytes");
  const der = decodeBase64(encoded);
  validateDer(der, { maxBytes });
  const lineOffsets: number[] = [];
  let sourceOffset = 0;
  for (const line of lines) {
    lineOffsets.push(sourceOffset);
    sourceOffset += line.length + (input.slice(sourceOffset + line.length, sourceOffset + line.length + 2) === "\r\n" ? 2 : sourceOffset + line.length < input.length ? 1 : 0);
  }
  return {
    label: begin[1],
    der,
    labelStart: lineOffsets[first] + 11,
    payloadStart: lineOffsets[first + 1],
    payloadEnd: lineOffsets[last - 1] + bodyLines[bodyLines.length - 1].length,
  };
}

/** Encodes one DER value as a conventional PEM block with 64-column base64 lines. */
export function encodePem(label: string, input: Uint8Array): string {
  if (!new RegExp(`^${LABEL}$`).test(label)) throw new TypeError("PEM label must be uppercase words");
  const der = validateDer(input);
  const encoded = encodeBase64(der);
  const lines = encoded.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
}

/**
 * Checks that input contains one well-formed DER TLV tree with definite,
 * minimally encoded lengths. It does not fully validate DER canonicality:
 * primitive semantics and the ASN.1 schema are not known generically.
 */
export function validateDer(input: Uint8Array, options: { maxBytes?: number } = {}): Uint8Array {
  const maxBytes = maxBytesOption(options.maxBytes);
  if (input.length > maxBytes) throw new RangeError("DER input exceeds maxBytes");
  const bytes = input;
  function value(start: number, limit: number, depth: number): number {
    if (depth > MAX_DER_DEPTH) throw new TypeError(`DER nesting exceeds limit at offset ${start}`);
    if (start + 2 > limit) throw new TypeError(`Invalid DER at offset ${start}`);
    let offset = start;
    const tag = bytes[offset++];
    if ((tag & 0x1f) === 0x1f) throw new TypeError(`High-tag DER is unsupported at offset ${start}`);
    const firstLength = bytes[offset++];
    let length = firstLength;
    if (firstLength & 0x80) {
      const count = firstLength & 0x7f;
      if (!count || count > 4 || offset + count > limit || bytes[offset] === 0) throw new TypeError(`Non-canonical DER length at offset ${start}`);
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + bytes[offset++];
      if (length < 128 || !Number.isSafeInteger(length)) throw new TypeError(`Non-canonical DER length at offset ${start}`);
    }
    const end = offset + length;
    if (end > limit) throw new TypeError(`Truncated DER value at offset ${start}`);
    if ((tag & 0x20) !== 0) {
      while (offset < end) offset = value(offset, end, depth + 1);
    } else {
      const redundantPositiveSign = length > 1 && bytes[offset] === 0 && !(bytes[offset + 1] & 0x80);
      const redundantNegativeSign = length > 1 && bytes[offset] === 0xff && (bytes[offset + 1] & 0x80) !== 0;
      if ((tag === 0x02 || tag === 0x0a) && (length === 0 || redundantPositiveSign || redundantNegativeSign)) throw new TypeError(`Non-canonical DER integer at offset ${start}`);
      if (tag === 0x05 && length !== 0) throw new TypeError(`Invalid DER NULL at offset ${start}`);
      if (tag === 0x03 && (length === 0 || bytes[offset] > 7)) throw new TypeError(`Invalid DER bit string at offset ${start}`);
    }
    return end;
  }
  if (!bytes.length || value(0, bytes.length, 0) !== bytes.length) throw new TypeError("DER input must contain exactly one value");
  // Uint8Array.from copies even Node Buffer inputs (whose slice() aliases).
  return Uint8Array.from(input);
}
