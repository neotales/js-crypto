/** Maximum accepted decoded block size. */
export const DEFAULT_MAX_PEM_BYTES = 1_048_576;

/** A decoded, single PEM block and the source offsets of its label and payload. */
export interface PemBlock {
  label: string;
  der: Uint8Array;
  labelStart: number;
  payloadStart: number;
  payloadEnd: number;
}

/**
 * Decodes exactly one bounded PEM block. Surrounding ASCII whitespace is accepted;
 * additional blocks, text, malformed base64, and mismatched labels are rejected.
 */
export function decodePem(input: string, options: { maxBytes?: number } = {}): PemBlock {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_PEM_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new RangeError("maxBytes must be a non-negative safe integer");
  const match = /^([ \t\r\n]*)-----BEGIN ([A-Z0-9][A-Z0-9 ]*)-----[ \t]*\r?\n?([A-Za-z0-9+/=\r\n]+)-----END ([A-Z0-9][A-Z0-9 ]*)-----[ \t\r\n]*$/.exec(input);
  if (!match || match[2] !== match[4]) throw new TypeError("Expected one PEM block with matching labels");
  const encoded = match[3].replace(/[\r\n]/g, "");
  if (!encoded || encoded.length % 4 !== 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
    throw new TypeError("PEM payload is not canonical base64");
  }
  const estimated = encoded.length / 4 * 3 - (encoded.endsWith("==") ? 2 : encoded.endsWith("=") ? 1 : 0);
  if (estimated > maxBytes) throw new RangeError("PEM payload exceeds maxBytes");
  const binary = atob(encoded);
  const der = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  if (btoa(binary) !== encoded) throw new TypeError("PEM payload is not canonical base64");
  validateDer(der, { maxBytes });
  const labelStart = match[1].length + 11;
  const payloadStart = input.indexOf("\n", labelStart);
  return { label: match[2], der, labelStart, payloadStart: payloadStart < 0 ? labelStart : payloadStart + 1, payloadEnd: input.lastIndexOf("-----END") };
}

/**
 * Validates one complete, canonical DER value (including nested constructed
 * values). This checks encoding only; it does not interpret the ASN.1 schema.
 */
export function validateDer(input: Uint8Array, options: { maxBytes?: number } = {}): Uint8Array {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_PEM_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new RangeError("maxBytes must be a non-negative safe integer");
  if (input.length > maxBytes) throw new RangeError("DER input exceeds maxBytes");
  const bytes = input;
  function value(start: number, limit: number): number {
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
      while (offset < end) offset = value(offset, end);
      if (offset !== end) throw new TypeError(`Invalid DER contents at offset ${start}`);
    } else {
      const redundantPositiveSign = length > 1 && bytes[offset] === 0 && !(bytes[offset + 1] & 0x80);
      const redundantNegativeSign = length > 1 && bytes[offset] === 0xff && (bytes[offset + 1] & 0x80) !== 0;
      if ((tag === 0x02 || tag === 0x0a) && (length === 0 || redundantPositiveSign || redundantNegativeSign)) throw new TypeError(`Non-canonical DER integer at offset ${start}`);
      if (tag === 0x05 && length !== 0) throw new TypeError(`Invalid DER NULL at offset ${start}`);
      if (tag === 0x03 && (length === 0 || bytes[offset] > 7)) throw new TypeError(`Invalid DER bit string at offset ${start}`);
    }
    return end;
  }
  if (!bytes.length || value(0, bytes.length) !== bytes.length) throw new TypeError("DER input must contain exactly one value");
  return bytes.slice();
}
