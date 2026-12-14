/** Maximum accepted decoded block size. */
export declare const DEFAULT_MAX_PEM_BYTES = 1048576;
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
export declare function decodePem(input: string, options?: {
    maxBytes?: number;
    expectedLabel?: string;
}): PemBlock;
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
export declare function encodePem(label: string, input: Uint8Array): string;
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
export declare function validateDer(input: Uint8Array, options?: {
    maxBytes?: number;
}): Uint8Array;
