/** Maximum accepted decoded block size. */
export declare const DEFAULT_MAX_PEM_BYTES = 1048576;
/** A decoded, single PEM block and the source offsets of its label and payload. */
export interface PemBlock {
    label: string;
    der: Uint8Array;
    labelStart: number;
    payloadStart: number;
    payloadEnd: number;
}
/**
 * Decodes exactly one PEM block. Lines are parsed separately; surrounding ASCII
 * whitespace is accepted. Size is bounded before parsing or base64 allocation.
 */
export declare function decodePem(input: string, options?: {
    maxBytes?: number;
    expectedLabel?: string;
}): PemBlock;
/** Encodes one DER value as a conventional PEM block with 64-column base64 lines. */
export declare function encodePem(label: string, input: Uint8Array): string;
/**
 * Checks that input contains one well-formed DER TLV tree with definite,
 * minimally encoded lengths. It does not fully validate DER canonicality:
 * primitive semantics and the ASN.1 schema are not known generically.
 */
export declare function validateDer(input: Uint8Array, options?: {
    maxBytes?: number;
}): Uint8Array;
