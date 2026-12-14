/** SSH public-key algorithm names supported by the X.509 wire converters. */
export type SshX509KeyType = "x509v3-ssh-rsa" | "x509v3-ecdsa-sha2-nistp256" | "x509v3-ssh-ed25519";
/** RFC 6187 certificate and OCSP collections, retained byte-for-byte. */
export interface Rfc6187PublicKey {
    /** SSH algorithm name matching the first certificate. */
    keyType: SshX509KeyType;
    /** Certificate chain entries as DER bytes, leaf first. */
    certificates: Uint8Array[];
    /** OCSP response bytes, no more numerous than certificates. */
    ocspResponses: Uint8Array[];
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
export declare function certificateToLegacySshWire(input: Uint8Array | string): Uint8Array;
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
export declare function certificateFromLegacySshWire(input: Uint8Array): Uint8Array;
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
export declare function certificateChainToRfc6187Wire(value: Rfc6187PublicKey): Uint8Array;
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
export declare function certificateChainFromRfc6187Wire(input: Uint8Array): Rfc6187PublicKey;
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
export declare function certificateToAuthorizedKey(input: Uint8Array | string): string;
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
export declare function certificateFromAuthorizedKey(line: string): Uint8Array;
