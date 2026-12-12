/** SSH public-key algorithm names supported by the X.509 wire converters. */
export type SshX509KeyType = "x509v3-ssh-rsa" | "x509v3-ecdsa-sha2-nistp256" | "x509v3-ssh-ed25519";
/** RFC 6187 certificate and OCSP collections, retained byte-for-byte. */
export interface Rfc6187PublicKey {
    keyType: SshX509KeyType;
    certificates: Uint8Array[];
    ocspResponses: Uint8Array[];
}
/**
 * Encodes one DER/PEM certificate using the repository's legacy two-SSH-string
 * frame (algorithm name, certificate). This is not RFC 6187's chain/OCSP frame.
 */
export declare function certificateToLegacySshWire(input: Uint8Array | string): Uint8Array;
/** Decodes the legacy two-string frame, rejecting trailing bytes and type mismatch. */
export declare function certificateFromLegacySshWire(input: Uint8Array): Uint8Array;
/** Encodes RFC 6187's certificate chain followed by its optional OCSP response list. */
export declare function certificateChainToRfc6187Wire(value: Rfc6187PublicKey): Uint8Array;
/** Decodes RFC 6187 framing without validating trust, chain links, or OCSP semantics. */
export declare function certificateChainFromRfc6187Wire(input: Uint8Array): Rfc6187PublicKey;
/** Formats the legacy wire value as `key-type base64`, without comment or newline. */
export declare function certificateToAuthorizedKey(input: Uint8Array | string): string;
/** Parses an authorized-key line and returns its exact original DER certificate. */
export declare function certificateFromAuthorizedKey(line: string): Uint8Array;
