import "reflect-metadata";
import { X509Certificate } from "@peculiar/x509";
function certificate(input) {
    if (typeof input === "string")
        return new X509Certificate(input);
    const copy = Uint8Array.from(input);
    const parsed = new X509Certificate(copy.buffer);
    const der = new Uint8Array(parsed.rawData);
    if (der.length !== copy.length || der.some((byte, index) => byte !== copy[index])) {
        throw new TypeError("Certificate DER input contains trailing or non-canonical data");
    }
    return parsed;
}
/**
 * Parses DER bytes or PEM text into a snapshot of public certificate fields.
 * Parsing does not verify a signature, chain, revocation status, or trust.
 */
export function parseCertificate(input) {
    const parsed = certificate(input);
    return {
        subject: parsed.subject,
        issuer: parsed.issuer,
        serialNumber: parsed.serialNumber,
        notBefore: new Date(parsed.notBefore),
        notAfter: new Date(parsed.notAfter),
        signatureAlgorithm: parsed.signatureAlgorithm.name,
    };
}
/** Converts DER bytes or PEM text to canonical PEM; does not validate trust. */
export function certificateToPem(input) {
    return certificate(input).toString("pem");
}
/** Converts PEM text or DER bytes to DER bytes; does not validate trust. */
export function certificateToDer(input) {
    return new Uint8Array(certificate(input).rawData);
}
/** Returns lowercase SHA-256 hex of the certificate DER; does not validate trust. */
export async function certificateSha256(input) {
    const der = certificateToDer(input);
    const digest = await crypto.subtle.digest("SHA-256", der.slice().buffer);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
