import "reflect-metadata";
import { X509Certificate } from "@peculiar/x509";

/** Public, parsed X.509 certificate metadata. This does not establish trust. */
export interface CertificateInfo {
  /** Certificate subject distinguished name. */
  subject: string;
  /** Certificate issuer distinguished name. */
  issuer: string;
  /** Hexadecimal serial number. */
  serialNumber: string;
  /** Validity start date, copied from the certificate. */
  notBefore: Date;
  /** Validity end date, copied from the certificate. */
  notAfter: Date;
  /** Signature algorithm reported by the certificate. */
  signatureAlgorithm: string;
}

function certificate(input: Uint8Array | string): X509Certificate {
  if (typeof input === "string") return new X509Certificate(input);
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
export function parseCertificate(input: Uint8Array | string): CertificateInfo {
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
export function certificateToPem(input: Uint8Array | string): string {
  return certificate(input).toString("pem");
}

/** Converts PEM text or DER bytes to DER bytes; does not validate trust. */
export function certificateToDer(input: Uint8Array | string): Uint8Array {
  return new Uint8Array(certificate(input).rawData);
}

/** Returns lowercase SHA-256 hex of the certificate DER; does not validate trust. */
export async function certificateSha256(input: Uint8Array | string): Promise<string> {
  const der = certificateToDer(input);
  const digest = await crypto.subtle.digest("SHA-256", der.slice().buffer as ArrayBuffer);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

