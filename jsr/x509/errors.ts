/** Stable error codes for `@neotales/x509` (aligned with `X509_*`, plus legacy OpenSSH codes). */
export type X509ErrorCode =
  | "X509_FORMAT" | "X509_LIMIT" | "X509_UNSUPPORTED" | "X509_INVALID" | "X509_SIGNATURE"
  | "PEM_FORMAT" | "PEM_LIMIT"
  | "INVALID_FORMAT" | "LIMIT_EXCEEDED" | "UNSUPPORTED_ALGORITHM" | "INVALID_POLICY"
  | "POLICY_REJECTED" | "INVALID_SIGNATURE";

/**
 * Domain error for X.509/PEM/PQ/OpenSSH failures. Extends `TypeError` so
 * existing `instanceof TypeError` validation checks continue to hold.
 */
export class X509Error extends TypeError {
  readonly code: X509ErrorCode;
  constructor(code: X509ErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "X509Error";
    this.code = code;
  }
}

/** PEM-specific error (code `PEM_*`). */
export class PemError extends X509Error {
  constructor(message: string, options?: ErrorOptions) {
    super("PEM_FORMAT", message, options);
    this.name = "PemError";
  }
}
