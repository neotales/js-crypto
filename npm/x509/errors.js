/**
 * Domain error for X.509/PEM/PQ/OpenSSH failures. Extends `TypeError` so
 * existing `instanceof TypeError` validation checks continue to hold.
 */
export class X509Error extends TypeError {
    /** Stable error code identifying the failure. */
    code;
    /**
     * Creates a domain error.
     *
     * @param code Stable error code.
     * @param message Description of the failure.
     * @param options Standard error options, including an optional cause.
     * @example
     * ```ts
     * import { X509Error } from "@neotales/x509";
     * const error = new X509Error("X509_FORMAT", "Invalid certificate");
     * ```
     */
    constructor(code, message, options) {
        super(message, options);
        this.name = "X509Error";
        this.code = code;
    }
}
/** PEM-specific error (code `PEM_*`). */
export class PemError extends X509Error {
    /**
     * Creates a PEM format error.
     *
     * @param message Description of the failure.
     * @param options Standard error options, including an optional cause.
     * @example
     * ```ts
     * import { PemError } from "@neotales/x509";
     * const error = new PemError("Invalid PEM");
     * ```
     */
    constructor(message, options) {
        super("PEM_FORMAT", message, options);
        this.name = "PemError";
    }
}
