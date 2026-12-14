/**
 * Domain error for X.509/PEM/PQ/OpenSSH failures. Extends `TypeError` so
 * existing `instanceof TypeError` validation checks continue to hold.
 */
export class X509Error extends TypeError {
    code;
    constructor(code, message, options) {
        super(message, options);
        this.name = "X509Error";
        this.code = code;
    }
}
/** PEM-specific error (code `PEM_*`). */
export class PemError extends X509Error {
    constructor(message, options) {
        super("PEM_FORMAT", message, options);
        this.name = "PemError";
    }
}
