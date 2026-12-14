/** Error with a stable machine-readable `code`. */
export class CryptoError extends Error {
    /** Stable machine-readable error code. */
    code;
    /**
     * Construct a cryptographic error.
     *
     * @param code Stable error code.
     * @param message Human-readable description.
     * @param options Optional error cause.
     * @example
     * ```ts
     * import { CryptoError } from "@neotales/crypto";
     * const error = new CryptoError("CRYPTO_KEY", "Invalid key.");
     * ```
     */
    constructor(code, message, options) {
        super(message, options);
        this.name = "CryptoError";
        this.code = code;
    }
}
