/** Error with a stable machine-readable `code`. */
export class CryptoError extends Error {
    code;
    constructor(code, message, options) {
        super(message, options);
        this.name = "CryptoError";
        this.code = code;
    }
}
