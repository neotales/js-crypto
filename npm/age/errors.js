/** Stable capability and input errors surfaced by this wrapper. */
export class AgeError extends Error {
    code;
    constructor(code, message, cause) {
        super(message, cause !== undefined ? { cause } : undefined);
        this.name = "AgeError";
        this.code = code;
    }
}
/** Map an upstream/unknown failure onto a structured `AgeError`. */
export function ageErrorFrom(code, message, cause) {
    if (cause instanceof AgeError)
        return cause;
    return new AgeError(code, message, cause);
}
