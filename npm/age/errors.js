/** Stable capability and input errors surfaced by this wrapper. */
export class AgeError extends Error {
    /** Machine-readable category of the failure. */
    code;
    /**
     * Construct an age error with an optional underlying cause.
     *
     * @param code Machine-readable failure category.
     * @param message Human-readable description.
     * @param cause Optional underlying error.
     * @example
     * ```ts
     * import { AgeError } from "@neotales/age";
     * const error = new AgeError("AGE_INVALID_INPUT", "Invalid input");
     * ```
     */
    constructor(code, message, cause) {
        super(message, cause !== undefined ? { cause } : undefined);
        this.name = "AgeError";
        this.code = code;
    }
}
/**
 * Map an upstream/unknown failure onto a structured `AgeError`.
 *
 * @param code Category to use unless the cause is already an `AgeError`.
 * @param message Description to use for a newly created error.
 * @param cause Underlying failure or an existing `AgeError`.
 * @returns The existing age error or a new error retaining the cause.
 */
export function ageErrorFrom(code, message, cause) {
    if (cause instanceof AgeError)
        return cause;
    return new AgeError(code, message, cause);
}
