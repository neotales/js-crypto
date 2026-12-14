/** Stable error codes for `@neotales/age` (aligned with `vael:age`, plus legacy aliases). */
export type AgeErrorCode =
  | "AGE_INVALID_INPUT" | "AGE_UNSUPPORTED_CAPABILITY" | "AGE_ABORTED"
  | "AGE_IDENTITY" | "AGE_RECIPIENT" | "AGE_UNSUPPORTED" | "AGE_FORMAT"
  | "AGE_IDENTITY_MISMATCH" | "AGE_AUTH" | "AGE_DETACHED" | "AGE_LIMIT"
  | "AGE_RANDOM" | "AGE_INTERNAL" | "AGE_CLOSED";

/** Stable capability and input errors surfaced by this wrapper. */
export class AgeError extends Error {
  readonly code: AgeErrorCode;
  constructor(code: AgeErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "AgeError";
    this.code = code;
  }
}

/** Map an upstream/unknown failure onto a structured `AgeError`. */
export function ageErrorFrom(code: AgeErrorCode, message: string, cause: unknown): AgeError {
  if (cause instanceof AgeError) return cause;
  return new AgeError(code, message, cause);
}
