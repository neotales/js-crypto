/** Stable error codes for `@neotales/crypto` (aligned with `vael:crypto`). */
export type CryptoErrorCode =
  | "CRYPTO_KEY"
  | "CRYPTO_IV"
  | "CRYPTO_AUTH"
  | "CRYPTO_FORMAT"
  | "CRYPTO_LIMIT"
  | "CRYPTO_CLOSED"
  | "CRYPTO_RANDOM"
  | "CRYPTO_BACKEND"
  | "CRYPTO_DETACHED"
  | "CRYPTO_SHAMIR_DUPLICATE"
  | "CRYPTO_SHAMIR_LENGTH"
  | "CRYPTO_SHAMIR_SHARED"
  | "DOTNET_ENVELOPE_INVALID"
  | "DOTNET_ENVELOPE_BACKEND";

/** Error with a stable machine-readable `code`. */
export class CryptoError extends Error {
  /** Stable machine-readable error code. */
  readonly code: CryptoErrorCode;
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
  constructor(code: CryptoErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "CryptoError";
    this.code = code;
  }
}
