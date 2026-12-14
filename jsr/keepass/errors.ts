/** Broad categories of KeePass operation failures. */
export type KeePassFailureKind =
  | "truncated"
  | "malformed"
  | "unsupported"
  | "resource_limit"
  | "authentication"
  | "invalid_argument"
  | "cancelled"
  | "runtime"
  | "closed"
  | "not_found";

/** Stable machine-readable codes aligned with `vael:keepass` (`KEEPASS_*`). */
export type KeePassErrorCode =
  | "KEEPASS_TRUNCATED"
  | "KEEPASS_MALFORMED"
  | "KEEPASS_UNSUPPORTED"
  | "KEEPASS_LIMIT"
  | "KEEPASS_AUTH"
  | "KEEPASS_INVALID"
  | "KEEPASS_CANCELLED"
  | "KEEPASS_CLOSED"
  | "KEEPASS_NOT_FOUND"
  | "KEEPASS_LOSSY"
  | "KEEPASS_CYCLE"
  | "KEEPASS_RANDOM"
  | "KEEPASS_INTERNAL";

/** Details of a resource limit that prevented an operation. */
export interface KeePassLimitDetail {
  /** Name of the limit. */
  limit: string;
  /** Requested amount, when available. */
  requested?: number;
  /** Maximum permitted amount, when available. */
  maximum?: number;
}

/** Optional error code, limit details, and cause. */
export interface KeePassErrorOptions extends ErrorOptions {
  /** Override for the default code associated with the failure kind. */
  code?: KeePassErrorCode;
  /** Resource-limit details, when applicable. */
  limit?: KeePassLimitDetail;
}

const KIND_TO_CODE: Record<KeePassFailureKind, KeePassErrorCode> = {
  truncated: "KEEPASS_TRUNCATED",
  malformed: "KEEPASS_MALFORMED",
  unsupported: "KEEPASS_UNSUPPORTED",
  resource_limit: "KEEPASS_LIMIT",
  authentication: "KEEPASS_AUTH",
  invalid_argument: "KEEPASS_INVALID",
  cancelled: "KEEPASS_CANCELLED",
  runtime: "KEEPASS_INTERNAL",
  closed: "KEEPASS_CLOSED",
  not_found: "KEEPASS_NOT_FOUND",
};

/** Error raised by KeePass operations with a stable code and failure category. */
export class KeePassError extends Error {
  /** Broad category of the failure. */
  public readonly kind: KeePassFailureKind;
  /** Stable machine-readable error code. */
  public readonly code: KeePassErrorCode;
  /** Resource-limit details, when provided. */
  public readonly limit?: KeePassLimitDetail;

  /**
   * Creates a KeePass error.
   *
   * @param kind Broad failure category used to select the default code.
   * @param message Human-readable description.
   * @param options Optional code, limit details, and cause.
   * @example
   * ```ts
   * import { KeePassError } from "@neotales/keepass";
   * const error = new KeePassError("malformed", "Invalid input");
   * ```
   */
  public constructor(
    kind: KeePassFailureKind,
    message: string,
    options?: KeePassErrorOptions,
  ) {
    super(message, options);
    this.name = "KeePassError";
    this.kind = kind;
    this.code = options?.code ?? KIND_TO_CODE[kind];
    if (options?.limit !== undefined) this.limit = options.limit;
  }
}

export function truncated(): KeePassError {
  return new KeePassError("truncated", "input ended unexpectedly");
}

export function malformed(message = "malformed KDBX input"): KeePassError {
  return new KeePassError("malformed", message);
}

export function unsupported(
  message = "unsupported KDBX feature",
): KeePassError {
  return new KeePassError("unsupported", message);
}

export function resourceLimit(
  message = "KDBX resource limit exceeded",
  limit?: KeePassLimitDetail,
): KeePassError {
  return new KeePassError(
    "resource_limit",
    message,
    limit ? { limit } : undefined,
  );
}

export function authentication(
  message = "KDBX authentication failed",
): KeePassError {
  return new KeePassError("authentication", message);
}

export function invalidArgument(
  message = "invalid KeePass argument",
): KeePassError {
  return new KeePassError("invalid_argument", message);
}

export function cancelled(): KeePassError {
  return new KeePassError("cancelled", "KDBX operation cancelled");
}

export function closed(message = "database is closed"): KeePassError {
  return new KeePassError("closed", message);
}
