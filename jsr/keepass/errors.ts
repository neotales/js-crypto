export type KeePassFailureKind =
  | "truncated"
  | "malformed"
  | "unsupported"
  | "resource_limit"
  | "authentication"
  | "invalid_argument"
  | "cancelled"
  | "runtime";

export class KeePassError extends Error {
  public readonly kind: KeePassFailureKind;

  public constructor(kind: KeePassFailureKind, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "KeePassError";
    this.kind = kind;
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
): KeePassError {
  return new KeePassError("resource_limit", message);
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
