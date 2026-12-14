const KIND_TO_CODE = {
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
    kind;
    /** Stable machine-readable error code. */
    code;
    /** Resource-limit details, when provided. */
    limit;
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
    constructor(kind, message, options) {
        super(message, options);
        this.name = "KeePassError";
        this.kind = kind;
        this.code = options?.code ?? KIND_TO_CODE[kind];
        if (options?.limit !== undefined)
            this.limit = options.limit;
    }
}
export function truncated() {
    return new KeePassError("truncated", "input ended unexpectedly");
}
export function malformed(message = "malformed KDBX input") {
    return new KeePassError("malformed", message);
}
export function unsupported(message = "unsupported KDBX feature") {
    return new KeePassError("unsupported", message);
}
export function resourceLimit(message = "KDBX resource limit exceeded", limit) {
    return new KeePassError("resource_limit", message, limit ? { limit } : undefined);
}
export function authentication(message = "KDBX authentication failed") {
    return new KeePassError("authentication", message);
}
export function invalidArgument(message = "invalid KeePass argument") {
    return new KeePassError("invalid_argument", message);
}
export function cancelled() {
    return new KeePassError("cancelled", "KDBX operation cancelled");
}
export function closed(message = "database is closed") {
    return new KeePassError("closed", message);
}
