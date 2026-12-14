/** Broad categories of KeePass operation failures. */
export type KeePassFailureKind = "truncated" | "malformed" | "unsupported" | "resource_limit" | "authentication" | "invalid_argument" | "cancelled" | "runtime" | "closed" | "not_found";
/** Stable machine-readable codes aligned with `vael:keepass` (`KEEPASS_*`). */
export type KeePassErrorCode = "KEEPASS_TRUNCATED" | "KEEPASS_MALFORMED" | "KEEPASS_UNSUPPORTED" | "KEEPASS_LIMIT" | "KEEPASS_AUTH" | "KEEPASS_INVALID" | "KEEPASS_CANCELLED" | "KEEPASS_CLOSED" | "KEEPASS_NOT_FOUND" | "KEEPASS_LOSSY" | "KEEPASS_CYCLE" | "KEEPASS_RANDOM" | "KEEPASS_INTERNAL";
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
/** Error raised by KeePass operations with a stable code and failure category. */
export declare class KeePassError extends Error {
    /** Broad category of the failure. */
    readonly kind: KeePassFailureKind;
    /** Stable machine-readable error code. */
    readonly code: KeePassErrorCode;
    /** Resource-limit details, when provided. */
    readonly limit?: KeePassLimitDetail;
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
    constructor(kind: KeePassFailureKind, message: string, options?: KeePassErrorOptions);
}
export declare function truncated(): KeePassError;
export declare function malformed(message?: string): KeePassError;
export declare function unsupported(message?: string): KeePassError;
export declare function resourceLimit(message?: string, limit?: KeePassLimitDetail): KeePassError;
export declare function authentication(message?: string): KeePassError;
export declare function invalidArgument(message?: string): KeePassError;
export declare function cancelled(): KeePassError;
export declare function closed(message?: string): KeePassError;
