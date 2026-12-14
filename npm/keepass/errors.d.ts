export type KeePassFailureKind = "truncated" | "malformed" | "unsupported" | "resource_limit" | "authentication" | "invalid_argument" | "cancelled" | "runtime" | "closed" | "not_found";
/** Stable machine-readable codes aligned with `vael:keepass` (`KEEPASS_*`). */
export type KeePassErrorCode = "KEEPASS_TRUNCATED" | "KEEPASS_MALFORMED" | "KEEPASS_UNSUPPORTED" | "KEEPASS_LIMIT" | "KEEPASS_AUTH" | "KEEPASS_INVALID" | "KEEPASS_CANCELLED" | "KEEPASS_CLOSED" | "KEEPASS_NOT_FOUND" | "KEEPASS_LOSSY" | "KEEPASS_CYCLE" | "KEEPASS_RANDOM" | "KEEPASS_INTERNAL";
export interface KeePassLimitDetail {
    limit: string;
    requested?: number;
    maximum?: number;
}
export interface KeePassErrorOptions extends ErrorOptions {
    code?: KeePassErrorCode;
    limit?: KeePassLimitDetail;
}
export declare class KeePassError extends Error {
    readonly kind: KeePassFailureKind;
    readonly code: KeePassErrorCode;
    readonly limit?: KeePassLimitDetail;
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
