export type KeePassFailureKind = "truncated" | "malformed" | "unsupported" | "resource_limit" | "authentication" | "invalid_argument" | "cancelled" | "runtime";
export declare class KeePassError extends Error {
    readonly kind: KeePassFailureKind;
    constructor(kind: KeePassFailureKind, message: string, options?: ErrorOptions);
}
export declare function truncated(): KeePassError;
export declare function malformed(message?: string): KeePassError;
export declare function unsupported(message?: string): KeePassError;
export declare function resourceLimit(message?: string): KeePassError;
export declare function authentication(message?: string): KeePassError;
export declare function invalidArgument(message?: string): KeePassError;
export declare function cancelled(): KeePassError;
