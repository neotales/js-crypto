export class KeePassError extends Error {
    kind;
    constructor(kind, message, options) {
        super(message, options);
        this.name = "KeePassError";
        this.kind = kind;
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
export function resourceLimit(message = "KDBX resource limit exceeded") {
    return new KeePassError("resource_limit", message);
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
