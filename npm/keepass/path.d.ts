import type { Database } from "./database.ts";
import type { Entry, Group } from "./metadata.ts";
export declare class PathOptions {
    delimiter: string;
    comparison: PathComparison;
    constructor(delimiter?: string, comparison?: PathComparison);
    static default(): PathOptions;
}
export declare enum PathComparison {
    Ordinal = "ordinal",
    CaseInsensitive = "case-insensitive"
}
export declare class PathError extends Error {
    readonly code: "empty-segment" | "invalid-name" | "missing-entry";
    constructor(code: "empty-segment" | "invalid-name" | "missing-entry", message: string);
}
export declare function findGroupByPath(database: Database, path: string, options?: PathOptions): Group | undefined;
export declare function findEntryByPath(database: Database, path: string, options?: PathOptions): Entry | undefined;
export declare function entriesByPath(database: Database, path: string, options?: PathOptions): Entry[];
export declare function validateTreeNames(group: Group, options?: PathOptions): void;
