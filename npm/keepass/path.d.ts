import type { Database } from "./database.ts";
import type { Entry, Group } from "./metadata.ts";
/** Controls path splitting and name comparison. */
export declare class PathOptions {
    /** Separator between path segments. */
    delimiter: string;
    /** Name matching mode. */
    comparison: PathComparison;
    /**
     * Creates path options.
     *
     * @param delimiter Segment separator; defaults to `/`.
     * @param comparison Matching mode; defaults to ordinal.
     * @example
     * ```ts
     * import { PathOptions } from "@neotales/keepass";
     * const options = new PathOptions();
     * ```
     */
    constructor(delimiter?: string, comparison?: PathComparison);
    /**
     * Creates slash-delimited, case-insensitive options.
     *
     * @returns Default lookup options.
     * @example
     * ```ts
     * import { PathOptions } from "@neotales/keepass";
     * const options = PathOptions.default();
     * ```
     */
    static default(): PathOptions;
}
/** Name comparison modes for path lookup. */
export declare enum PathComparison {
    /** Compare strings exactly. */
    Ordinal = "ordinal",
    /** Compare lowercased strings. */
    CaseInsensitive = "case-insensitive"
}
/** Path parsing or tree-name validation error. */
export declare class PathError extends Error {
    /** Stable reason for the error. */
    readonly code: "empty-segment" | "invalid-name" | "missing-entry";
    /**
     * Creates a path error.
     *
     * @param code Error reason.
     * @param message Human-readable explanation.
     * @example
     * ```ts
     * import { PathError } from "@neotales/keepass";
     * const error = new PathError("missing-entry", "Entry required");
     * ```
     */
    constructor(code: "empty-segment" | "invalid-name" | "missing-entry", message: string);
}
/**
 * Finds a group by path, optionally starting with the root group name.
 *
 * @param database Database to search.
 * @param path Delimiter-separated group names; empty selects the root.
 * @param options Path options; defaults to case-insensitive slash matching.
 * @returns The matching group, or undefined.
 * @throws {PathError} For empty path segments or invalid encountered names.
 * @example
 * ```ts
 * import { findGroupByPath, type Database } from "@neotales/keepass";
 * declare const db: Database;
 * const group = findGroupByPath(db, "Personal");
 * ```
 */
export declare function findGroupByPath(database: Database, path: string, options?: PathOptions): Group | undefined;
/**
 * Finds an entry by group path and title.
 *
 * @param database Database to search.
 * @param path Delimiter-separated group names ending in an entry title.
 * @param options Path options; defaults to case-insensitive slash matching.
 * @returns The matching entry, or undefined.
 * @throws {PathError} For missing entry titles, empty segments, or invalid encountered names.
 * @example
 * ```ts
 * import { findEntryByPath, type Database } from "@neotales/keepass";
 * declare const db: Database;
 * const entry = findEntryByPath(db, "Personal/Email");
 * ```
 */
export declare function findEntryByPath(database: Database, path: string, options?: PathOptions): Entry | undefined;
/**
 * Collects entries recursively from a group selected by path.
 *
 * @param database Database to search.
 * @param path Group path; empty selects the root.
 * @param options Path options; defaults to case-insensitive slash matching.
 * @returns Entries in traversal order, or an empty array if the group is absent.
 * @throws {PathError} For empty segments or invalid encountered names.
 * @example
 * ```ts
 * import { entriesByPath, type Database } from "@neotales/keepass";
 * declare const db: Database;
 * const entries = entriesByPath(db, "Personal");
 * ```
 */
export declare function entriesByPath(database: Database, path: string, options?: PathOptions): Entry[];
export declare function validateTreeNames(group: Group, options?: PathOptions): void;
