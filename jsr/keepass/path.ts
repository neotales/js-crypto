import type { Database } from "./database.ts";
import type { Entry, Group } from "./metadata.ts";

/** Controls path splitting and name comparison. */
export class PathOptions {
  /** Separator between path segments. */
  public delimiter: string;
  /** Name matching mode. */
  public comparison: PathComparison;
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
  public constructor(
    delimiter = "/",
    comparison: PathComparison = PathComparison.Ordinal,
  ) {
    this.delimiter = delimiter;
    this.comparison = comparison;
  }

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
  public static default(): PathOptions {
    return new PathOptions("/", PathComparison.CaseInsensitive);
  }
}

/** Name comparison modes for path lookup. */
export enum PathComparison {
  /** Compare strings exactly. */
  Ordinal = "ordinal",
  /** Compare lowercased strings. */
  CaseInsensitive = "case-insensitive",
}

/** Path parsing or tree-name validation error. */
export class PathError extends Error {
  /** Stable reason for the error. */
  public readonly code: "empty-segment" | "invalid-name" | "missing-entry";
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
  public constructor(
    code: "empty-segment" | "invalid-name" | "missing-entry",
    message: string,
  ) {
    super(message);
    this.name = "PathError";
    this.code = code;
  }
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
export function findGroupByPath(
  database: Database,
  path: string,
  options: PathOptions = PathOptions.default(),
): Group | undefined {
  const segments = parse(path, options);
  let group = database.root;
  const start = segments.length > 0 && equal(segments[0], group.name, options)
    ? 1
    : 0;
  for (const segment of segments.slice(start)) {
    const child = group.groups.find((candidate) => {
      validateName(candidate.name, options);
      return equal(candidate.name, segment, options);
    });
    if (child === undefined) {
      return undefined;
    }
    group = child;
  }
  return group;
}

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
export function findEntryByPath(
  database: Database,
  path: string,
  options: PathOptions = PathOptions.default(),
): Entry | undefined {
  const segments = parse(path, options);
  if (segments.length === 0) {
    throw new PathError(
      "missing-entry",
      "entry path must include an entry title",
    );
  }
  let group = database.root;
  const start = equal(segments[0], group.name, options) ? 1 : 0;
  if (start === segments.length) {
    throw new PathError(
      "missing-entry",
      "entry path must include an entry title",
    );
  }
  for (const segment of segments.slice(start, -1)) {
    const child = group.groups.find((candidate) => {
      validateName(candidate.name, options);
      return equal(candidate.name, segment, options);
    });
    if (child === undefined) {
      return undefined;
    }
    group = child;
  }
  const title = segments[segments.length - 1];
  return group.entries.find((entry) => {
    validateName(entry.title, options);
    return equal(entry.title, title, options);
  });
}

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
export function entriesByPath(
  database: Database,
  path: string,
  options: PathOptions = PathOptions.default(),
): Entry[] {
  const group = findGroupByPath(database, path, options);
  if (group === undefined) {
    return [];
  }
  const result: Entry[] = [];
  collect(group, result, options);
  return result;
}

export function validateTreeNames(
  group: Group,
  options: PathOptions = PathOptions.default(),
): void {
  validateName(group.name, options);
  for (const entry of group.entries) {
    validateName(entry.title, options);
  }
  for (const child of group.groups) {
    validateTreeNames(child, options);
  }
}

function collect(group: Group, result: Entry[], options: PathOptions): void {
  for (const entry of group.entries) {
    validateName(entry.title, options);
    result.push(entry);
  }
  for (const child of group.groups) {
    collect(child, result, options);
  }
}

function parse(path: string, options: PathOptions): string[] {
  if (path.length === 0) {
    return [];
  }
  const segments = path.split(options.delimiter);
  if (segments.some((segment) => segment.length === 0)) {
    throw new PathError(
      "empty-segment",
      "path cannot contain an empty segment",
    );
  }
  return segments;
}

function validateName(name: string, options: PathOptions): void {
  if (name.length === 0 || name.includes(options.delimiter)) {
    throw new PathError(
      "invalid-name",
      "tree name cannot be empty or contain the delimiter",
    );
  }
}

function equal(left: string, right: string, options: PathOptions): boolean {
  return options.comparison === PathComparison.CaseInsensitive
    ? left.toLowerCase() === right.toLowerCase()
    : left === right;
}
