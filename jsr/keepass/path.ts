import type { Database } from "./database.ts";
import type { Entry, Group } from "./metadata.ts";

export class PathOptions {
  public delimiter: string;
  public comparison: PathComparison;
  public constructor(
    delimiter = "/",
    comparison: PathComparison = PathComparison.Ordinal,
  ) {
    this.delimiter = delimiter;
    this.comparison = comparison;
  }

  public static default(): PathOptions {
    return new PathOptions("/", PathComparison.CaseInsensitive);
  }
}

export enum PathComparison {
  Ordinal = "ordinal",
  CaseInsensitive = "case-insensitive",
}

export class PathError extends Error {
  public readonly code: "empty-segment" | "invalid-name" | "missing-entry";
  public constructor(
    code: "empty-segment" | "invalid-name" | "missing-entry",
    message: string,
  ) {
    super(message);
    this.name = "PathError";
    this.code = code;
  }
}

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
