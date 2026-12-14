export class PathOptions {
    delimiter;
    comparison;
    constructor(delimiter = "/", comparison = PathComparison.Ordinal) {
        this.delimiter = delimiter;
        this.comparison = comparison;
    }
    static default() {
        return new PathOptions("/", PathComparison.CaseInsensitive);
    }
}
export var PathComparison;
(function (PathComparison) {
    PathComparison["Ordinal"] = "ordinal";
    PathComparison["CaseInsensitive"] = "case-insensitive";
})(PathComparison || (PathComparison = {}));
export class PathError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.name = "PathError";
        this.code = code;
    }
}
export function findGroupByPath(database, path, options = PathOptions.default()) {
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
export function findEntryByPath(database, path, options = PathOptions.default()) {
    const segments = parse(path, options);
    if (segments.length === 0) {
        throw new PathError("missing-entry", "entry path must include an entry title");
    }
    let group = database.root;
    const start = equal(segments[0], group.name, options) ? 1 : 0;
    if (start === segments.length) {
        throw new PathError("missing-entry", "entry path must include an entry title");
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
export function entriesByPath(database, path, options = PathOptions.default()) {
    const group = findGroupByPath(database, path, options);
    if (group === undefined) {
        return [];
    }
    const result = [];
    collect(group, result, options);
    return result;
}
export function validateTreeNames(group, options = PathOptions.default()) {
    validateName(group.name, options);
    for (const entry of group.entries) {
        validateName(entry.title, options);
    }
    for (const child of group.groups) {
        validateTreeNames(child, options);
    }
}
function collect(group, result, options) {
    for (const entry of group.entries) {
        validateName(entry.title, options);
        result.push(entry);
    }
    for (const child of group.groups) {
        collect(child, result, options);
    }
}
function parse(path, options) {
    if (path.length === 0) {
        return [];
    }
    const segments = path.split(options.delimiter);
    if (segments.some((segment) => segment.length === 0)) {
        throw new PathError("empty-segment", "path cannot contain an empty segment");
    }
    return segments;
}
function validateName(name, options) {
    if (name.length === 0 || name.includes(options.delimiter)) {
        throw new PathError("invalid-name", "tree name cannot be empty or contain the delimiter");
    }
}
function equal(left, right, options) {
    return options.comparison === PathComparison.CaseInsensitive
        ? left.toLowerCase() === right.toLowerCase()
        : left === right;
}
