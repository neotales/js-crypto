export interface NpmImport {
  packageName: string;
  version: string;
  subpath: string;
}

const exactVersion = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

/**
 * Parse an npm import-map target whose import key must name that exact package
 * path. Dependencies are emitted at the package root; subpaths remain import
 * paths and are not npm dependency names.
 */
export function parseNpmImport(importName: string, specifier: string): NpmImport {
  if (!specifier.startsWith("npm:")) throw new Error(`Not an npm import: ${specifier}`);

  const target = specifier.slice(4);
  const packageMatch =
    /^(?:(@[a-z0-9._~-]+\/[a-z0-9._~-]+)|([a-z0-9._~-]+))@([^/]+)(?:\/(.*))?$/.exec(target);
  if (!packageMatch) throw new Error(`Expected an exactly pinned npm import: ${specifier}`);

  const packageName = packageMatch[1] ?? packageMatch[2];
  const version = packageMatch[3];
  const subpath = packageMatch[4] ?? "";
  if (!exactVersion.test(version)) {
    throw new Error(`Expected an exactly pinned npm import: ${specifier}`);
  }
  if (
    subpath !== "" && subpath.split("/").some((part) =>
      !/^[A-Za-z0-9._~-]+$/.test(part) || part === "." || part === ".."
    )
  ) {
    throw new Error(`Invalid npm import subpath: ${specifier}`);
  }
  if (importName !== packageName + (subpath ? `/${subpath}` : "")) {
    throw new Error(`npm import key must match its package path: ${importName} -> ${specifier}`);
  }
  return { packageName, version, subpath };
}

export function packageDependencies(
  imports: Record<string, string> = {},
  localSiblings: Record<string, string> = {},
  workspaceDependencies: readonly string[] = [],
): Record<string, string> {
  const dependencies: Record<string, string> = {};
  for (const [importName, specifier] of Object.entries(imports)) {
    if (!specifier.startsWith("npm:")) continue;
    const parsed = parseNpmImport(importName, specifier);
    const siblingVersion = localSiblings[parsed.packageName];
    if (siblingVersion !== undefined && parsed.version !== siblingVersion) {
      throw new Error(
        `Local sibling ${parsed.packageName} must use workspace version ${siblingVersion}`,
      );
    }
    const previous = dependencies[parsed.packageName];
    if (previous !== undefined && previous !== parsed.version) {
      throw new Error(`Conflicting pinned versions for ${parsed.packageName}`);
    }
    dependencies[parsed.packageName] = parsed.version;
  }
  for (const packageName of workspaceDependencies) {
    const version = localSiblings[packageName];
    if (version === undefined) {
      throw new Error(`Workspace dependency is not a local sibling: ${packageName}`);
    }
    const previous = dependencies[packageName];
    if (previous !== undefined && previous !== version) {
      throw new Error(`Local sibling ${packageName} must use workspace version ${version}`);
    }
    dependencies[packageName] = version;
  }
  return dependencies;
}
