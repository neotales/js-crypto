// Bun-hosted runtime matrix launcher. Runtime suites are bundled as browser IIFEs
// so legacy engines need neither modules nor top-level await.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// Resolve a `@neotales/<pkg>[/<subpath>]` specifier to its JSR source file,
// honouring the subpath export map instead of collapsing every subpath onto
// `<pkg>/mod.ts` (the previous bundle plugin dropped subpaths entirely).
function resolveWorkspaceSpecifier(specifier: string): string {
  const parts = specifier.split("/");
  const pkg = parts[1];
  const subpath = parts.slice(2).join("/");
  const pkgDir = join(root, `jsr/${pkg}`);
  if (!subpath) return join(pkgDir, "mod.ts");
  const manifestPath = join(pkgDir, "deno.json");
  if (existsSync(manifestPath)) {
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { exports?: unknown };
    const exportsMap = manifest.exports;
    if (typeof exportsMap === "string") return join(pkgDir, exportsMap);
    if (exportsMap && typeof exportsMap === "object") {
      const target = (exportsMap as Record<string, unknown>)[`./${subpath}`] ??
        (exportsMap as Record<string, unknown>)[subpath];
      if (typeof target === "string") return join(pkgDir, target);
      if (target && typeof target === "object") {
        const inner = (target as Record<string, unknown>).import ?? (target as Record<string, unknown>).default;
        if (typeof inner === "string") return join(pkgDir, inner);
      }
    }
  }
  const candidate = join(pkgDir, `${subpath}.ts`);
  if (existsSync(candidate)) return candidate;
  return join(pkgDir, subpath);
}
const workspacePlugin = {
  name: "workspace",
  setup(b: { onResolve: (opts: { filter: RegExp }, cb: (args: { path: string }) => { path: string }) => void }) {
    b.onResolve({ filter: /^@neotales\// }, ({ path }) => ({ path: resolveWorkspaceSpecifier(path) }));
  },
};

const lane = Bun.argv[2] ?? "";
const valid = ["bun", "async", "node", "deno", "ende", "workerd", "quickjs", "txiki", "clearscript", "jerry", "chromium", "firefox", "webkit", "vaeljs", "vaeljs-native", "vaeljs-lite", "vaeljs-lite-native"];
if (!valid.includes(lane)) throw new Error(`usage: bun eng/runtime-lane.ts <${valid.join("|")}> [crypto/<package> ...]`);
const requested = Bun.argv.slice(3).filter((x) => x !== "--");
if (requested.some((x) => !/^crypto\/(crypto|age|keepass|x509)$/.test(x))) throw new Error("selection must be crypto/<package>");
const packages = requested.length ? [...new Set(requested.map((x) => x.slice(7)))] : ["crypto", "age", "keepass", "x509"];
const root = join(import.meta.dir, "..");
const out = join(root, ".build/runtime", lane);
mkdirSync(out, { recursive: true });
const { runWeb } = await import("./runtime-web.ts");
let failures = 0;
for (const name of packages) {
  try {
    const entry = join(out, `${name}.ts`);
    const test = join(root, `test/runtime/${name}.test.ts`);
    writeFileSync(entry, lane === "async"
      ? `import { run } from ${JSON.stringify(test)};\nrun().then(first => Promise.resolve().then(() => run()).then(second => { if (!Number.isSafeInteger(first) || first <= 0 || second !== first) throw Error("async scheduling assertion count mismatch"); console.log("PASS crypto/${name} assertions=" + second); })).catch(e => { console.error(e); throw e; });\n`
      : `import { run } from ${JSON.stringify(test)};\nrun().then(n => { if (!Number.isSafeInteger(n) || n <= 0) throw Error("assertions must be positive"); console.log("PASS crypto/${name} assertions=" + n); }).catch(e => { console.error(e); throw e; });\n`);
    const browser = ["ende", "quickjs", "txiki", "jerry", "clearscript", "vaeljs", "vaeljs-native", "vaeljs-lite", "vaeljs-lite-native"].includes(lane);
    const file = browser ? await iife(entry, name) : entry;
    let command: string[];
    if (lane === "bun" || lane === "async") command = [which("bun"), file];
    else if (lane === "node") command = [which("node"), (await bundle(entry, "esm", "node", name))];
    else if (lane === "deno") command = [which("deno"), "run", "--allow-env", "--allow-read", file];
    else if (lane === "ende") command = [which("ende"), "run", "--allow-env", "--allow-read", file];
    else if (lane === "quickjs") command = [which("qjs-linux-x86_64", "qjs"), "--std", file];
    else if (lane === "txiki") command = [which("tjs"), "run", file];
    else if (lane === "jerry") command = [which("jerry"), file];
    else if (lane === "clearscript") command = [which("dotnet"), "run", "--project", join(import.meta.dir, "clearscript/ClearScriptHost.csproj"), "-c", "Release", "--", file];
    else if (lane.startsWith("vaeljs")) {
      const lite = lane.startsWith("vaeljs-lite");
      const native = lane.endsWith("-native");
      const flags = native ? ["--no-config", "--no-allow-remote", "--no-npm", "--no-node-compat", "--no-node-globals"] : ["--no-config", "--no-allow-remote", "--no-npm", "--node-globals"];
      const executable = which(lite ? "vjs-lite" : "vjs");
      await probeVaeljs(executable, flags, native, lite);
      command = [executable, ...flags, file];
    } else if (["chromium", "firefox", "webkit", "workerd"].includes(lane)) {
      await runWeb(lane, name);
      continue;
    } else throw Error(`lane adapter supplied separately: ${lane}`);
    await runChecked(command, `PASS crypto/${name} assertions=`);
  } catch (e) { failures++; console.error(`${lane} crypto/${name}: ${message(e)}`); }
}
if (failures) throw Error(`${failures}/${packages.length} selected crypto suites failed`);

async function iife(entry: string, name: string): Promise<string> {
  const dest = join(out, `${name}.iife.js`);
  const result = await Bun.build({ entrypoints: [entry], outfile: dest, format: "iife", target: "browser", packages: "bundle", plugins: [workspacePlugin] });
  if (!result.success) throw Error(result.logs.map(x => x.message).join("\n"));
  const prelude = lane === "jerry" ? 'var console={log:print,error:print,warn:print,info:print};\n' : "";
  let code = await result.outputs[0]!.text();
  if (lane === "jerry") {
    // ES2020 downlevel pass (parity with js-std jerryBundle): rewrites private
    // fields/class fields that JerryScript's parser rejects. Best-effort: if
    // typescript is unavailable the untranspiled bundle is used and the lane
    // reports the precise syntax failure.
    try {
      const ts = await import("typescript");
      code = ts.transpileModule(code, {
        compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.ESNext, removeComments: false },
        fileName: `${name}.js`,
      }).outputText;
    } catch { /* keep untranspiled bundle */ }
  }
  await Bun.write(dest, prelude + code);
  // Promise completion is explicit; no top-level await is emitted into legacy hosts.
  return dest;
}
async function bundle(entry: string, format: "esm", target: "node", name: string): Promise<string> {
  const dest = join(out, `${name}.mjs`);
  const result = await Bun.build({ entrypoints: [entry], outfile: dest, format, target, packages: "bundle", plugins: [workspacePlugin] });
  if (!result.success) throw Error(result.logs.map(x => x.message).join("\n"));
  await Bun.write(dest, result.outputs[0]!);
  return dest;
}
function which(bin: string, fallback?: string): string {
  const path = Bun.which(bin) ?? (fallback ? Bun.which(fallback) : null);
  if (!path) { const why = `${bin}${fallback ? ` (or ${fallback})` : ""} is not on PATH`; console.error(`not run ${lane}: ${why}`); throw Error(`missing tool: ${why}`); }
  return path;
}
async function runChecked(cmd: string[], marker: string | null): Promise<void> {
  const child = Bun.spawn(cmd, { cwd: root, stdout: "pipe", stderr: "pipe" });
  const timer = setTimeout(() => child.kill(), 60_000);
  const [code, stdout, stderr] = await Promise.all([child.exited, new Response(child.stdout).text(), new Response(child.stderr).text()]); clearTimeout(timer);
  const lines = `${stdout}\n${stderr}`; process.stdout.write(stdout); process.stderr.write(stderr);
  const matches = marker === null ? [] : lines.split(/\r?\n/).filter(x => x.startsWith(marker));
  if (code !== 0 || (marker !== null && (matches.length !== 1 || !/^PASS crypto\/(crypto|age|keepass|x509) assertions=[1-9]\d*$/.test(matches[0])))) throw Error(`host verification failed: exit=${code}; expected exactly ${marker ?? "successful probe"}`);
}
async function probeVaeljs(executable: string, flags: string[], native: boolean, lite: boolean): Promise<void> {
 const file = join(out,"vaeljs-probe.ts");
  if (!native) writeFileSync(file, `import { strict as assert } from "node:assert"; import { get } from "vael:env"; if(typeof process!=="object"||typeof Buffer!=="function") throw Error("Node globals missing"); assert.equal(typeof get,"function");`);
 else writeFileSync(file, `import { get } from "vael:env"; if(typeof process!=="undefined"||typeof Buffer!=="undefined") throw Error("Node globals leaked"); if(typeof get!=="function") throw Error("vael:env missing");`);
  await runChecked([executable, ...flags, file], null);
  if (native) {
    writeFileSync(file, `import "node:assert"; throw Error("node:* import unexpectedly loaded");`);
    const child = Bun.spawn([executable, ...flags, file], { cwd: root, stdout: "pipe", stderr: "pipe" });
    const timeout = new Promise<never>((_, reject) => setTimeout(() => { child.kill(); reject(new Error(`${lite ? "VaelJS Lite" : "VaelJS"} negative probe timed out after 10000ms`)); }, 10_000));
    const result = await Promise.race([Promise.all([child.exited, new Response(child.stderr).text()]), timeout]);
    const [code, stderr] = result;
    if (code === 0 || !/node:assert.*(?:disabled|not allowed|requires node compatibility)|node compatibility.*disabled/i.test(stderr)) throw Error(`${lite ? "native VaelJS Lite" : "native VaelJS"} did not specifically reject node:assert (exit ${code}): ${stderr}`);
  }
}
function message(e: unknown): string { return e instanceof Error ? e.message : String(e); }
