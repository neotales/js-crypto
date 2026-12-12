// Drives the portable source suites against generated npm twins. Outputs and
// generated entries stay under ignored .build/runtime.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const lane = Bun.argv[2] ?? "";
const valid = ["bun", "async", "node", "deno", "ende", "workerd", "quickjs", "txiki", "clearscript", "jerry", "chromium", "firefox", "webkit", "vaeljs", "vaeljs-native", "matrix"];
if (!valid.includes(lane)) throw new Error(`usage: bun eng/runtime-lane.ts <${valid.join("|")}> [crypto/<package> ...]`);
const filters = Bun.argv.slice(3).filter((x) => x !== "--");
if (filters.some((x) => !/^crypto\/(crypto|age|keepass|x509)$/.test(x))) throw new Error("selection must be crypto/<package>");
const packages = filters.length ? [...new Set(filters.map((x) => x.slice(7)))] : ["crypto", "age", "keepass", "x509"];
const targets = ["crypto", "age", "keepass", "x509"];
if (lane === "matrix") {
  let failed = false;
  for (const target of targets) {
    const child = Bun.spawn(["bun", import.meta.path, "bun", `crypto/${target}`], { stdout: "inherit", stderr: "inherit" });
    if (await child.exited !== 0) failed = true;
  }
  if (failed) throw new Error("matrix failed");
  process.exit(0);
}
const root = join(import.meta.dir, "..");
const out = join(root, ".build/runtime", lane);
mkdirSync(out, { recursive: true });
for (const target of packages) {
  const test = join(root, `test/runtime/${target}.test.ts`);
  const entry = join(out, `${target}.ts`);
  writeFileSync(entry, `import { run } from ${JSON.stringify(test)};\ntry { const n=await run(); if(!Number.isSafeInteger(n)||n<=0) throw new Error("assertion count must be positive"); console.log("PASS crypto/${target} assertions="+n); } catch(e) { console.error("FAIL crypto/${target}", e); throw e; }\n`);
  let cmd: string[];
  if (lane === "bun") cmd = ["bun", entry];
  else if (lane === "async") cmd = ["bun", entry];
  else if (lane === "node") {
    const built = join(out, `${target}.mjs`);
    const result = await Bun.build({ entrypoints: [entry], outfile: built, format: "esm", target: "node", packages: "external" });
    if (!result.success) throw new Error(result.logs.map((x) => x.message).join("\n"));
    await Bun.write(built, result.outputs[0]);
    cmd = ["node", built];
  } else if (lane === "deno") cmd = ["deno", "run", "--allow-read", "--allow-env", entry];
  else if (lane === "vaeljs" || lane === "vaeljs-native") {
    const built = join(out, `${target}-bundle.mjs`);
    const result = await Bun.build({
      entrypoints: [entry], outfile: built, format: "esm", target: "bun",
      packages: "bundle", external: ["node:*"],
    });
    if (!result.success) throw new Error(result.logs.map((x) => x.message).join("\n"));
    await Bun.write(built, result.outputs[0]);
    const probe = join(out, `${target}-probe.mjs`);
    // Separate, explicit host-contract proof; native rejects node:* and has no
    // injected Node globals, while the compatibility lane requires both.
    writeFileSync(probe, lane === "vaeljs"
      ? `if(typeof process!=="object") throw Error("process missing"); const m=await import("node:crypto"); if(typeof m.createHash!=="function") throw Error("node:crypto unavailable");`
      : `if(typeof process!=="undefined") throw Error("process global present"); let rejected=false; try { await import("node:crypto"); } catch { rejected=true; } if(!rejected) throw Error("node:crypto import unexpectedly succeeded");`);
    const flags = lane === "vaeljs"
      ? ["--no-config", "--no-allow-remote", "--no-npm", "--node-globals"]
      : ["--no-config", "--no-allow-remote", "--no-npm", "--no-node-compat", "--no-node-globals"];
    await execute(["vjs", ...flags, probe]);
    cmd = ["vjs", ...flags, built];
  } else throw new Error(`not run ${lane}: adapter is not yet connected for this runtime`);
  await execute(cmd);
}

async function execute(command: string[]) {
  const child = Bun.spawn(command, { cwd: root, stdout: "inherit", stderr: "inherit" });
  const timer = setTimeout(() => child.kill(), 60_000);
  const code = await child.exited;
  clearTimeout(timer);
  if (code !== 0) throw new Error(`${command[0]} exited ${code}`);
}
