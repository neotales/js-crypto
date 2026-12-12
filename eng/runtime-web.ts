import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
const targets = ["crypto", "age", "keepass", "x509"];
const hosts = ["chromium", "firefox", "webkit", "workerd"];

export async function runWeb(lane: string, target: string): Promise<void> {
  if (!hosts.includes(lane) || !targets.includes(target)) {
    throw new Error(`unsupported web target ${lane}/${target}`);
  }
  const dir = join(root, ".build", "web", lane, target);
  mkdirSync(dir, { recursive: true });
  const entry = join(dir, "entry.ts");
  writeFileSync(entry, `import { run } from ${JSON.stringify(join(root, `test/runtime/${target}.test.ts`))};\nconst count=await run(); if(!Number.isSafeInteger(count)||count<=0) throw Error("assertion count must be positive"); console.log("PASS crypto/${target} assertions="+count); globalThis.__webResult={count};\n`);
  const built = await Bun.build({
    entrypoints: [entry],
    outfile: join(dir, "suite.js"),
    format: "esm",
    target: "browser",
    packages: "bundle",
  });
  if (!built.success) throw new Error(built.logs.map((item) => item.message).join("\n") || "web bundle failed");
  await Bun.write(join(dir, "suite.js"), built.outputs[0]!);
  if (lane === "workerd") return runWorkerd(dir, target);
  return runBrowser(lane, dir, target);
}

async function runBrowser(lane: string, dir: string, target: string): Promise<void> {
  let playwright: typeof import("playwright");
  try {
    playwright = await import("playwright");
  } catch (error) {
    return notRun(lane, `Playwright is unavailable: ${message(error)}`);
  }
  const launcher = playwright[lane as "chromium" | "firefox" | "webkit"];
  const server = serve(dir);
  const options: { headless: boolean; timeout: number; executablePath?: string } = { headless: true, timeout: 20_000 };
  if (lane === "chromium") {
    const configured = process.env.CHROMIUM;
    const system = Bun.which("chromium");
    const executablePath = configured || system || undefined;
    if (executablePath) options.executablePath = executablePath;
  }
  let browser: Awaited<ReturnType<typeof launcher.launch>> | undefined;
  const pageErrors: string[] = [];
  try {
    browser = await launcher.launch(options);
    const page = await browser.newPage();
    page.on("pageerror", (error) => pageErrors.push(error.message));
    await page.goto(`http://127.0.0.1:${server.port}/`, { waitUntil: "load", timeout: 20_000 });
    await page.waitForFunction(() => (globalThis as any).__webResult?.count > 0, null, { timeout: 20_000 });
    const count = await page.evaluate(() => (globalThis as any).__webResult.count as number);
    if (pageErrors.length) throw new Error(`browser page error: ${pageErrors.join("; ")}`);
    if (!Number.isSafeInteger(count) || count <= 0) throw new Error("browser reported invalid assertion count");
    console.log(`PASS crypto/${target} assertions=${count}`);
  } catch (error) {
    if (pageErrors.length) throw new Error(`browser page error: ${pageErrors.join("; ")}`, { cause: error });
    if (/Executable doesn't exist|browserType\.launch:.*(not found|install|missing dependencies)|Host system is missing dependencies|Host system is missing dependencies to run browsers|cannot open shared object file|Library not loaded|error while loading shared libraries/i.test(message(error))) {
      return notRun(lane, `Playwright browser is unavailable: ${message(error)}`);
    }
    throw error;
  } finally {
    if (browser) await bounded(browser.close(), 5_000);
    server.stop(true);
  }
}

function serve(dir: string) {
  return Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const path = new URL(request.url).pathname;
      if (path === "/") return new Response('<!doctype html><script type="module" src="/suite.js"></script>', { headers: { "content-type": "text/html" } });
      if (path === "/suite.js") return new Response(Bun.file(join(dir, "suite.js")), { headers: { "content-type": "text/javascript" } });
      return new Response("not found", { status: 404 });
    },
  });
}

async function runWorkerd(dir: string, target: string): Promise<void> {
  const bin = Bun.which("workerd");
  if (!bin) return notRun("workerd", "workerd is not on PATH");
  const token = crypto.randomUUID();
  writeFileSync(join(dir, "worker.js"), `export default { async fetch(){ try { await import("./suite.js"); return new Response(JSON.stringify({token:${JSON.stringify(token)},target:${JSON.stringify(target)},count:globalThis.__webResult?.count??null})); } catch(e) { return new Response(String(e?.stack ?? e),{status:500}); } } };\n`);
  writeFileSync(join(dir, "config.capnp"), `using Workerd = import "/workerd/workerd.capnp";\nconst config :Workerd.Config = (services = [(name = "main", worker = .worker)], sockets = [(name = "http", address = "127.0.0.1:19083", http = (), service = "main")]);\nconst worker :Workerd.Worker = (compatibilityDate = "2026-11-10", modules = [(name = "worker.js", esModule = embed "worker.js"), (name = "suite.js", esModule = embed "suite.js")]);\n`);
  const child = Bun.spawn([bin, "serve", join(dir, "config.capnp")], { cwd: dir, stdout: "pipe", stderr: "pipe" });
  try {
    const response = await waitResponse(`http://127.0.0.1:19083/?run=${token}`, 20_000);
    const body = await readBounded(response, 4096);
    if (!response.ok) throw new Error(`workerd returned ${response.status}: ${body}`);
    const result = JSON.parse(body);
    if (result?.token !== token || result?.target !== target || !Number.isSafeInteger(result?.count) || result.count <= 0) {
      throw new Error(`workerd response did not match this run and target: ${body}`);
    }
    console.log(`PASS crypto/${target} assertions=${result.count}`);
  } finally {
    child.kill();
    await bounded(child.exited, 5_000).catch(() => undefined);
  }
}

async function waitResponse(url: string, timeout: number): Promise<Response> {
  const end = Date.now() + timeout;
  let last: unknown;
  while (Date.now() < end) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(1_000) });
      if (response.ok || response.status >= 400) return response;
    }
    catch (error) { last = error; await Bun.sleep(100); }
  }
  throw new Error(`workerd did not respond: ${message(last)}`);
}

function bounded<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([promise, new Promise<T>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`cleanup timed out after ${ms}ms`)), ms);
  })]).finally(() => { if (timer !== undefined) clearTimeout(timer); });
}
async function readBounded(response: Response, maxBytes: number): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) throw new Error(`workerd response exceeded ${maxBytes} bytes`);
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const body = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { body.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(body);
}
function message(error: unknown): string { return error instanceof Error ? error.message : String(error); }
function notRun(lane: string, why: string): never {
  console.error(`not run ${lane}: ${why}`);
  throw new Error(`not run ${lane}`);
}
