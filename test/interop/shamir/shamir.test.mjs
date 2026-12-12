import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { test } from "node:test";

const sourceRoot = process.env.DN_LIB_ROOT;
if (!sourceRoot) throw new Error("DN_LIB_ROOT must point to the dn-lib checkout.");
const pin = "2bd3108166c8725275011b49ffeb10cb6aac1d3f";
const repoRoot = fileURLToPath(new URL("../../..", import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), "shamir-interop-"));

let dotnet;
let js;
test.before(() => {
  try {
    const env = {
      ...process.env,
      DOTNET_CLI_HOME: join(scratch, "dotnet-home"),
      NUGET_PACKAGES: join(scratch, "nuget"),
      DOTNET_CLI_TELEMETRY_OPTOUT: "1",
      DOTNET_NOLOGO: "1",
      DOTNET_GENERATE_ASPNET_CERTIFICATE: "false",
    };
    const run = (command, args, input) => execFileSync(command, args, {
      cwd: scratch,
      encoding: "utf8",
      input,
      stdio: ["pipe", "pipe", "pipe"],
      env,
    });
    const sourceArchive = execFileSync("git", ["-C", sourceRoot, "archive", pin, "crypto/Crypto/src/ShamirSecretSharing.cs", "crypto/Crypto/src/ShamirShare.cs"], { encoding: "buffer" });
    execFileSync("tar", ["-x", "-C", scratch], { input: sourceArchive });
    const project = join(scratch, "Interop.csproj");
    const program = join(scratch, "Program.cs");
    writeFileSync(project, `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net11.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup>
</Project>`);
    writeFileSync(program, `using System.Text.Json;
using Neotales.Crypto;

var input = JsonDocument.Parse(Console.In.ReadToEnd()).RootElement;
var operation = input.GetProperty("operation").GetString();
if (operation == "split") {
    var secret = Convert.FromBase64String(input.GetProperty("secret").GetString()!);
    var shares = ShamirSecretSharing.Split(secret, input.GetProperty("threshold").GetInt32(), input.GetProperty("count").GetInt32());
    Console.Write(JsonSerializer.Serialize(shares.Select(s => new { index = s.Index, value = Convert.ToBase64String(s.Value) })));
} else if (operation == "combine") {
    var shares = input.GetProperty("shares").EnumerateArray().Select(s => new ShamirShare((byte)s.GetProperty("index").GetInt32(), Convert.FromBase64String(s.GetProperty("value").GetString()!)));
    Console.Write(JsonSerializer.Serialize(Convert.ToBase64String(ShamirSecretSharing.Combine(shares))));
} else {
    throw new ArgumentException("Unknown operation.");
}`);
    run("dotnet", ["build", project, "--nologo", "--verbosity", "quiet"]);
    const assembly = join(scratch, "bin", "Debug", "net11.0", "Interop.dll");
    dotnet = (value) => JSON.parse(run("dotnet", [assembly], JSON.stringify(value)));
  } catch (error) {
    rmSync(scratch, { recursive: true, force: true });
    throw error;
  }
});

test.before(async () => {
  js = await import(pathToFileURL(join(repoRoot, "npm/crypto/mod.js")));
});

const synthetic = Uint8Array.from([0x53, 0x48, 0x41, 0x4d, 0x49, 0x52, 0x2d, 0x54, 0x45, 0x53, 0x54]);
const expected = Buffer.from(synthetic).toString("base64");
const jsonShares = (shares) => shares.map(({ index, value }) => ({ index, value: Buffer.from(value).toString("base64") }));

test("JavaScript and pinned .NET Shamir split/combine agree for synthetic 2/3 and 3/5 sets", () => {
  for (const [threshold, count, selections] of [
    [2, 3, [[0, 1], [0, 2], [1, 2]]],
    [3, 5, [[0, 1, 2], [0, 2, 4], [1, 3, 4]]],
  ]) {
    const jsShares = js.shamirSplit(synthetic, threshold, count, (length) => Uint8Array.from({ length }, (_, i) => (i * 43 + 17) & 255));
    const dotnetShares = dotnet({ operation: "split", secret: expected, threshold, count });
    assert.deepEqual(jsShares.map((share) => share.index), dotnetShares.map((share) => share.index));
    for (const selection of selections) {
      const jsSubset = selection.map((index) => jsShares[index]);
      const dotnetSubset = selection.map((index) => dotnetShares[index]);
      assert.equal(dotnet({ operation: "combine", shares: jsonShares(jsSubset) }), expected);
      assert.equal(Buffer.from(js.shamirCombine(dotnetSubset.map((share) => ({ index: share.index, value: Uint8Array.from(Buffer.from(share.value, "base64")) })))).toString("base64"), expected);
    }
    assert.equal(dotnetShares.length, count);
  }
});

test("default JavaScript entropy interoperates and malformed shares reject", () => {
  const randomShares = js.shamirSplit(synthetic, 2, 3);
  assert.deepEqual(randomShares.map((share) => share.index), [1, 2, 3]);
  assert.equal(dotnet({ operation: "combine", shares: jsonShares(randomShares.slice(0, 2)) }), expected);
  const shares = js.shamirSplit(synthetic, 2, 3, (length) => new Uint8Array(length).fill(7));
  assert.throws(() => js.shamirCombine([shares[0], { ...shares[1], index: shares[0].index }]), RangeError);
  assert.throws(() => js.shamirCombine([shares[0], { ...shares[1], index: 0 }]), RangeError);
  assert.throws(() => js.shamirCombine([shares[0], { ...shares[1], value: new Uint8Array(1) }]), RangeError);
  assert.throws(() => js.shamirSplit(new Uint8Array(), 2, 3), RangeError);
});

test.after(() => rmSync(scratch, { recursive: true, force: true }));
