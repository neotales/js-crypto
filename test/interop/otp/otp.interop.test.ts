import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { env as runtimeEnv, platform } from "node:process";
import test from "vael:test";
import { encodeOtpSecret } from "../../../jsr/keepass/otp.ts";

const RUST_REVISION = "b44c40df8f85816dad768da1b47c4de78220b197";
const DOTNET_REVISION = "2bd3108166c8725275011b49ffeb10cb6aac1d3f";
const RFC_SECRET = "12345678901234567890";
const RFC_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

interface Profile {
  readonly type: "hotp" | "totp";
  readonly label: string;
  readonly digits: 6 | 8;
  readonly counter?: bigint;
  readonly period?: number;
}

const profiles: readonly Profile[] = [
  {
    type: "hotp",
    label: "RFC4226",
    digits: 6,
    counter: 0n,
  },
  {
    type: "totp",
    label: "RFC6238",
    digits: 8,
    period: 30,
  },
];

test(
  "three OTP peers exchange both RFC profiles in all six writer-reader directions",
  async () => {
    expect(
      encodeOtpSecret(new TextEncoder().encode(RFC_SECRET)) === RFC_BASE32,
      "RFC example key Base32 fixture is inconsistent",
    );
    const rustSource = requiredEnv("RUST_KEEPASS_SOURCE");
    const dotnetSource = requiredEnv("DN_LIB_SOURCE");
    assertRevision(rustSource, RUST_REVISION);
    assertRevision(dotnetSource, DOTNET_REVISION);

    const scratch = mkdtempSync(join(tmpdir(), "neotales-otp-interop-"));
    try {
      const jsPeer = join(scratch, "js-peer.mjs");
      const otpModule =
        new URL("../../../jsr/keepass/otp.ts", import.meta.url).href;
      writeFileSync(
        jsPeer,
        JS_PEER_SOURCE.replace("__OTP_MODULE_URL__", JSON.stringify(otpModule)),
      );
      const rustPeer = await buildRustPeer(scratch, rustSource);
      const dotnetPeer = buildDotnetPeer(scratch, dotnetSource);
      const peers = {
        js: {
          write: (profile: Profile) => runJs(jsPeer, ["format", profile.type]),
          read: (uri: string, profile: Profile) =>
            runJs(jsPeer, ["parse", profile.type], uri),
        },
        rust: {
          write: (profile: Profile) =>
            runRust(rustPeer, ["format", profile.type]),
          read: (uri: string, profile: Profile) =>
            runRust(rustPeer, ["parse", profile.type], uri),
        },
        dotnet: {
          write: (profile: Profile) =>
            runDotnet(dotnetPeer, ["format", profile.type]),
          read: (uri: string, profile: Profile) =>
            runDotnet(dotnetPeer, ["parse", profile.type], uri),
        },
      };

      const canonical = new Map<Profile["type"], string>();
      for (const profile of profiles) {
        canonical.set(
          profile.type,
          peers.js.write(profile),
        );
      }
      let checkedDirections = 0;
      for (const writer of ["js", "rust", "dotnet"] as const) {
        for (const profile of profiles) {
          const uri = peers[writer].write(profile);
          expect(
            uri === canonical.get(profile.type),
            `${writer} emitted noncanonical RFC URI`,
          );
          for (const reader of ["js", "rust", "dotnet"] as const) {
            if (reader === writer) continue;
            const raw = await peers[reader].read(uri, profile);
            const summary = typeof raw === "string"
              ? JSON.parse(raw) as PeerSummary
              : raw;
            assertSummary(summary, profile);
            checkedDirections++;
          }
        }
      }
      expect(
        checkedDirections === 12,
        "all six peer directions must cover both RFC profiles",
      );
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  },
  { timeout: 360_000 },
);

interface PeerSummary {
  readonly type: string;
  readonly label: string;
  readonly issuer: string | null;
  readonly algorithm: string;
  readonly digits: number;
  readonly counter: number | null;
  readonly period: number | null;
  readonly secretMatches: boolean;
  readonly codeMatches: boolean;
}

function assertSummary(actual: PeerSummary, profile: Profile): void {
  expect(actual.type === profile.type, "peer parsed wrong OTP type");
  expect(actual.label === profile.label, "peer parsed wrong standard label");
  expect(actual.issuer === null, "peer invented an issuer");
  expect(actual.algorithm === "SHA1", "peer parsed wrong hash");
  expect(actual.digits === profile.digits, "peer parsed wrong digit width");
  expect(
    actual.counter ===
      (profile.counter === undefined ? null : Number(profile.counter)),
    "peer parsed wrong counter",
  );
  expect(
    actual.period === (profile.period ?? null),
    "peer parsed wrong period",
  );
  expect(actual.secretMatches, "peer parsed the wrong RFC vector secret");
  expect(
    actual.codeMatches,
    "peer generated the wrong published RFC vector code",
  );
}

async function buildRustPeer(scratch: string, source: string): Promise<string> {
  const archive = join(scratch, "rs-keepass.tar");
  const extracted = join(scratch, "rs-keepass");
  mkdirSync(extracted);
  run("git", [
    "-C",
    source,
    "archive",
    "--format=tar",
    `--output=${archive}`,
    RUST_REVISION,
  ]);
  run("tar", ["-xf", archive, "-C", extracted]);
  const binaryDirectory = join(extracted, "keepass", "src", "bin");
  mkdirSync(binaryDirectory, { recursive: true });
  writeFileSync(
    join(binaryDirectory, "otp-interop-peer.rs"),
    RUST_PEER_SOURCE,
  );
  const env = childEnv({
    CARGO_TARGET_DIR: join(scratch, "cargo-target"),
  });
  const manifest = join(extracted, "Cargo.toml");
  run(
    "cargo",
    [
      "build",
      "--locked",
      "--manifest-path",
      manifest,
      "--package",
      "neotales-keepass",
      "--bin",
      "otp-interop-peer",
    ],
    undefined,
    env,
  );
  const binaryName = platform === "win32"
    ? "otp-interop-peer.exe"
    : "otp-interop-peer";
  return join(scratch, "cargo-target", "debug", binaryName);
}

function buildDotnetPeer(scratch: string, source: string): string {
  const archive = join(scratch, "dn-lib.tar");
  const extracted = join(scratch, "dn-lib");
  mkdirSync(extracted);
  run("git", [
    "-C",
    source,
    "archive",
    "--format=tar",
    `--output=${archive}`,
    DOTNET_REVISION,
  ]);
  run("tar", ["-xf", archive, "-C", extracted]);
  const project = join(extracted, "crypto", "Otp", "interop-peer");
  mkdirSync(project, { recursive: true });
  writeFileSync(
    join(project, "OtpInteropPeer.csproj"),
    `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net11.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup><ItemGroup><ProjectReference Include="../src/Neotales.KeePass.Otp.csproj" /></ItemGroup></Project>\n`,
  );
  writeFileSync(join(project, "Program.cs"), DOTNET_PEER_SOURCE);
  const env = childEnv({
    DOTNET_CLI_HOME: join(scratch, "dotnet-home"),
    DOTNET_CLI_TELEMETRY_OPTOUT: "1",
    DOTNET_GENERATE_ASPNET_CERTIFICATE: "false",
    DOTNET_NOLOGO: "1",
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE: "1",
    NUGET_PACKAGES: join(scratch, "nuget-packages"),
  });
  const csproj = join(project, "OtpInteropPeer.csproj");
  const output = join(scratch, "dotnet-output");
  run(
    "dotnet",
    [
      "build",
      csproj,
      "--configuration",
      "Release",
      "--output",
      output,
    ],
    undefined,
    env,
  );
  return join(output, "OtpInteropPeer.dll");
}

function runRust(
  binary: string,
  args: readonly string[],
  input?: string,
): string {
  return run(binary, args, input, childEnv());
}

function runJs(
  binary: string,
  args: readonly string[],
  input?: string,
): string {
  return run(
    "node",
    ["--experimental-strip-types", binary, ...args],
    input,
    childEnv(),
  );
}

function runDotnet(
  binary: string,
  args: readonly string[],
  input?: string,
): string {
  return run("dotnet", [binary, ...args], input, childEnv());
}

function run(
  command: string,
  args: readonly string[],
  input?: string,
  env = childEnv(),
): string {
  const result = spawnSync(command, [...args], {
    encoding: "utf8",
    env,
    input,
    maxBuffer: 8 * 1024 * 1024,
    stdio: ["pipe", "pipe", "pipe"],
    timeout: 240_000,
  });
  if (result.error || result.status !== 0 || result.signal) {
    const output = `${String(result.stdout ?? "")}\n${
      String(result.stderr ?? "")
    }`;
    const diagnostics = [...output.matchAll(
      /Program\.cs\((\d+),(\d+)\): error ([A-Z]{2,}\d{4})\b/g,
    )].map((match) => `${match[3]}@${match[1]}:${match[2]}`);
    const codes = [...new Set(diagnostics)].join(",");
    const spawnCode = (result.error as (Error & { code?: string }) | undefined)
      ?.code;
    throw new Error(
      `OTP interoperability ${command} command failed (status=${
        String(result.status)
      }, signal=${String(result.signal)})${
        spawnCode ? ` (${spawnCode})` : codes ? ` (${codes})` : ""
      }; captured output withheld.`,
    );
  }
  return result.stdout.trim();
}

function assertRevision(source: string, expected: string): void {
  const actual = run("git", ["-C", source, "rev-parse", "HEAD"]);
  expect(actual === expected, "peer source is not at its pinned revision");
}

function requiredEnv(name: string): string {
  const value = runtimeEnv[name];
  if (!value) {
    throw new Error(`Set ${name} to the checked-out pinned peer source.`);
  }
  return value;
}

function childEnv(
  overrides: Record<string, string> = {},
): Record<string, string | undefined> {
  const allowed = [
    "HOME",
    "PATH",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "DOTNET_ROOT",
    "CARGO_HOME",
  ];
  const env: Record<string, string | undefined> = {};
  for (const key of allowed) {
    const value = runtimeEnv[key];
    if (value !== undefined) env[key] = value;
  }
  return { ...env, ...overrides };
}

function expect(condition: boolean, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

const JS_PEER_SOURCE = String.raw`
import { readFileSync } from "node:fs";
import {
  decodeOtpSecret,
  formatOtpUri,
  hotp,
  parseOtpUri,
  totp,
} from __OTP_MODULE_URL__;

const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const [, , mode, type] = process.argv;
if (mode === "format") {
  const uri = formatOtpUri(type === "hotp"
    ? { type, secret, label: "RFC4226", algorithm: "SHA1", digits: 6, counter: 0n }
    : { type, secret, label: "RFC6238", algorithm: "SHA1", digits: 8, period: 30 });
  process.stdout.write(uri);
} else if (mode === "parse") {
  const uriText = readFileSync(0, "utf8").trim();
  const uri = parseOtpUri(uriText);
  const code = type === "hotp"
    ? await hotp(decodeOtpSecret(uri.secret), uri.counter ?? -1n, {
      algorithm: uri.algorithm,
      digits: uri.digits,
    })
    : await totp(decodeOtpSecret(uri.secret), 59_000, {
      algorithm: uri.algorithm,
      digits: uri.digits,
      period: uri.period,
    });
  process.stdout.write(JSON.stringify({
    type: uri.type,
    label: uri.label,
    issuer: uri.issuer ?? null,
    algorithm: uri.algorithm ?? "SHA1",
    digits: uri.digits ?? 6,
    counter: uri.counter === undefined ? null : Number(uri.counter),
    period: uri.period ?? null,
    secretMatches: uri.secret === secret,
    codeMatches: code === (type === "hotp" ? "755224" : "94287082"),
  }));
} else {
  process.exitCode = 2;
}
`;

const RUST_PEER_SOURCE = String.raw`
use neotales_keepass::{
    OtpAlgorithm, OtpDigits, OtpEncoder, OtpKind, OtpUri, OtpUriParams,
};
use std::io::{self, Read};

const BASE32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    let kind = args.get(2).map(String::as_str).unwrap_or("");
    if mode == "format" {
        let uri = make_uri(kind);
        print!("{uri}");
        return;
    }
    if mode != "parse" {
        std::process::exit(2);
    }
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        std::process::exit(3);
    }
    let Ok(uri) = OtpUri::parse(input.trim()) else {
        std::process::exit(4);
    };
    let is_hotp = uri.kind == OtpKind::Hotp;
    let secret_ok = uri.secret == BASE32;
    let code_ok = uri.generate_code(if is_hotp { 0 } else { 59 })
        .map(|code| code.as_str() == if is_hotp { "755224" } else { "94287082" })
        .unwrap_or(false);
    let kind = if is_hotp { "hotp" } else { "totp" };
    let digits = match uri.digits {
        OtpDigits::Six => 6,
        OtpDigits::Eight => 8,
        OtpDigits::Five => 5,
    };
    let counter = uri.counter.map_or_else(|| "null".to_owned(), |n| n.to_string());
    let period = uri.period.map_or_else(|| "null".to_owned(), |n| n.to_string());
    let algorithm = match uri.algorithm {
        OtpAlgorithm::Sha1 => "SHA1",
        OtpAlgorithm::Sha256 => "SHA256",
        OtpAlgorithm::Sha512 => "SHA512",
    };
    println!(
        r#"{{"type":"{kind}","label":"{}","issuer":null,"algorithm":"{algorithm}","digits":{digits},"counter":{counter},"period":{period},"secretMatches":{secret_ok},"codeMatches":{code_ok}}}"#,
        if is_hotp { "RFC4226" } else { "RFC6238" },
    );
}

fn make_uri(kind: &str) -> OtpUri {
    let (kind, account, digits, counter, period) = match kind {
        "hotp" => (OtpKind::Hotp, "RFC4226", OtpDigits::Six, Some(0), None),
        "totp" => (OtpKind::Totp, "RFC6238", OtpDigits::Eight, None, Some(30)),
        _ => std::process::exit(5),
    };
    OtpUri::from_params(OtpUriParams {
        kind,
        account,
        issuer: None,
        secret: BASE32,
        algorithm: OtpAlgorithm::Sha1,
        digits,
        counter,
        period,
        encoder: OtpEncoder::Standard,
    }).unwrap()
}
`;

const DOTNET_PEER_SOURCE = String.raw`
using System.Text.Json;
using Neotales.KeePass.Otp;

const string Base32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
var arguments = Environment.GetCommandLineArgs().Skip(1).ToArray();
var mode = arguments.ElementAtOrDefault(0) ?? "";
var kind = arguments.ElementAtOrDefault(1) ?? "";
if (mode == "format")
{
    using var uri = MakeUri(kind);
    Console.Write(uri.ToUriString());
    return;
}
if (mode != "parse")
{
    Environment.ExitCode = 2;
    return;
}
var source = Console.In.ReadToEnd().Trim();
using var parsed = OtpUri.Parse(source);
var hotpParameters = parsed.Parameters as HotpParameters;
var totpParameters = parsed.Parameters as TotpParameters;
var actualKind = hotpParameters is null ? "totp" : "hotp";
var actualLabel = parsed.AccountName;
var actualDigits = (int)parsed.Parameters.Digits;
var algorithm = parsed.Parameters.Algorithm switch
{
    OtpAlgorithm.Sha1 => "SHA1",
    OtpAlgorithm.Sha256 => "SHA256",
    OtpAlgorithm.Sha512 => "SHA512",
    _ => "unknown",
};
var counter = hotpParameters is null ? (ulong?)null : hotpParameters.Counter;
var period = totpParameters is null ? (int?)null : totpParameters.Period;
var secretMatches = parsed.Parameters.Secret.ToBase32() == Base32;
var codeMatches = hotpParameters is not null
    ? Hotp.Generate(hotpParameters) == "755224"
    : totpParameters is not null
        && Totp.Generate(totpParameters, DateTimeOffset.FromUnixTimeSeconds(59)) == "94287082";
Console.Write(JsonSerializer.Serialize(new
{
    type = actualKind,
    label = actualLabel,
    issuer = parsed.Issuer,
    algorithm,
    digits = actualDigits,
    counter,
    period,
    secretMatches,
    codeMatches,
}));

static OtpUri MakeUri(string uriKind)
{
    var secret = OtpSecret.FromBase32(Base32);
    OtpParameters parameters = uriKind switch
    {
        "hotp" => new HotpParameters(secret, 0, OtpAlgorithm.Sha1, OtpDigits.Six),
        "totp" => new TotpParameters(secret, 30, OtpAlgorithm.Sha1, OtpDigits.Eight),
        _ => throw new ArgumentException(),
    };
    return new OtpUri(uriKind == "hotp" ? "RFC4226" : "RFC6238", null, parameters);
}
`;
