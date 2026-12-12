import { execSync } from "vael:exec";
import { mkdir } from "vael:fs";
import { resolve } from "vael:path";
import { TextEncoder } from "node:util";

if (!("TextEncoder" in globalThis)) {
  (globalThis as unknown as { TextEncoder: typeof TextEncoder }).TextEncoder = TextEncoder;
}
const root = resolve("test/interop/aead");
const cargoHome = resolve(root, ".cargo-home");
const target = resolve(root, ".cargo-target");
const dotnetHome = resolve(root, ".dotnet-home");
const nuget = resolve(root, ".nuget");
const build = resolve(root, ".dotnet-build");
for (const directory of [cargoHome, target, dotnetHome, nuget, build]) {
  mkdir(directory, { recursive: true });
}

const commonEnv = {
  CARGO_HOME: cargoHome,
  CARGO_TARGET_DIR: target,
  DOTNET_CLI_HOME: dotnetHome,
  NUGET_PACKAGES: nuget,
  DOTNET_GENERATE_ASPNET_CERTIFICATE: "false",
  DOTNET_CLI_TELEMETRY_OPTOUT: "1",
  DOTNET_NOLOGO: "1",
  DOTNET_SKIP_FIRST_TIME_EXPERIENCE: "1",
  DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE: "1",
};
execSync(["cargo", "build", "--locked", "--manifest-path", resolve(root, "Cargo.toml")], {
  env: commonEnv,
  timeoutMs: 120_000,
}).validate();
execSync([
  "dotnet",
  "build",
  resolve(root, "Peer.csproj"),
  "--configuration",
  "Release",
  "--output",
  build,
  "--nologo",
], { env: commonEnv, timeoutMs: 120_000 }).validate();

const rustPeer = resolve(target, "debug/aead-peer");
const dotnetPeer = resolve(build, "Peer.dll");
const bytesHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const fromHex = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/.{2}/g) ?? [], (part) => Number.parseInt(part, 16));
const request = (operation: string, key: Uint8Array, nonce: Uint8Array, input: Uint8Array, aad: Uint8Array) =>
  JSON.stringify({
    operation,
    key: bytesHex(key),
    nonce: bytesHex(nonce),
    aad: bytesHex(aad),
    input: bytesHex(input),
  });
type PeerReply = { status: "ok"; bytes: Uint8Array } | { status: "auth-rejected" };
const parseReply = (operation: string, inputLength: number, text: string): PeerReply => {
  const reply = JSON.parse(text) as Record<string, unknown>;
  if (reply === null || typeof reply !== "object" || Array.isArray(reply)) {
    throw new Error("peer returned a non-object result");
  }
  if (reply.status === "auth-rejected") {
    if (operation !== "decrypt" || Object.keys(reply).length !== 1) {
      throw new Error("peer returned an invalid authentication-rejection result");
    }
    return { status: "auth-rejected" };
  }
  if (
    reply.status !== "ok" || Object.keys(reply).length !== 2 || typeof reply.output !== "string" ||
    !/^(?:[0-9a-f]{2})*$/.test(reply.output)
  ) {
    throw new Error("peer returned a malformed result");
  }
  const expectedLength = operation === "encrypt" ? inputLength + 16 : inputLength - 16;
  if (expectedLength < 0 || reply.output.length !== expectedLength * 2) {
    throw new Error("peer returned a result with the wrong byte length");
  }
  return { status: "ok", bytes: fromHex(reply.output) };
};
const peer = (name: "node" | "rust" | "dotnet", operation: string, key: Uint8Array, nonce: Uint8Array, input: Uint8Array, aad: Uint8Array): PeerReply => {
  const argv = name === "node"
    ? [
      "node",
      "--input-type=module",
      "-e",
      `import { chacha20Poly1305Decrypt, chacha20Poly1305Encrypt } from "./npm/crypto/mod.js";
let text = "";
for await (const chunk of process.stdin) text += chunk;
const request = JSON.parse(text);
const fromHex = (value) => Uint8Array.from(Buffer.from(value, "hex"));
try {
  const result = request.operation === "encrypt"
    ? chacha20Poly1305Encrypt(fromHex(request.key), fromHex(request.nonce), fromHex(request.input), fromHex(request.aad))
    : chacha20Poly1305Decrypt(fromHex(request.key), fromHex(request.nonce), fromHex(request.input), fromHex(request.aad));
  console.log(JSON.stringify({ status: "ok", output: Buffer.from(result).toString("hex") }));
} catch (error) {
  if (request.operation === "decrypt" && error instanceof Error &&
      error.message === "ChaCha20-Poly1305 authentication failed.") {
    console.log(JSON.stringify({ status: "auth-rejected" }));
  } else {
    console.error(error);
    throw error;
  }
}`,
    ]
    : name === "rust"
    ? [rustPeer]
    : ["dotnet", dotnetPeer];
  const result = execSync(argv, {
    env: commonEnv,
    stdin: request(operation, key, nonce, input, aad),
    timeoutMs: 30_000,
  });
  if (!result.success) {
    throw new Error(
      `${name} peer ${result.timedOut ? "timed out" : `failed with exit ${result.code}`}: ${result.errorText()}`,
    );
  }
  const output = result.text().trim();
  return parseReply(operation, input.length, output);
};
const implementations = {
  npm: {
    encrypt: (key: Uint8Array, nonce: Uint8Array, input: Uint8Array, aad: Uint8Array) =>
      peer("node", "encrypt", key, nonce, input, aad),
    decrypt: (key: Uint8Array, nonce: Uint8Array, input: Uint8Array, aad: Uint8Array) =>
      peer("node", "decrypt", key, nonce, input, aad),
  },
  rust: {
    encrypt: (key: Uint8Array, nonce: Uint8Array, input: Uint8Array, aad: Uint8Array) =>
      peer("rust", "encrypt", key, nonce, input, aad),
    decrypt: (key: Uint8Array, nonce: Uint8Array, input: Uint8Array, aad: Uint8Array) =>
      peer("rust", "decrypt", key, nonce, input, aad),
  },
  dotnet: {
    encrypt: (key: Uint8Array, nonce: Uint8Array, input: Uint8Array, aad: Uint8Array) =>
      peer("dotnet", "encrypt", key, nonce, input, aad),
    decrypt: (key: Uint8Array, nonce: Uint8Array, input: Uint8Array, aad: Uint8Array) =>
      peer("dotnet", "decrypt", key, nonce, input, aad),
  },
};
const equal = (left: Uint8Array, right: Uint8Array): boolean =>
  left.length === right.length && left.every((value, index) => value === right[index]);
const assertEqual = (label: string, actual: PeerReply, expected: Uint8Array): void => {
  if (actual.status !== "ok") throw new Error(`${label}: unexpected authentication rejection`);
  if (!equal(actual.bytes, expected)) throw new Error(`${label}: byte mismatch`);
};
const assertAuthRejected = (label: string, callPeer: () => PeerReply): void => {
  const reply = callPeer();
  if (reply.status !== "auth-rejected") throw new Error(`${label}: peer did not signal authentication rejection`);
};

// RFC 8439 §2.8.2 published vector, including its independently specified ciphertext/tag.
const vector = {
  key: fromHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
  nonce: fromHex("070000004041424344454647"),
  aad: fromHex("50515253c0c1c2c3c4c5c6c7"),
  plaintext: new TextEncoder().encode(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
  ),
  sealed: fromHex(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691",
  ),
};
const vectorSealed = vector.sealed;
let checks = 0;
const simulatedFailure = new Error("simulated peer process failure");
let failurePropagated = false;
try {
  const simulatedPeer = (): PeerReply => {
    throw simulatedFailure;
  };
  assertAuthRejected("failure injection", simulatedPeer);
} catch (error) {
  failurePropagated = error === simulatedFailure;
}
if (!failurePropagated) throw new Error("failure injection was mistaken for authentication rejection");
for (const [name, implementation] of Object.entries(implementations) as [
  keyof typeof implementations,
  (typeof implementations)[keyof typeof implementations],
][]) {
  assertEqual(`${name} RFC encrypt`, implementation.encrypt(vector.key, vector.nonce, vector.plaintext, vector.aad), vectorSealed);
  assertEqual(`${name} RFC decrypt`, implementation.decrypt(vector.key, vector.nonce, vectorSealed, vector.aad), vector.plaintext);
  checks += 2;
}

const peers = Object.keys(implementations) as (keyof typeof implementations)[];
for (const sender of peers) {
  const sealedReply = implementations[sender].encrypt(
    vector.key,
    vector.nonce,
    vector.plaintext,
    vector.aad,
  );
  assertEqual(`${sender} RFC vector ciphertext`, sealedReply, vectorSealed);
  if (sealedReply.status !== "ok") throw new Error(`${sender} RFC encryption unexpectedly rejected`);
  const sealed = sealedReply.bytes;
  for (const receiver of peers) {
    if (receiver === sender) continue;
    assertEqual(
      `${sender}->${receiver} RFC vector`,
      implementations[receiver].decrypt(vector.key, vector.nonce, sealed, vector.aad),
      vector.plaintext,
    );
    checks++;
  }
  checks++;
}
const lengths = [0, 1, 63, 64, 65, 65537];
for (const length of lengths) {
  for (const hasAad of [false, true]) {
    const key = Uint8Array.from({ length: 32 }, (_, index) => index);
    key[0] = length >>> 24;
    key[1] = length >>> 16;
    key[2] = length >>> 8;
    key[3] = length;
    key[4] = hasAad ? 1 : 0;
    const nonce = Uint8Array.from({ length: 12 }, (_, index) => index + 32);
    nonce[0] = length >>> 24;
    nonce[1] = length >>> 16;
    nonce[2] = length >>> 8;
    nonce[3] = length;
    nonce[4] = hasAad ? 1 : 0;
    const plaintext = Uint8Array.from({ length }, (_, index) => (index * 29 + length) & 255);
    const aad = hasAad ? Uint8Array.from([0, 1, 2, 127, 128, 255]) : new Uint8Array();
    for (const sender of peers) {
      const sealedReply = implementations[sender].encrypt(key, nonce, plaintext, aad);
      if (sealedReply.status !== "ok") throw new Error(`${sender} ${length}B encryption unexpectedly rejected`);
      const sealed = sealedReply.bytes;
      for (const receiver of peers) {
        if (receiver === sender) continue;
        assertEqual(
          `${sender}->${receiver} ${length}B aad=${hasAad}`,
          implementations[receiver].decrypt(key, nonce, sealed, aad),
          plaintext,
        );
        checks++;
      }
    }
    const tamperedReply = implementations.npm.encrypt(key, nonce, plaintext, aad);
    if (tamperedReply.status !== "ok") throw new Error("npm encryption unexpectedly rejected");
    const tampered = tamperedReply.bytes;
    tampered[0] ^= 1;
    for (const name of peers) {
      assertAuthRejected(
        `${name} tamper ${length}B aad=${hasAad}`,
        () => implementations[name].decrypt(key, nonce, tampered, aad),
      );
      checks++;
    }
  }
}
console.log(`AEAD interoperability passed: ${checks} assertions across npm, RustCrypto, and .NET.`);
