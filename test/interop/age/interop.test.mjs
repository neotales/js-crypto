import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
const jsAgeModule = process.env.NEOTALES_AGE_MODULE ??
  new URL("../../../npm/age/mod.js", import.meta.url).href;
const {
  decryptWithIdentity,
  decryptWithPassphrase,
  encryptForHybridRecipient,
  encryptForRecipient,
  encryptWithPassphrase,
  generateHybridKeyPair,
  generateX25519KeyPair,
} = await import(jsAgeModule);

const rustBin = new URL("./target/debug/age-interop-harness", import.meta.url).pathname;
const dotnetDll = new URL("./dotnet/bin/Release/net11.0/AgeInteropBridge.dll", import.meta.url).pathname;
const fixtures = [
  new Uint8Array(),
  Uint8Array.from([0, 1, 0xff, 0, 0x80]),
  Uint8Array.from({ length: 65536 }, (_, i) => (i * 31 + 7) & 255),
  Uint8Array.from({ length: 65537 }, (_, i) => (i * 17 + 251) & 255),
];
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const bytes = (text) => new Uint8Array(Buffer.from(text, "base64"));

function rust(request, { expectedFailure = false } = {}) {
  const result = spawnSync(rustBin, [], {
    input: JSON.stringify(request),
    encoding: "utf8",
    timeout: 120_000,
  });
  assert.equal(result.error, undefined, "Rust harness could not start");
  if (expectedFailure) {
    assert.notEqual(result.status, 0, "Rust unexpectedly accepted invalid ciphertext");
    return;
  }
  assert.equal(result.status, 0, "Rust interoperability operation failed");
  return JSON.parse(result.stdout);
}

function dotnet(request, { expectedFailure = false } = {}) {
  const result = spawnSync("dotnet", [dotnetDll], {
    input: JSON.stringify(request),
    encoding: "utf8",
    timeout: 120_000,
  });
  assert.equal(result.error, undefined, ".NET bridge could not start");
  if (result.status === 78) {
    throw new Error(result.stderr.trim() || ".NET hybrid crypto provider is unavailable");
  }
  if (expectedFailure) {
    assert.notEqual(result.status, 0, ".NET unexpectedly accepted invalid input");
    return;
  }
  assert.equal(result.status, 0, ".NET interoperability operation failed");
  return JSON.parse(result.stdout);
}

async function jsEncrypt(kind, recipient, plaintext) {
  if (kind === "x25519") return await encryptForRecipient(plaintext, recipient);
  return await encryptForHybridRecipient(plaintext, recipient);
}

async function jsDecrypt(kind, identity, ciphertext) {
  return await decryptWithIdentity(ciphertext, identity);
}

for (const kind of ["x25519", "hybrid"]) {
  test(`${kind}: JS and Rust round-trip both ways across binary size boundaries`, async () => {
    const rustKey = rust({ op: "key", kind });
    const jsKey = kind === "x25519"
      ? await generateX25519KeyPair()
      : await generateHybridKeyPair();

    for (const plaintext of fixtures) {
      const jsCipher = await jsEncrypt(kind, rustKey.recipient, plaintext);
      assert.deepEqual(
        bytes(rust({ op: "decrypt", identity: rustKey.identity, ciphertext: b64(jsCipher) }).plaintext),
        plaintext,
      );

      const rustCipher = bytes(rust({
        op: "encrypt",
        recipient: jsKey.recipient,
        plaintext: b64(plaintext),
      }).ciphertext);
      assert.deepEqual(await jsDecrypt(kind, jsKey.identity, rustCipher), plaintext);
    }

    const jsOwnCipher = new Uint8Array(await jsEncrypt(kind, jsKey.recipient, fixtures[1]));
    const tamperedJsCipher = jsOwnCipher.slice();
    tamperedJsCipher[tamperedJsCipher.length - 1] ^= 1;
    await assert.rejects(jsDecrypt(kind, jsKey.identity, tamperedJsCipher));
    await assert.rejects(jsDecrypt(kind, jsKey.identity, jsOwnCipher.slice(0, 20)));

    const rustOwnCipher = bytes(rust({
      op: "encrypt",
      recipient: rustKey.recipient,
      plaintext: b64(fixtures[1]),
    }).ciphertext);
    const tamperedRustCipher = rustOwnCipher.slice();
    tamperedRustCipher[tamperedRustCipher.length - 1] ^= 1;
    rust({ op: "decrypt", identity: rustKey.identity, ciphertext: b64(tamperedRustCipher) }, { expectedFailure: true });
    rust({ op: "decrypt", identity: rustKey.identity, ciphertext: b64(rustOwnCipher.slice(0, 20)) }, { expectedFailure: true });

    rust({ op: "decrypt", identity: rust({ op: "key", kind }).identity, ciphertext: b64(await jsEncrypt(kind, rustKey.recipient, fixtures[1])) }, { expectedFailure: true });
    await assert.rejects(jsDecrypt(kind, jsKey.identity, await jsEncrypt(kind, rustKey.recipient, fixtures[1])));
  });
}

test("official age v1.4.0 CLI and JS interoperate for X25519 without identity files", async () => {
  const version = spawnSync("age", ["--version"], { encoding: "utf8" });
  assert.equal(version.status, 0, "official age CLI v1.4.0 is required");
  assert.match(version.stdout, /v1\.4\.0/, "age CLI must be exactly v1.4.0");
  const key = await generateX25519KeyPair();
  const directory = await mkdtemp(join(tmpdir(), "age-interop-"));
  try {
    const input = join(directory, "input.bin");
    const encrypted = join(directory, "encrypted.age");
    const output = join(directory, "output.bin");
    await writeFile(input, fixtures[3]);

    const cliEncrypted = spawnSync("age", ["-r", key.recipient, "-o", encrypted, input], { encoding: "utf8" });
    assert.equal(cliEncrypted.status, 0, "official age CLI failed to encrypt");
    assert.deepEqual(await decryptWithIdentity(new Uint8Array(await readFile(encrypted)), key.identity), fixtures[3]);

    await writeFile(encrypted, await encryptForRecipient(fixtures[3], key.recipient));
    const cliDecrypted = spawnSync("age", ["-d", "-i", "-", "-o", output, encrypted], {
      input: `${key.identity}\n`,
      encoding: "utf8",
    });
    assert.equal(cliDecrypted.status, 0, "official age CLI failed to decrypt");
    assert.deepEqual(new Uint8Array(await readFile(output)), fixtures[3]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("official age v1.4.0 CLI and JS interoperate for hybrid recipients both ways", async () => {
  const version = spawnSync("age", ["--version"], { encoding: "utf8" });
  assert.equal(version.status, 0, "official age CLI v1.4.0 is required");
  assert.match(version.stdout, /v1\.4\.0/, "age CLI must be exactly v1.4.0");
  const key = await generateHybridKeyPair();
  const directory = await mkdtemp(join(tmpdir(), "age-hybrid-interop-"));
  try {
    const input = join(directory, "input.bin");
    const encrypted = join(directory, "encrypted.age");
    const output = join(directory, "output.bin");
    await writeFile(input, fixtures[3]);

    const cliEncrypted = spawnSync("age", ["-r", key.recipient, "-o", encrypted, input], { encoding: "utf8" });
    assert.equal(cliEncrypted.status, 0, "official age CLI failed to encrypt to hybrid recipient");
    assert.deepEqual(await decryptWithIdentity(new Uint8Array(await readFile(encrypted)), key.identity), fixtures[3]);

    await writeFile(encrypted, await encryptForHybridRecipient(fixtures[3], key.recipient));
    const cliDecrypted = spawnSync("age", ["-d", "-i", "-", "-o", output, encrypted], {
      input: `${key.identity}\n`,
      encoding: "utf8",
    });
    assert.equal(cliDecrypted.status, 0, "official age CLI failed to decrypt hybrid ciphertext");
    assert.deepEqual(new Uint8Array(await readFile(output)), fixtures[3]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test(".NET Age and JS interoperate bidirectionally with fresh X25519 keys", async () => {
  const jsKey = await generateX25519KeyPair();
  const dotnetKey = dotnet({ op: "key" });
  for (const plaintext of fixtures) {
    const jsCipher = await encryptForRecipient(plaintext, dotnetKey.recipient);
    assert.deepEqual(
      bytes(dotnet({ op: "decrypt", identity: dotnetKey.identity, ciphertext: b64(jsCipher) }).plaintext),
      plaintext,
    );

    const dotnetCipher = bytes(dotnet({
      op: "encrypt",
      recipient: jsKey.recipient,
      plaintext: b64(plaintext),
    }).ciphertext);
    assert.deepEqual(await decryptWithIdentity(dotnetCipher, jsKey.identity), plaintext);
  }
});

test(".NET Age and Rust interoperate bidirectionally with fresh X25519 keys", () => {
  const rustKey = rust({ op: "key", kind: "x25519" });
  const dotnetKey = dotnet({ op: "key" });
  for (const plaintext of fixtures) {
    const dotnetCipher = dotnet({
      op: "encrypt",
      recipient: rustKey.recipient,
      plaintext: b64(plaintext),
    }).ciphertext;
    assert.deepEqual(
      bytes(rust({ op: "decrypt", identity: rustKey.identity, ciphertext: dotnetCipher }).plaintext),
      plaintext,
    );

    const rustCipher = rust({
      op: "encrypt",
      recipient: dotnetKey.recipient,
      plaintext: b64(plaintext),
    }).ciphertext;
    assert.deepEqual(
      bytes(dotnet({ op: "decrypt", identity: dotnetKey.identity, ciphertext: rustCipher }).plaintext),
      plaintext,
    );
  }
});

test(".NET Age and JS interoperate bidirectionally with fresh hybrid keys", async () => {
  assert.equal(dotnet({ op: "probe-hybrid" }).supported, true);
  const jsKey = await generateHybridKeyPair();
  const dotnetKey = dotnet({ op: "key", kind: "hybrid" });
  for (const plaintext of fixtures) {
    const jsCipher = await encryptForHybridRecipient(plaintext, dotnetKey.recipient);
    assert.deepEqual(
      bytes(dotnet({
        op: "decrypt",
        kind: "hybrid",
        identity: dotnetKey.identity,
        ciphertext: b64(jsCipher),
      }).plaintext),
      plaintext,
    );

    const dotnetCipher = bytes(dotnet({
      op: "encrypt",
      kind: "hybrid",
      recipient: jsKey.recipient,
      plaintext: b64(plaintext),
    }).ciphertext);
    assert.deepEqual(await decryptWithIdentity(dotnetCipher, jsKey.identity), plaintext);
  }
});

test(".NET Age and Rust interoperate bidirectionally with fresh hybrid keys", () => {
  assert.equal(dotnet({ op: "probe-hybrid" }).supported, true);
  const rustKey = rust({ op: "key", kind: "hybrid" });
  const dotnetKey = dotnet({ op: "key", kind: "hybrid" });
  for (const plaintext of fixtures) {
    const dotnetCipher = dotnet({
      op: "encrypt",
      kind: "hybrid",
      recipient: rustKey.recipient,
      plaintext: b64(plaintext),
    }).ciphertext;
    assert.deepEqual(
      bytes(rust({ op: "decrypt", identity: rustKey.identity, ciphertext: dotnetCipher }).plaintext),
      plaintext,
    );

    const rustCipher = rust({
      op: "encrypt",
      recipient: dotnetKey.recipient,
      plaintext: b64(plaintext),
    }).ciphertext;
    assert.deepEqual(
      bytes(dotnet({
        op: "decrypt",
        kind: "hybrid",
        identity: dotnetKey.identity,
        ciphertext: rustCipher,
      }).plaintext),
      plaintext,
    );
  }
});

test("scrypt containers interoperate bidirectionally across JS, .NET Age, and Rust", async () => {
  const passphrase = "synthetic shared passphrase for .NET interop";
  const plaintext = fixtures[1];

  const jsCipher = await encryptWithPassphrase(plaintext, passphrase, { scryptLogN: 10 });
  assert.deepEqual(
    bytes(dotnet({ op: "pass-decrypt", passphrase, ciphertext: b64(jsCipher) }).plaintext),
    plaintext,
  );
  assert.deepEqual(
    bytes(rust({ op: "pass-decrypt", passphrase, ciphertext: b64(jsCipher) }).plaintext),
    plaintext,
  );

  const dotnetCipher = dotnet({
    op: "pass-encrypt",
    passphrase,
    plaintext: b64(plaintext),
  }).ciphertext;
  assert.deepEqual(await decryptWithPassphrase(bytes(dotnetCipher), passphrase), plaintext);
  assert.deepEqual(
    bytes(rust({ op: "pass-decrypt", passphrase, ciphertext: dotnetCipher }).plaintext),
    plaintext,
  );

  const rustCipher = rust({
    op: "pass-encrypt",
    passphrase,
    plaintext: b64(plaintext),
  }).ciphertext;
  assert.deepEqual(await decryptWithPassphrase(bytes(rustCipher), passphrase), plaintext);
  assert.deepEqual(
    bytes(dotnet({ op: "pass-decrypt", passphrase, ciphertext: rustCipher }).plaintext),
    plaintext,
  );
  dotnet({ op: "pass-decrypt", passphrase: "wrong synthetic passphrase", ciphertext: dotnetCipher }, { expectedFailure: true });
});
