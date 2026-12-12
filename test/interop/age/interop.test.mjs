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
  encryptForRecipients,
  encryptWithPassphrase,
  generateHybridKeyPair,
  generateX25519KeyPair,
  openSeekableAge,
} = await import(jsAgeModule);

const rustBin = new URL("./target/debug/age-interop-harness", import.meta.url).pathname;
const dotnetDll = new URL("./dotnet/bin/Release/net11.0/AgeInteropBridge.dll", import.meta.url).pathname;
const fixtures = [
  new Uint8Array(),
  Uint8Array.from([0, 1, 0xff, 0, 0x80]),
  Uint8Array.from({ length: 65536 }, (_, i) => (i * 31 + 7) & 255),
  Uint8Array.from({ length: 65537 }, (_, i) => (i * 17 + 251) & 255),
];
const peerErrorKinds = new Set([
  "truncated",
  "malformed",
  "authentication_failed",
  "identity_mismatch",
  "invalid_ciphertext",
  "unsupported",
  "operation_failed",
]);
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const bytes = (text) => new Uint8Array(Buffer.from(text, "base64"));

function peerReply(stdout, label) {
  let reply;
  try {
    reply = JSON.parse(stdout);
  } catch {
    throw new Error(`${label} returned invalid JSON`);
  }
  assert.ok(reply !== null && typeof reply === "object" && !Array.isArray(reply), `${label} reply must be an object`);
  if (reply.ok === true) {
    assert.deepEqual(Object.keys(reply).sort(), ["ok", "value"], `${label} success reply has an invalid shape`);
    assert.ok(reply.value !== null && typeof reply.value === "object" && !Array.isArray(reply.value), `${label} success value must be an object`);
    return reply.value;
  }
  assert.equal(reply.ok, false, `${label} reply must have an explicit ok field`);
  assert.deepEqual(Object.keys(reply).sort(), ["error", "ok"], `${label} rejection reply has an invalid shape`);
  assert.ok(reply.error !== null && typeof reply.error === "object" && !Array.isArray(reply.error), `${label} rejection must include a typed error`);
  assert.deepEqual(Object.keys(reply.error), ["kind"], `${label} rejection has an invalid error shape`);
  assert.ok(peerErrorKinds.has(reply.error.kind), `${label} returned an unrecognized error kind`);
  return { error: reply.error };
}

function rust(request, { expectError, timeoutMs = 120_000 } = {}) {
  const result = spawnSync(rustBin, [], {
    input: JSON.stringify(request),
    encoding: "utf8",
    timeout: timeoutMs,
  });
  assert.equal(result.error, undefined, "Rust harness could not start");
  assert.equal(result.status, 0, "Rust interoperability operation failed");
  const reply = peerReply(result.stdout, "Rust harness");
  if (expectError !== undefined) {
    assert.deepEqual(reply, { error: { kind: expectError } }, "Rust returned the wrong structured rejection");
    return reply.error;
  }
  assert.ok(!("error" in reply), "Rust returned a rejection for a successful operation");
  return reply;
}

function dotnet(request, { expectError, timeoutMs = 120_000 } = {}) {
  const result = spawnSync("dotnet", [dotnetDll], {
    input: JSON.stringify(request),
    encoding: "utf8",
    timeout: timeoutMs,
  });
  assert.equal(result.error, undefined, ".NET bridge could not start");
  if (result.status === 78) {
    throw new Error(result.stderr.trim() || ".NET hybrid crypto provider is unavailable");
  }
  assert.equal(result.status, 0, ".NET interoperability operation failed");
  const reply = peerReply(result.stdout, ".NET bridge");
  if (expectError !== undefined) {
    assert.deepEqual(reply, { error: { kind: expectError } }, ".NET returned the wrong structured rejection");
    return reply.error;
  }
  assert.ok(!("error" in reply), ".NET returned a rejection for a successful operation");
  return reply;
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
    rust({ op: "decrypt", identity: rustKey.identity, ciphertext: b64(tamperedRustCipher) }, { expectError: "authentication_failed" });
    rust({ op: "decrypt", identity: rustKey.identity, ciphertext: b64(rustOwnCipher.slice(0, 20)) }, { expectError: "truncated" });
    const malformedRustCipher = rustOwnCipher.slice();
    malformedRustCipher[0] = 0;
    rust({ op: "decrypt", identity: rustKey.identity, ciphertext: b64(malformedRustCipher) }, { expectError: "malformed" });

    rust({ op: "decrypt", identity: rust({ op: "key", kind }).identity, ciphertext: b64(await jsEncrypt(kind, rustKey.recipient, fixtures[1])) }, { expectError: "identity_mismatch" });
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

for (const kind of ["x25519", "hybrid"]) {
  test(`${kind}: same-class multi-recipient files decrypt independently in JS, Rust, .NET, and age CLI`, async () => {
    const plaintext = fixtures[3];
    const rustKey = rust({ op: "key", kind });
    const dotnetKey = dotnet(
      kind === "hybrid" ? { op: "key", kind } : { op: "key" },
    );

    const jsCiphertext = await encryptForRecipients(
      plaintext,
      [rustKey.recipient, dotnetKey.recipient],
    );
    assert.deepEqual(
      bytes(rust({
        op: "decrypt",
        identity: rustKey.identity,
        ciphertext: b64(jsCiphertext),
      }).plaintext),
      plaintext,
      `Rust must recover the JS ${kind} multi-recipient payload`,
    );
    assert.deepEqual(
      bytes(dotnet({
        op: "decrypt",
        ...(kind === "hybrid" ? { kind } : {}),
        identity: dotnetKey.identity,
        ciphertext: b64(jsCiphertext),
      }).plaintext),
      plaintext,
      `.NET must recover the JS ${kind} multi-recipient payload`,
    );

    const cliVersion = spawnSync("age", ["--version"], { encoding: "utf8" });
    assert.equal(cliVersion.status, 0, "official age CLI v1.4.0 is required");
    assert.match(cliVersion.stdout, /v1\.4\.0/, "age CLI must be exactly v1.4.0");
    const firstJsKey = kind === "hybrid"
      ? await generateHybridKeyPair()
      : await generateX25519KeyPair();
    const secondJsKey = kind === "hybrid"
      ? await generateHybridKeyPair()
      : await generateX25519KeyPair();
    const directory = await mkdtemp(join(tmpdir(), "age-multi-recipient-"));
    try {
      const input = join(directory, "input.bin");
      const encrypted = join(directory, "encrypted.age");
      await writeFile(input, plaintext);
      const cliEncrypted = spawnSync(
        "age",
        [
          "-r",
          firstJsKey.recipient,
          "-r",
          secondJsKey.recipient,
          "-o",
          encrypted,
          input,
        ],
        { encoding: "utf8" },
      );
      assert.equal(cliEncrypted.status, 0, `official age CLI failed for ${kind} recipients`);
      const cliCiphertext = new Uint8Array(await readFile(encrypted));
      assert.deepEqual(
        await decryptWithIdentity(cliCiphertext, firstJsKey.identity),
        plaintext,
        `JS must recover the CLI ${kind} multi-recipient payload with the first identity`,
      );
      assert.deepEqual(
        await decryptWithIdentity(cliCiphertext, secondJsKey.identity),
        plaintext,
        `JS must recover the CLI ${kind} multi-recipient payload with the second identity`,
      );
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
}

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

  const ownCipher = await encryptForRecipient(fixtures[1], dotnetKey.recipient);
  const tamperedCipher = ownCipher.slice();
  tamperedCipher[tamperedCipher.length - 1] ^= 1;
  dotnet({
    op: "decrypt",
    identity: dotnetKey.identity,
    ciphertext: b64(tamperedCipher),
  }, { expectError: "invalid_ciphertext" });
  dotnet({
    op: "decrypt",
    identity: dotnetKey.identity,
    ciphertext: b64(ownCipher.slice(0, 20)),
  }, { expectError: "invalid_ciphertext" });
  const stranger = dotnet({ op: "key" });
  dotnet({
    op: "decrypt",
    identity: stranger.identity,
    ciphertext: b64(ownCipher),
  }, { expectError: "identity_mismatch" });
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

test("scrypt containers interoperate across all six JS, .NET Age, and Rust directions at binary boundaries", async () => {
  const passphrase = "synthetic shared passphrase for .NET interop";
  let syntheticDotnetCiphertext;
  for (const plaintext of fixtures) {
    // JS -> Rust, JS -> .NET
    const jsCipher = await encryptWithPassphrase(
      plaintext,
      passphrase,
      { scryptLogN: 10 },
    );
    assert.deepEqual(
      bytes(rust({
        op: "pass-decrypt",
        passphrase,
        ciphertext: b64(jsCipher),
      }).plaintext),
      plaintext,
    );
    assert.deepEqual(
      bytes(dotnet({
        op: "pass-decrypt",
        passphrase,
        ciphertext: b64(jsCipher),
      }).plaintext),
      plaintext,
    );

    // .NET -> JS, .NET -> Rust
    const dotnetCipher = dotnet({
      op: "pass-encrypt",
      passphrase,
      plaintext: b64(plaintext),
    }).ciphertext;
    syntheticDotnetCiphertext ??= dotnetCipher;
    assert.deepEqual(
      await decryptWithPassphrase(bytes(dotnetCipher), passphrase),
      plaintext,
    );
    assert.deepEqual(
      bytes(rust({
        op: "pass-decrypt",
        passphrase,
        ciphertext: dotnetCipher,
      }).plaintext),
      plaintext,
    );

    // Rust -> JS, Rust -> .NET
    const rustCipher = rust({
      op: "pass-encrypt",
      passphrase,
      plaintext: b64(plaintext),
    }).ciphertext;
    assert.deepEqual(
      await decryptWithPassphrase(bytes(rustCipher), passphrase),
      plaintext,
    );
    assert.deepEqual(
      bytes(dotnet({
        op: "pass-decrypt",
        passphrase,
        ciphertext: rustCipher,
      }).plaintext),
      plaintext,
    );
  }
  dotnet({
    op: "pass-decrypt",
    passphrase: "wrong synthetic passphrase",
    ciphertext: syntheticDotnetCiphertext,
  }, { expectError: "identity_mismatch" });
});

test("Rust and .NET peers never turn process failures into accepted rejections", () => {
  for (const mode of ["crash", "timeout", "invalid-json", "missing-capability", "unexpected-error"]) {
    const timeoutMs = mode === "timeout" ? 500 : 120_000;
    assert.throws(
      () => rust({ op: "test-control", mode }, { expectError: "truncated", timeoutMs }),
      `Rust ${mode} must not satisfy an expected decrypt rejection`,
    );
    assert.throws(
      () => dotnet({ op: "test-control", mode }, { expectError: "invalid_ciphertext", timeoutMs }),
      `.NET ${mode} must not satisfy an expected decrypt rejection`,
    );
  }
});

for (const kind of ["x25519", "hybrid"]) {
  test(`seek ${kind}: Rust-produced files support authenticated public random access`, async () => {
    const rustKey = rust({ op: "key", kind });
    const plaintext = Uint8Array.from(
      { length: 4 * 65536 + 37 },
      (_, index) => (index * 29 + 13) & 255,
    );
    const ciphertext = bytes(rust({
      op: "encrypt",
      recipient: rustKey.recipient,
      plaintext: b64(plaintext),
    }).ciphertext);
    const reads = [];
    const source = {
      size: ciphertext.length,
      async readAt(offset, length, signal) {
        reads.push({ offset, length, signal });
        return ciphertext.slice(offset, offset + length);
      },
    };
    const reader = await openSeekableAge(source, rustKey.identity, {
      maxReadBytes: 4096,
    });
    try {
      assert.deepEqual(
        await reader.readAt(65536 - 9, 31),
        plaintext.slice(65536 - 9, 65536 + 22),
      );
      assert.deepEqual(
        await reader.readAt(plaintext.length - 1, 10),
        plaintext.slice(-1),
      );
      assert.deepEqual(await reader.readAt(plaintext.length, 1), new Uint8Array());
      await assert.rejects(reader.readAt(plaintext.length + 1, 1), RangeError);
      assert.ok(reads.every(({ length }) => length <= 4096));
      assert.ok(reads.reduce((total, read) => total + read.length, 0) < ciphertext.length);
      await reader.verifyEntireFile();
    } finally {
      reader.dispose();
    }

    const marker = Buffer.from("\n--- ");
    const markerOffset = Buffer.from(ciphertext).indexOf(marker);
    assert.notEqual(markerOffset, -1);
    const macEnd = Buffer.from(ciphertext).indexOf(10, markerOffset + 1);
    assert.notEqual(macEnd, -1);
    const payloadOffset = macEnd + 1;
    const corruptFile = ciphertext.slice();
    corruptFile[payloadOffset + 16 + (65536 + 16) + 3] ^= 1;
    const corruptReader = await openSeekableAge({
      size: corruptFile.length,
      async readAt(offset, length) {
        return corruptFile.slice(offset, offset + length);
      },
    }, rustKey.identity, { maxReadBytes: 4096 });
    try {
      assert.deepEqual(
        await corruptReader.readAt(2 * 65536 + 5, 20),
        plaintext.slice(2 * 65536 + 5, 2 * 65536 + 25),
      );
      await assert.rejects(corruptReader.verifyEntireFile());
    } finally {
      corruptReader.dispose();
    }
  });
}
