import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  decryptWithIdentity,
  decryptWithPassphrase,
  encryptForRecipient,
  encryptWithPassphrase,
  generateX25519KeyPair,
} from "../../../npm/age/mod.js";
import {
  Decrypter,
  Encrypter,
  generateHybridIdentity,
  identityToRecipient,
} from "age-encryption";

const rustBin = new URL("./target/debug/age-interop-harness", import.meta.url).pathname;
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
    timeout: 30_000,
  });
  assert.equal(result.error, undefined, "Rust harness could not start");
  if (expectedFailure) {
    assert.notEqual(result.status, 0, "Rust unexpectedly accepted invalid ciphertext");
    return;
  }
  assert.equal(result.status, 0, "Rust interoperability operation failed");
  return JSON.parse(result.stdout);
}

async function jsEncrypt(kind, recipient, plaintext) {
  if (kind === "x25519") return await encryptForRecipient(plaintext, recipient);
  const encrypter = new Encrypter();
  encrypter.addRecipient(recipient);
  return await encrypter.encrypt(plaintext);
}

async function jsDecrypt(kind, identity, ciphertext) {
  if (kind === "x25519") return await decryptWithIdentity(ciphertext, identity);
  const decrypter = new Decrypter();
  decrypter.addIdentity(identity);
  return await decrypter.decrypt(ciphertext);
}

for (const kind of ["x25519", "hybrid"]) {
  test(`${kind}: JS and Rust round-trip both ways across binary size boundaries`, async () => {
    const rustKey = rust({ op: "key", kind });
    const jsKey = kind === "x25519"
      ? await generateX25519KeyPair()
      : await (async () => {
        const identity = await generateHybridIdentity();
        return { identity, recipient: await identityToRecipient(identity) };
      })();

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

    const badCipher = new Uint8Array(await jsEncrypt(kind, rustKey.recipient, fixtures[1]));
    badCipher[badCipher.length - 1] ^= 1;
    rust({ op: "decrypt", identity: rustKey.identity, ciphertext: b64(badCipher) }, { expectedFailure: true });
    await assert.rejects(jsDecrypt(kind, jsKey.identity, badCipher));
    await assert.rejects(jsDecrypt(kind, jsKey.identity, badCipher.slice(0, 20)));
    rust({ op: "decrypt", identity: rust({ op: "key", kind }).identity, ciphertext: b64(await jsEncrypt(kind, rustKey.recipient, fixtures[1])) }, { expectedFailure: true });
    await assert.rejects(jsDecrypt(kind, rustKey.identity, await jsEncrypt(kind, jsKey.recipient, fixtures[1])));
  });
}

test("official age v1.4.0 CLI and JS interoperate both ways without persisting identities", async () => {
  const version = spawnSync("age", ["--version"], { encoding: "utf8" });
  assert.equal(version.status, 0, "official age CLI v1.4.0 is required");
  assert.match(version.stdout, /v1\.4\.0/, "age CLI must be exactly v1.4.0");
  const key = await generateX25519KeyPair();
  const directory = await mkdtemp(join(tmpdir(), "age-interop-"));
  try {
    const input = join(directory, "input.bin");
    const encrypted = join(directory, "encrypted.age");
    const output = join(directory, "output.bin");
    const identity = join(directory, "identity.txt");
    await writeFile(input, fixtures[3]);
    await writeFile(identity, `${key.identity}\n`, { mode: 0o600 });

    const cliEncrypted = spawnSync("age", ["-r", key.recipient, "-o", encrypted, input], { encoding: "utf8" });
    assert.equal(cliEncrypted.status, 0, "official age CLI failed to encrypt");
    assert.deepEqual(await decryptWithIdentity(new Uint8Array(await readFile(encrypted)), key.identity), fixtures[3]);

    await writeFile(encrypted, await encryptForRecipient(fixtures[3], key.recipient));
    const cliDecrypted = spawnSync("age", ["-d", "-i", identity, "-o", output, encrypted], { encoding: "utf8" });
    assert.equal(cliDecrypted.status, 0, "official age CLI failed to decrypt");
    assert.deepEqual(new Uint8Array(await readFile(output)), fixtures[3]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("scrypt passphrase encryption interoperates both ways with pinned Rust", async () => {
  const passphrase = "synthetic interoperability passphrase";
  const plaintext = fixtures[1];
  const jsCipher = await encryptWithPassphrase(plaintext, passphrase);
  assert.deepEqual(
    bytes(rust({ op: "pass-decrypt", passphrase, ciphertext: b64(jsCipher) }).plaintext),
    plaintext,
  );
  const rustCipher = bytes(rust({
    op: "pass-encrypt",
    passphrase,
    plaintext: b64(plaintext),
  }).ciphertext);
  assert.deepEqual(await decryptWithPassphrase(rustCipher, passphrase), plaintext);
  await assert.rejects(decryptWithPassphrase(rustCipher, "wrong synthetic passphrase"));
});
