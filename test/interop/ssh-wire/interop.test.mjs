import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import {
  certificateChainToRfc6187Wire,
  certificateFromAuthorizedKey,
  certificateFromLegacySshWire,
  certificateToAuthorizedKey,
  certificateToLegacySshWire,
} from "../../../jsr/x509/mod.ts";

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const manifest = join(repositoryRoot, "test/interop/ssh-wire/Cargo.toml");

// Public synthetic RSA certificate fixture. It contains no private key.
const certificatePem = `-----BEGIN CERTIFICATE-----
MIIDKDCCAhCgAwIBAgIUeQ3ERu3J15e1+Ufg4bvdBkXvmJwwDQYJKoZIhvcNAQEL
BQAwNDEaMBgGA1UEAwwRc3ludGhldGljLmV4YW1wbGUxFjAUBgNVBAoMDU5lb3Rh
bGVzIFRlc3QwHhcNMjYxMjEyMDcwMTUyWhcNMjYxMjE0MDcwMTUyWjA0MRowGAYD
VQQDDBFzeW50aGV0aWMuZXhhbXBsZTEWMBQGA1UECgwNTmVvdGFsZXMgVGVzdDCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKaE7ODCYFLbGgTdl7vYd6Jm
v00ajws71Yxjii4j3T5dCjaKWlOYQfa0cyOhxlhOEbeSJyGBaMUeYTtYSxsaL4sQ
4TnaJbVA3CDVxo7c+zPVohoCCsLXYzSB5waKgwTiUByH72seNZNrIBQxl6H6JcGg
P/jKPMURx+vs/MlMWmXSlvQufgFZ/omPKbtue5S7c4oxWDcmJGzl+IGIrrS9mBTN
Z1Zf0D/2a8pGZff1CrG4zSctVvVx9ZAVUZZlcoDl2ZYWDXi8UOtzzPfchb9UhD6g
ZjfZZ4A+MMzF+I39Cq8ex4U47hRmqcsUAtudNzXGF6+VwKG8UpipBT47CEGKRhEC
AwEAAaMyMDAwHQYDVR0OBBYEFJcR1/hFuaX+ZC3gqG2aKq+L+FE/MA8GA1UdEwEB
/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAAZgynCu3+sIZTG5LVMZKrEotCb8
RBPaddeTeHmkCJMepPbQLaUaYK2LlGk3aPCKf35ajzuyO5y2iCPRH6CUs/LqWY8F
RhFriX4Y2RSWXoe7dYqCwbxJRYz7sADoEBG8dbeLo2t46/gTy0sHUDjpLoLja2U2
f7Y4v7G09QfiZp3jXHjGLU4YQav97eOPVPgEqLPzZh30sdH0ldtZpJqVyyRxeF6t
zZBpe0iukDCShbZWFCsgVBDt8S81I5bFKguaMpaz5IIgumX8xXOHx/T/hqbLx4Zp
ITOA7jVBeLT7EbAW3eOALsXrf7RnZsaEpEYDBlgeB7M7Ot3Ch2KlItYQekU=
-----END CERTIFICATE-----`;

function runCargo(args, targetDirectory) {
  const result = spawnSync("cargo", args, {
    cwd: repositoryRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      CARGO_TARGET_DIR: targetDirectory,
    },
  });
  assert.equal(
    result.status,
    0,
    `Cargo interop command failed with status ${String(result.status)}`,
  );
}

function assertBytesEqual(actual, expected) {
  assert.deepEqual(Uint8Array.from(actual), Uint8Array.from(expected));
}

test("pinned Rust and JavaScript agree byte-for-byte on legacy SSH certificate formats", async () => {
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "x509-ssh-wire-"));
  try {
    const certificate = Buffer.from(
      certificatePem.replace(/-----[^-]+-----/g, "").replace(/\s/g, ""),
      "base64",
    );
    const javascriptWire = certificateToLegacySshWire(certificate);
    const javascriptText = certificateToAuthorizedKey(certificate);
    const rfc6187Wire = certificateChainToRfc6187Wire({
      keyType: "x509v3-ssh-rsa",
      certificates: [certificate],
      ocspResponses: [],
    });
    assert.notDeepEqual(rfc6187Wire, javascriptWire);

    const certPath = join(temporaryDirectory, "public-synthetic.der");
    const jsWirePath = join(temporaryDirectory, "javascript-wire.bin");
    const jsTextPath = join(temporaryDirectory, "javascript-authorized.txt");
    const outputDirectory = join(temporaryDirectory, "outputs");
    await mkdir(outputDirectory);
    await writeFile(certPath, certificate);
    await writeFile(jsWirePath, javascriptWire);
    await writeFile(jsTextPath, javascriptText);

    runCargo([
      "+1.100.0",
      "run",
      "--quiet",
      "--locked",
      "--manifest-path",
      manifest,
      "--",
      "round-trip",
      certPath,
      jsWirePath,
      jsTextPath,
      outputDirectory,
    ], join(temporaryDirectory, "cargo-target"));

    assertBytesEqual(await readFile(join(outputDirectory, "rust-wire.bin")), javascriptWire);
    assert.equal(await readFile(join(outputDirectory, "rust-authorized.txt"), "utf8"), javascriptText);
    for (const name of [
      "decoded-js-wire.der",
      "decoded-js-authorized.der",
      "decoded-rust-wire.der",
      "decoded-rust-authorized.der",
    ]) {
      assertBytesEqual(await readFile(join(outputDirectory, name)), certificate);
    }
    assertBytesEqual(
      certificateFromLegacySshWire(await readFile(join(outputDirectory, "rust-wire.bin"))),
      certificate,
    );
    assertBytesEqual(
      certificateFromAuthorizedKey(await readFile(join(outputDirectory, "rust-authorized.txt"), "utf8")),
      certificate,
    );

    const rfcPath = join(temporaryDirectory, "rfc6187-wire.bin");
    await writeFile(rfcPath, rfc6187Wire);
    runCargo([
      "+1.100.0",
      "run",
      "--quiet",
      "--locked",
      "--manifest-path",
      manifest,
      "--",
      "reject-rfc6187",
      rfcPath,
    ], join(temporaryDirectory, "cargo-target"));
  } finally {
    await rm(temporaryDirectory, { recursive: true, force: true });
  }
});
