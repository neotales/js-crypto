import assert from "node:assert/strict";
import test from "node:test";
import {
  decryptDotNetAes256CbcHmac,
  decryptDotNetAesGcm,
  DotNetEnvelopeBackendError,
  DotNetEnvelopeError,
  encryptDotNetAes256CbcHmac,
  encryptDotNetAesGcm,
} from "../jsr/crypto/dotnet_envelope.ts";

const passwordBytes = Buffer.from("synthetic node password");
const plaintextBytes = Buffer.from("offset Buffer fixture");
const metadataBytes = Buffer.from([0, 1, 127, 128, 255]);
const password = Buffer.concat([
  Buffer.from([0xaa]),
  passwordBytes,
  Buffer.from([0xbb]),
]).subarray(1, -1);
const plaintext = Buffer.concat([
  Buffer.from([0xaa]),
  plaintextBytes,
  Buffer.from([0xbb]),
]).subarray(1, -1);
const metadata = Buffer.concat([
  Buffer.from([0xaa]),
  metadataBytes,
  Buffer.from([0xbb]),
]).subarray(1, -1);
const equal = (left, right) =>
  assert.deepEqual(Buffer.from(left), Buffer.from(right));

const realCrypto = globalThis.crypto;
const replaceCrypto = (crypto) => {
  Object.defineProperty(globalThis, "crypto", {
    configurable: true,
    value: crypto,
  });
};
const restoreCrypto = () => replaceCrypto(realCrypto);

function withSubtle(overrides) {
  replaceCrypto({
    getRandomValues: realCrypto.getRandomValues.bind(realCrypto),
    subtle: new Proxy(realCrypto.subtle, {
      get(target, property) {
        if (property in overrides) return overrides[property];
        const result = Reflect.get(target, property, target);
        return typeof result === "function" ? result.bind(target) : result;
      },
    }),
  });
}

function gatedSubtle() {
  let markStarted;
  let release;
  const started = new Promise((resolve) => markStarted = resolve);
  const blocked = new Promise((resolve) => release = resolve);
  const subtle = new Proxy(realCrypto.subtle, {
    get(target, property) {
      const result = Reflect.get(target, property, target);
      if (property === "importKey") {
        return async (...args) => {
          markStarted();
          await blocked;
          return await result.apply(target, args);
        };
      }
      return typeof result === "function" ? result.bind(target) : result;
    },
  });
  replaceCrypto({
    getRandomValues: realCrypto.getRandomValues.bind(realCrypto),
    subtle,
  });
  return { started, release };
}

test("Node Buffer offset views round-trip without reading pooled backing bytes", async () => {
  try {
    const gcm = await encryptDotNetAesGcm(password, plaintext);
    const gcmParent = Buffer.concat([
      Buffer.from([0xde, 0xad]),
      gcm,
      Buffer.from([0xbe, 0xef]),
    ]);
    equal(
      await decryptDotNetAesGcm(password, gcmParent.subarray(2, -2)),
      plaintextBytes,
    );

    const cbc = await encryptDotNetAes256CbcHmac(password, plaintext, metadata);
    const cbcParent = Buffer.concat([
      Buffer.from([0xde, 0xad]),
      cbc,
      Buffer.from([0xbe, 0xef]),
    ]);
    const opened = await decryptDotNetAes256CbcHmac(
      password,
      cbcParent.subarray(2, -2),
    );
    equal(opened.plaintext, plaintextBytes);
    equal(opened.metadata, metadataBytes);
  } finally {
    restoreCrypto();
  }
});

test("Node snapshots Buffer views before pending GCM and CBC encrypt/decrypt calls", async () => {
  const originalPassword = Buffer.from(password);
  const originalPlaintext = Buffer.from(plaintext);
  const originalMetadata = Buffer.from(metadata);
  try {
    let gate = gatedSubtle();
    const gcmTask = encryptDotNetAesGcm(password, plaintext);
    await gate.started;
    password.fill(0);
    plaintext.fill(0);
    gate.release();
    const gcm = await gcmTask;
    equal(await decryptDotNetAesGcm(originalPassword, gcm), originalPlaintext);

    password.set(originalPassword);
    plaintext.set(originalPlaintext);
    gate = gatedSubtle();
    const cbcTask = encryptDotNetAes256CbcHmac(password, plaintext, metadata);
    await gate.started;
    password.fill(0);
    plaintext.fill(0);
    metadata.fill(0);
    gate.release();
    const cbc = await cbcTask;
    const cbcOpened = await decryptDotNetAes256CbcHmac(originalPassword, cbc);
    equal(cbcOpened.plaintext, originalPlaintext);
    equal(cbcOpened.metadata, originalMetadata);

    password.set(originalPassword);
    gate = gatedSubtle();
    const gcmView = Buffer.concat([Buffer.from([1]), gcm, Buffer.from([2])])
      .subarray(1, -1);
    const gcmOpenTask = decryptDotNetAesGcm(password, gcmView);
    await gate.started;
    password.fill(0);
    gcmView.fill(0);
    gate.release();
    equal(await gcmOpenTask, originalPlaintext);

    password.set(originalPassword);
    gate = gatedSubtle();
    const cbcView = Buffer.concat([Buffer.from([1]), cbc, Buffer.from([2])])
      .subarray(1, -1);
    const cbcOpenTask = decryptDotNetAes256CbcHmac(password, cbcView);
    await gate.started;
    password.fill(0);
    cbcView.fill(0);
    gate.release();
    const result = await cbcOpenTask;
    equal(result.plaintext, originalPlaintext);
    equal(result.metadata, originalMetadata);
  } finally {
    restoreCrypto();
  }
});

test("Node classifies every OperationError by the operation that failed", async () => {
  const fail = async (method, operation) => {
    const error = new DOMException("synthetic", "OperationError");
    withSubtle({
      [method]: async () => {
        throw error;
      },
    });
    await assert.rejects(operation, DotNetEnvelopeBackendError);
  };
  try {
    await fail("importKey", () => encryptDotNetAesGcm(password, plaintext));
    await fail("deriveKey", () => encryptDotNetAesGcm(password, plaintext));
    await fail("encrypt", () => encryptDotNetAesGcm(password, plaintext));
    await fail(
      "deriveBits",
      () => encryptDotNetAes256CbcHmac(password, plaintext, metadata),
    );
    await fail(
      "encrypt",
      () => encryptDotNetAes256CbcHmac(password, plaintext, metadata),
    );
    await fail(
      "sign",
      () => encryptDotNetAes256CbcHmac(password, plaintext, metadata),
    );
    let importCount = 0;
    withSubtle({
      importKey: async (...args) => {
        importCount++;
        if (importCount === 2) {
          throw new DOMException("synthetic", "OperationError");
        }
        return await realCrypto.subtle.importKey(...args);
      },
    });
    await assert.rejects(
      encryptDotNetAes256CbcHmac(password, plaintext, metadata),
      DotNetEnvelopeBackendError,
    );

    const gcm = await encryptDotNetAesGcm(password, plaintext);
    withSubtle({
      decrypt: async () => {
        throw new DOMException("synthetic", "OperationError");
      },
    });
    await assert.rejects(
      decryptDotNetAesGcm(password, gcm),
      DotNetEnvelopeError,
    );

    const cbc = await encryptDotNetAes256CbcHmac(password, plaintext, metadata);
    withSubtle({
      verify: async () => {
        throw new DOMException("synthetic", "OperationError");
      },
    });
    await assert.rejects(
      decryptDotNetAes256CbcHmac(password, cbc),
      DotNetEnvelopeBackendError,
    );
    withSubtle({
      decrypt: async () => {
        throw new DOMException("synthetic", "OperationError");
      },
    });
    await assert.rejects(
      decryptDotNetAes256CbcHmac(password, cbc),
      DotNetEnvelopeError,
    );
  } finally {
    restoreCrypto();
  }
});
