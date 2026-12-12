import {
  decryptDotNetAes256CbcHmac,
  decryptDotNetAesGcm,
  DotNetEnvelopeBackendError,
  DotNetEnvelopeError,
  encryptDotNetAes256CbcHmac,
  encryptDotNetAesGcm,
} from "./dotnet_envelope.ts";

const password = new TextEncoder().encode("synthetic-test-password");
const plain = new TextEncoder().encode("public synthetic envelope fixture");
const metadata = new Uint8Array([0, 1, 127, 128, 255]);

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length &&
    left.every((value, index) => value === right[index]);
}

async function rejects(operation: () => Promise<unknown>): Promise<void> {
  try {
    await operation();
  } catch (error) {
    assert(
      error instanceof DotNetEnvelopeError,
      "failure should use the generic envelope error",
    );
    return;
  }
  throw new Error("expected rejection");
}

Deno.test("GCM profile round-trips empty and non-empty plaintext and uses fresh randomness", async () => {
  for (const input of [new Uint8Array(), plain]) {
    const envelope = await encryptDotNetAesGcm(password, input);
    assert(
      equalBytes(await decryptDotNetAesGcm(password, envelope), input),
      "plaintext mismatch",
    );
    const second = await encryptDotNetAesGcm(password, input);
    assert(
      !equalBytes(envelope.slice(16, 60), second.slice(16, 60)),
      "salt and nonce should be fresh",
    );
  }
});

Deno.test("GCM accepts the exact envelope limit and rejects the first byte beyond it", async () => {
  const limit = 64 * 1024 * 1024;
  const accepted = await encryptDotNetAesGcm(
    password,
    new Uint8Array(limit - 76),
  );
  assert(
    accepted.byteLength === limit,
    "exactly 64 MiB envelope should be accepted",
  );
  await rejects(() =>
    encryptDotNetAesGcm(password, new Uint8Array(limit - 75))
  );
});

Deno.test("GCM rejects wrong password, tampering, malformed header and truncation", async () => {
  const envelope = await encryptDotNetAesGcm(password, plain);
  await rejects(() =>
    decryptDotNetAesGcm(new TextEncoder().encode("wrong"), envelope)
  );
  const tampered = envelope.slice();
  tampered[tampered.length - 1] ^= 1;
  await rejects(() => decryptDotNetAesGcm(password, tampered));
  const badHeader = envelope.slice();
  badHeader[0] = 2;
  await rejects(() => decryptDotNetAesGcm(password, badHeader));
  await rejects(() => decryptDotNetAesGcm(password, envelope.slice(0, 75)));
  const expensive = envelope.slice();
  new DataView(expensive.buffer).setInt32(12, 1_000_001, true);
  await rejects(() => decryptDotNetAesGcm(password, expensive));
});

Deno.test("CBC/HMAC profile round-trips block boundaries and metadata", async () => {
  for (const length of [0, 1, 15, 16, 17, 32]) {
    const input = new Uint8Array(length).map((_, index) => index);
    const envelope = await encryptDotNetAes256CbcHmac(
      password,
      input,
      metadata,
    );
    const result = await decryptDotNetAes256CbcHmac(password, envelope);
    assert(
      equalBytes(result.plaintext, input),
      `plaintext mismatch at ${length}`,
    );
    assert(equalBytes(result.metadata, metadata), "metadata mismatch");
  }
});

Deno.test("CBC accepts the largest block-aligned envelope within 64 MiB and rejects the next block", async () => {
  const limit = 64 * 1024 * 1024;
  const maxCiphertextLength = Math.floor((limit - 74) / 16) * 16;
  const acceptedPlaintextLength = maxCiphertextLength - 1;
  const accepted = await encryptDotNetAes256CbcHmac(
    password,
    new Uint8Array(acceptedPlaintextLength),
  );
  assert(accepted.byteLength <= limit, "largest permitted envelope should fit");
  assert(
    Math.ceil((accepted.byteLength - 74) / 16) * 16 === maxCiphertextLength,
    "largest permitted ciphertext block should be used",
  );
  await rejects(() =>
    encryptDotNetAes256CbcHmac(password, new Uint8Array(maxCiphertextLength))
  );
});

Deno.test("CBC rejects wrong password, tampering, metadata/header errors and malformed lengths", async () => {
  const envelope = await encryptDotNetAes256CbcHmac(password, plain, metadata);
  await rejects(() =>
    decryptDotNetAes256CbcHmac(new TextEncoder().encode("wrong"), envelope)
  );
  for (
    const position of [
      0,
      10,
      14,
      42,
      47,
      42 + metadata.length,
      envelope.length - 1,
    ]
  ) {
    const modified = envelope.slice();
    modified[position] ^= 1;
    await rejects(() => decryptDotNetAes256CbcHmac(password, modified));
  }
  await rejects(() =>
    decryptDotNetAes256CbcHmac(password, envelope.slice(0, -1))
  );
  const negativeMetadataLength = envelope.slice();
  new DataView(negativeMetadataLength.buffer).setInt32(14, -1, true);
  await rejects(() =>
    decryptDotNetAes256CbcHmac(password, negativeMetadataLength)
  );
});

Deno.test("CBC current reader rejects both independently constructed historical MAC profiles", async () => {
  const envelope = await encryptDotNetAes256CbcHmac(password, plain, metadata);
  const salt = envelope.slice(18, 26);
  const iv = envelope.slice(26, 42);
  const ciphertext = envelope.slice(42 + metadata.length + 32);
  const material = await crypto.subtle.importKey(
    "raw",
    password,
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const raw = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 60_000 },
    material,
    256,
  );
  const keyBytes = new Uint8Array(raw);
  const macKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  for (
    const oldMacInput of [
      ciphertext,
      new Uint8Array([...iv, ...metadata, ...ciphertext]),
    ]
  ) {
    const oldTag = new Uint8Array(
      await crypto.subtle.sign("HMAC", macKey, oldMacInput),
    );
    const historical = envelope.slice();
    historical.set(oldTag, 42 + metadata.length);
    await rejects(() => decryptDotNetAes256CbcHmac(password, historical));
  }
  keyBytes.fill(0);
});

Deno.test("backend unavailability is distinct from invalid-envelope authentication", async () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "crypto");
  Object.defineProperty(globalThis, "crypto", {
    configurable: true,
    value: undefined,
  });
  try {
    try {
      await encryptDotNetAesGcm(password, plain);
      throw new Error("expected backend failure");
    } catch (error) {
      assert(
        error instanceof DotNetEnvelopeBackendError,
        "unavailable Web Crypto should be backend error",
      );
    }
  } finally {
    if (original) Object.defineProperty(globalThis, "crypto", original);
  }
});
