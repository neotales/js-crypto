import {
  aesCbcDecrypt,
  aesCbcEncrypt,
  aesKdf,
  argon2,
  argon2Async,
  ChaCha20StreamCipher,
  hmacSha1,
  hmacSha256,
  Salsa20StreamCipher,
  sha256Sync,
  sha512Sync,
} from "./kdbx_primitives.ts";

const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

function equal(actual: unknown, expected: unknown): void {
  if (actual !== expected) {
    throw new Error(`Expected ${String(expected)}, got ${String(actual)}`);
  }
}

Deno.test("KDBX hash and HMAC match published SHA-256 vectors", () => {
  equal(
    hex(sha256Sync(new TextEncoder().encode("abc"))),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
  equal(
    hex(
      hmacSha256(
        new Uint8Array(20).fill(0x0b),
        new TextEncoder().encode("Hi There"),
      ),
    ),
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
  );
  equal(
    hex(sha512Sync(new TextEncoder().encode("abc"))),
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
      "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
  );
  equal(
    hex(
      hmacSha1(
        new Uint8Array(20).fill(0x0b),
        new TextEncoder().encode("Hi There"),
      ),
    ),
    "b617318655057264e28bc0b6fb378c8ef146be00",
  );
});

Deno.test("KeePass Argon2id matches RFC 9106's secret and personalization vector", () => {
  equal(
    hex(argon2(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), {
      variant: "argon2id",
      iterations: 3,
      memoryKiB: 32,
      parallelism: 4,
      tagLength: 32,
      knownSecret: new Uint8Array(8).fill(3),
      associatedData: new Uint8Array(12).fill(4),
    })),
    "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
  );
});

Deno.test("Argon2Async matches the synchronous vector", async () => {
  const password = new Uint8Array(32).fill(1);
  const salt = new Uint8Array(16).fill(2);
  const options = {
    variant: "argon2id" as const,
    iterations: 3,
    memoryKiB: 32,
    parallelism: 4,
    tagLength: 32,
    knownSecret: new Uint8Array(8).fill(3),
    associatedData: new Uint8Array(12).fill(4),
  };
  equal(
    hex(await argon2Async(password, salt, options)),
    "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
  );
});

Deno.test("Argon2 defaults run at the documented default memory cost", async () => {
  equal(
    hex(
      await argon2Async(
        new TextEncoder().encode("synthetic default"),
        new TextEncoder().encode("synthetic salt"),
      ),
    ),
    "dad0f83f95b1251f6b3b93bcd22595adadc116525429dc0270a6f7a45f268265",
  );
});

Deno.test("KeePass Argon2d matches RFC 9106's secret and personalization vector", () => {
  equal(
    hex(argon2(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), {
      variant: "argon2d",
      iterations: 3,
      memoryKiB: 32,
      parallelism: 4,
      tagLength: 32,
      knownSecret: new Uint8Array(8).fill(3),
      associatedData: new Uint8Array(12).fill(4),
    })),
    "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
  );
});

Deno.test("AES-CBC KDBX helpers preserve plaintext and reject invalid inputs", async () => {
  const key = new Uint8Array(32);
  const iv = new Uint8Array(16);
  const plaintext = new TextEncoder().encode("synthetic round trip");
  const ciphertext = await aesCbcEncrypt(key, iv, plaintext);
  equal(hex(await aesCbcDecrypt(key, iv, ciphertext)), hex(plaintext));
  await aesCbcEncrypt(new Uint8Array(15), iv, plaintext).then(
    () => {
      throw new Error("Expected invalid AES key to reject");
    },
    () => {},
  );
  const nistCiphertext = await aesCbcEncrypt(
    Uint8Array.from(
      "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4".match(
        /../g,
      )!,
      (x) => parseInt(x, 16),
    ),
    Uint8Array.from(
      "000102030405060708090a0b0c0d0e0f".match(/../g)!,
      (x) => parseInt(x, 16),
    ),
    Uint8Array.from(
      "6bc1bee22e409f96e93d7e117393172a".match(/../g)!,
      (x) => parseInt(x, 16),
    ),
  );
  equal(hex(nistCiphertext).slice(0, 32), "f58c4c04d6e5f1ba779eabfb5f7bfbd6");
});

Deno.test("AES-KDF validates bounded costs and returns a 32-byte transformed key", async () => {
  const input = new Uint8Array(32).fill(0x13);
  const seed = new Uint8Array(32).fill(0x42);
  equal(
    hex(await aesKdf(input, seed, 1)),
    "4bdda53524754cad55dcd463cce1d3e5c03f09d659f995c5e2a55727e471760d",
  );
  equal(
    hex(await aesKdf(input, seed, 2)),
    "e1f09e2c3e40435531cc16bbca818fe2d4f6d4809db67f699c90e578cf8dd375",
  );
  await aesKdf(input, seed, 0).then(
    () => {
      throw new Error("Expected invalid AES-KDF rounds to reject");
    },
    () => {},
  );
  await aesKdf(input, seed, 10_000_001).then(
    () => {
      throw new Error("Expected excessive AES-KDF rounds to reject");
    },
    () => {},
  );
});

Deno.test("ChaCha20 protected stream preserves partial-block state across calls", () => {
  const key = new Uint8Array(32);
  const nonce = new Uint8Array(12);
  const oneShot = new Uint8Array(97);
  const chunked = oneShot.slice();
  const whole = new ChaCha20StreamCipher(key, nonce);
  whole.transform(oneShot);
  whole.dispose();
  const pieces = new ChaCha20StreamCipher(key, nonce);
  pieces.transform(chunked.subarray(0, 13));
  pieces.transform(chunked.subarray(13, 66));
  pieces.transform(chunked.subarray(66));
  pieces.dispose();
  equal(hex(chunked), hex(oneShot));
});

Deno.test("Salsa20 protected stream preserves partial-block state across calls", () => {
  const key = new Uint8Array(32);
  const nonce = new Uint8Array(8);
  const oneShot = new Uint8Array(97);
  const chunked = oneShot.slice();
  const whole = new Salsa20StreamCipher(key, nonce);
  whole.transform(oneShot);
  whole.dispose();
  const pieces = new Salsa20StreamCipher(key, nonce);
  pieces.transform(chunked.subarray(0, 13));
  pieces.transform(chunked.subarray(13, 66));
  pieces.transform(chunked.subarray(66));
  pieces.dispose();
  equal(hex(chunked), hex(oneShot));
});
