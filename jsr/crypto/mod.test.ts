import { shamirCombine, shamirSplit } from "./mod.ts";
import { chacha20, chacha20Poly1305Decrypt, chacha20Poly1305Encrypt, salsa20 } from "./mod.ts";
import type { Bytes } from "./utils.ts";

function hex(text: string): Bytes {
  const result = new Uint8Array((text.length / 2) | 0);
  for (let i = 0; i < result.length; i++) result[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return result;
}
function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

Deno.test("ChaCha20 RFC 8439 block vector", () => {
  const key = Uint8Array.from({ length: 32 }, (_, index) => index);
  const nonce = hex("000000090000004a00000000");
  const plaintext = new Uint8Array(64);
  const actual = chacha20(key, nonce, plaintext, 1);
  if (toHex(actual) !== "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" +
    "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e") {
    throw new Error("RFC 8439 ChaCha20 block vector mismatch");
  }
});

Deno.test("Salsa20/20 eSTREAM zero-key vector", () => {
  const actual = salsa20(new Uint8Array(32), new Uint8Array(8), new Uint8Array(64));
  const expected = "9a97f65b9b4c721b960a672145fca8d4e32e67f9111ea979ce9c4826806aeee6" +
    "3de9c0da2bd7f91ebcb2639bf989c6251b29bf38d39a9bdce7c55f4b2ac12a39";
  if (toHex(actual) !== expected) throw new Error("Salsa20 vector mismatch");
});

Deno.test("Salsa20/20 128-bit-key eSTREAM Set 1 vector 0", () => {
  // Public eSTREAM Salsa20 test vector.
  const key = hex("80000000000000000000000000000000");
  const expected = "4dfa5e481da23ea09a31022050859936da52fcee218005164f267cb65f5cfd7f" +
    "2b4f97e0ff16924a52df269515110a07f9e460bc65ef95da58f740b7d1dbb0aa";
  if (toHex(salsa20(key, new Uint8Array(8), new Uint8Array(64))) !== expected) {
    throw new Error("Salsa20 128-bit-key vector mismatch");
  }
});

Deno.test("ChaCha20-Poly1305 RFC 8439 section 2.8.2 full vector", () => {
  const key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  const nonce = hex("070000004041424344454647");
  const aad = hex("50515253c0c1c2c3c4c5c6c7");
  const plaintext = new TextEncoder().encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const encrypted = chacha20Poly1305Encrypt(key, nonce, plaintext, aad);
  const expected = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
    "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691";
  if (toHex(encrypted) !== expected) throw new Error("RFC 8439 AEAD vector mismatch");
  if (new TextDecoder().decode(chacha20Poly1305Decrypt(key, nonce, encrypted, aad)) !== new TextDecoder().decode(plaintext)) {
    throw new Error("authenticated decryption roundtrip mismatch");
  }
  encrypted[0] ^= 1;
  let rejected = false;
  try { chacha20Poly1305Decrypt(key, nonce, encrypted, aad); } catch { rejected = true; }
  if (!rejected) throw new Error("modified ciphertext was accepted");
  const fresh = chacha20Poly1305Encrypt(key, nonce, plaintext, aad);
  fresh[fresh.length - 1] ^= 1;
  rejected = false;
  try { chacha20Poly1305Decrypt(key, nonce, fresh, aad); } catch { rejected = true; }
  if (!rejected) throw new Error("modified authentication tag was accepted");
  rejected = false;
  try { chacha20Poly1305Decrypt(key, nonce, chacha20Poly1305Encrypt(key, nonce, plaintext, aad), hex("00")); } catch { rejected = true; }
  if (!rejected) throw new Error("wrong associated data was accepted");
  rejected = false;
  try { chacha20Poly1305Decrypt(key, nonce, new Uint8Array(15), aad); } catch { rejected = true; }
  if (!rejected) throw new Error("truncated tag was accepted");
  rejected = false;
  try { chacha20Poly1305Encrypt(key, new Uint8Array(11), plaintext, aad); } catch { rejected = true; }
  if (!rejected) throw new Error("wrong AEAD nonce length was accepted");
});

Deno.test("ChaCha20 and Salsa20 enforce nonce, key, and counter limits", () => {
  const zero = new Uint8Array(64);
  const key = new Uint8Array(32);
  if (chacha20(key, new Uint8Array(12), zero, 0xffffffff).length !== 64) {
    throw new Error("maximum ChaCha block counter should support one block");
  }
  let rejected = false;
  try { chacha20(key, new Uint8Array(12), new Uint8Array(65), 0xffffffff); } catch { rejected = true; }
  if (!rejected) throw new Error("ChaCha counter wrap was accepted");
  rejected = false;
  try { chacha20(key, new Uint8Array(11), new Uint8Array()); } catch { rejected = true; }
  if (!rejected) throw new Error("wrong ChaCha nonce length was accepted");
  rejected = false;
  try { salsa20(new Uint8Array(16), new Uint8Array(8), new Uint8Array(65), Number.MAX_SAFE_INTEGER); } catch { rejected = true; }
  if (!rejected) throw new Error("Salsa counter rollover was accepted");
  if (salsa20(new Uint8Array(16), new Uint8Array(8), new Uint8Array(64)).length !== 64) {
    throw new Error("16-byte Salsa key path failed");
  }
});

Deno.test("Shamir public API reconstructs from threshold shares", () => {
  const secret = Uint8Array.of(1, 2, 3, 0xfe);
  let sequence = 0;
  const shares = shamirSplit(secret, 3, 5, (length) =>
    Uint8Array.from({ length }, () => ++sequence & 255));
  if (shamirCombine([shares[0], shares[2], shares[4]]).some((byte, index) => byte !== secret[index])) {
    throw new Error("threshold shares did not reconstruct the input");
  }
});

Deno.test("Shamir rejects duplicate indexes", () => {
  const shares = shamirSplit(Uint8Array.of(4), 2, 2, (length) => new Uint8Array(length).fill(7));
  let rejected = false;
  try {
    shamirCombine([shares[0], { ...shares[1], index: shares[0].index }]);
  } catch (error) {
    rejected = error instanceof RangeError;
  }
  if (!rejected) throw new Error("duplicate share index was accepted");
});
