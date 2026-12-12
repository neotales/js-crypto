import { chacha20Poly1305Decrypt, chacha20Poly1305Encrypt, shamirCombine, shamirSplit } from "@neotales/crypto";
import { assert, equalBytes } from "./assert.ts";

export async function run(): Promise<number> {
  let assertions = 0;
  const secret = new Uint8Array([0x41, 0x00, 0xff]);
  let call = 0;
  const shares = shamirSplit(secret, 3, 5, (length) => {
    const result = new Uint8Array(length);
    result[0] = ++call * 17;
    result[1] = call * 29;
    return result;
  });
  assert(shares.length === 5 && call === secret.length, "split must issue deterministic per-byte entropy");
  assertions++;
  equalBytes(shamirCombine([shares[0], shares[2], shares[4]]), secret, "threshold shares recover secret");
  assertions++;
  equalBytes(shamirCombine([shares[1], shares[2], shares[3]]), secret, "a different threshold recovers secret");
  assertions++;

  const key = new Uint8Array(32);
  const nonce = new Uint8Array(12);
  const plaintext = new Uint8Array();
  const sealed = chacha20Poly1305Encrypt(key, nonce, plaintext);
  equalBytes(sealed, new Uint8Array([
    0x4e, 0xb9, 0x72, 0xc9, 0xa8, 0xfb, 0x3a, 0x1b,
    0x38, 0x2b, 0xb4, 0xd3, 0x6f, 0x5f, 0xfa, 0xd1,
  ]), "RFC 8439 empty-message tag");
  assertions++;
  equalBytes(chacha20Poly1305Decrypt(key, nonce, sealed), plaintext, "AEAD decrypts authenticated ciphertext");
  assertions++;
  return assertions;
}
