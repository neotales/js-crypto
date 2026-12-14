/**
 * ChaCha20, Salsa20, and IETF ChaCha20-Poly1305.
 * Stream ciphers are unauthenticated: use the AEAD API for new encryption formats.
 */
import type { Bytes } from "./utils.ts";
/**
 * XORs bytes with IETF ChaCha20 keystream; this primitive provides no authentication.
 * `key` is 32 bytes and `nonce` is 12 bytes. Never reuse a nonce with the same key.
 * `counter` is an unsigned 32-bit block index; each block is 64 bytes. The request
 * must fit through block 0xffffffff, inclusive. This allocates an output as large
 * as `input`; callers must keep it within the runtime's typed-array allocation limit.
 */
export declare function chacha20(key: Uint8Array, nonce: Uint8Array, input: Uint8Array, counter?: number): Bytes;
/**
 * XORs bytes with Salsa20/20 keystream; this primitive provides no authentication.
 * `key` is 16 or 32 bytes and `nonce` is 8 bytes. Never reuse a nonce with the same key.
 * `counter` is the starting 64-byte block index. JavaScript numbers are only exact
 * through `Number.MAX_SAFE_INTEGER`, so higher counters are not supported. The call
 * allocates an output as large as `input`; callers must keep it within runtime limits.
 */
export declare function salsa20(key: Uint8Array, nonce: Uint8Array, input: Uint8Array, counter?: number): Bytes;
/**
 * Encrypts and authenticates with RFC 8439 ChaCha20-Poly1305; output is ciphertext followed by its 16-byte tag.
 * `key` is 32 bytes; `nonce` is 12 bytes and must never repeat under the same key.
 * The internal ChaCha block counter starts at 1, leaving at most 0xffffffff data
 * blocks (64 bytes each). Output allocation is proportional to plaintext size and
 * remains subject to the runtime's typed-array limit. Inputs are borrowed
 * synchronously, never modified, and may be non-overlapping views of shared
 * storage. Do not mutate shared input memory concurrently with this call. The
 * returned bytes have independent storage. Wrong key or nonce lengths throw
 * `RangeError`; other backend validation failures propagate. JavaScript
 * execution is not guaranteed constant-time.
 */
export declare function chacha20Poly1305Encrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array): Bytes;
/**
 * Authenticates before decrypting; rejects truncated or modified ciphertext.
 * `key` is 32 bytes and `nonce` is 12 bytes; the nonce must match the encryption
 * call and must not be reused under the same key. Inputs are borrowed
 * synchronously, never modified, and may be non-overlapping views of shared
 * storage. Do not mutate shared input memory concurrently with this call. The
 * returned bytes have independent storage. Wrong key or nonce lengths and
 * ciphertext shorter than the 16-byte tag throw `RangeError`; an authentication
 * failure throws `Error` with message `ChaCha20-Poly1305 authentication failed.`
 * Other backend validation failures propagate. JavaScript execution is not
 * guaranteed constant-time.
 */
export declare function chacha20Poly1305Decrypt(key: Uint8Array, nonce: Uint8Array, input: Uint8Array, aad?: Uint8Array): Bytes;
