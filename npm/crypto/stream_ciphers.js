const rotl = (value, count) => (value << count | value >>> (32 - count)) >>> 0;
const read32 = (bytes, offset) => (bytes[offset] | bytes[offset + 1] << 8 | bytes[offset + 2] << 16 | bytes[offset + 3] << 24) >>> 0;
const write32 = (bytes, offset, value) => {
    bytes[offset] = value;
    bytes[offset + 1] = value >>> 8;
    bytes[offset + 2] = value >>> 16;
    bytes[offset + 3] = value >>> 24;
};
function length(value, size, name) {
    if (value.length !== size)
        throw new RangeError(`${name} must be ${size} bytes.`);
}
function concat(...parts) {
    const output = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        output.set(part, offset);
        offset += part.length;
    }
    return output;
}
function chachaBlock(key, nonce, counter) {
    length(key, 32, "ChaCha20 key");
    length(nonce, 12, "ChaCha20 nonce");
    if (!Number.isInteger(counter) || counter < 0 || counter > 0xffffffff) {
        throw new RangeError("ChaCha20 block counter is out of range.");
    }
    const constants = new TextEncoder().encode("expand 32-byte k");
    const initial = new Uint32Array(16);
    for (let i = 0; i < 4; i++)
        initial[i] = read32(constants, i * 4);
    for (let i = 0; i < 8; i++)
        initial[i + 4] = read32(key, i * 4);
    initial[12] = counter;
    for (let i = 0; i < 3; i++)
        initial[i + 13] = read32(nonce, i * 4);
    const state = initial.slice();
    const qr = (a, b, c, d) => {
        state[a] = (state[a] + state[b]) >>> 0;
        state[d] = rotl(state[d] ^ state[a], 16);
        state[c] = (state[c] + state[d]) >>> 0;
        state[b] = rotl(state[b] ^ state[c], 12);
        state[a] = (state[a] + state[b]) >>> 0;
        state[d] = rotl(state[d] ^ state[a], 8);
        state[c] = (state[c] + state[d]) >>> 0;
        state[b] = rotl(state[b] ^ state[c], 7);
    };
    for (let round = 0; round < 10; round++) {
        qr(0, 4, 8, 12);
        qr(1, 5, 9, 13);
        qr(2, 6, 10, 14);
        qr(3, 7, 11, 15);
        qr(0, 5, 10, 15);
        qr(1, 6, 11, 12);
        qr(2, 7, 8, 13);
        qr(3, 4, 9, 14);
    }
    const result = new Uint8Array(64);
    for (let i = 0; i < 16; i++)
        write32(result, i * 4, (state[i] + initial[i]) >>> 0);
    return result;
}
/**
 * XORs bytes with IETF ChaCha20 keystream; this primitive provides no authentication.
 * `key` is 32 bytes and `nonce` is 12 bytes. Never reuse a nonce with the same key.
 * `counter` is an unsigned 32-bit block index; each block is 64 bytes. The request
 * must fit through block 0xffffffff, inclusive. This allocates an output as large
 * as `input`; callers must keep it within the runtime's typed-array allocation limit.
 */
export function chacha20(key, nonce, input, counter = 0) {
    length(key, 32, "ChaCha20 key");
    length(nonce, 12, "ChaCha20 nonce");
    if (!Number.isInteger(counter) || counter < 0 || counter > 0xffffffff) {
        throw new RangeError("ChaCha20 counter is out of range.");
    }
    const output = new Uint8Array(input.length);
    for (let offset = 0; offset < input.length; offset += 64) {
        const blockCounter = counter + offset / 64;
        if (blockCounter > 0xffffffff)
            throw new RangeError("ChaCha20 counter exhausted.");
        const stream = chachaBlock(key, nonce, blockCounter);
        for (let i = 0; i < Math.min(64, input.length - offset); i++)
            output[offset + i] = input[offset + i] ^ stream[i];
    }
    return output;
}
/**
 * XORs bytes with Salsa20/20 keystream; this primitive provides no authentication.
 * `key` is 16 or 32 bytes and `nonce` is 8 bytes. Never reuse a nonce with the same key.
 * `counter` is the starting 64-byte block index. JavaScript numbers are only exact
 * through `Number.MAX_SAFE_INTEGER`, so higher counters are not supported. The call
 * allocates an output as large as `input`; callers must keep it within runtime limits.
 */
export function salsa20(key, nonce, input, counter = 0) {
    if (key.length !== 16 && key.length !== 32)
        throw new RangeError("Salsa20 key must be 16 or 32 bytes.");
    length(nonce, 8, "Salsa20 nonce");
    if (!Number.isSafeInteger(counter) || counter < 0)
        throw new RangeError("Salsa20 counter is invalid.");
    const sigma = new TextEncoder().encode(key.length === 32 ? "expand 32-byte k" : "expand 16-byte k");
    const output = new Uint8Array(input.length);
    for (let offset = 0; offset < input.length; offset += 64) {
        const blockCounter = counter + offset / 64;
        if (!Number.isSafeInteger(blockCounter) || blockCounter > 0xffffffffffffffff)
            throw new RangeError("Salsa20 counter exhausted.");
        const s = new Uint32Array(16);
        s[0] = read32(sigma, 0);
        s[5] = read32(sigma, 4);
        s[10] = read32(sigma, 8);
        s[15] = read32(sigma, 12);
        for (let i = 0; i < 4; i++) {
            s[1 + i] = read32(key, i * 4);
            s[11 + i] = read32(key, (key.length === 32 ? 16 : 0) + i * 4);
        }
        s[6] = read32(nonce, 0);
        s[7] = read32(nonce, 4);
        s[8] = blockCounter >>> 0;
        s[9] = Math.floor(blockCounter / 0x100000000) >>> 0;
        const initial = s.slice();
        const q = (a, b, c, d) => {
            s[b] ^= rotl((s[a] + s[d]) >>> 0, 7);
            s[c] ^= rotl((s[b] + s[a]) >>> 0, 9);
            s[d] ^= rotl((s[c] + s[b]) >>> 0, 13);
            s[a] ^= rotl((s[d] + s[c]) >>> 0, 18);
        };
        for (let r = 0; r < 10; r++) {
            q(0, 4, 8, 12);
            q(5, 9, 13, 1);
            q(10, 14, 2, 6);
            q(15, 3, 7, 11);
            q(0, 1, 2, 3);
            q(5, 6, 7, 4);
            q(10, 11, 8, 9);
            q(15, 12, 13, 14);
        }
        for (let i = 0; i < Math.min(64, input.length - offset); i++) {
            const word = i >>> 2;
            output[offset + i] = input[offset + i] ^ ((s[word] + initial[word]) >>> (8 * (i & 3)) & 255);
        }
    }
    return output;
}
function poly1305(key, message) {
    length(key, 32, "Poly1305 key");
    const little = (bytes) => {
        let value = 0n;
        for (let i = bytes.length - 1; i >= 0; i--)
            value = value << 8n | BigInt(bytes[i]);
        return value;
    };
    const rBytes = key.slice(0, 16);
    rBytes[3] &= 15;
    rBytes[4] &= 252;
    rBytes[7] &= 15;
    rBytes[8] &= 252;
    rBytes[11] &= 15;
    rBytes[12] &= 252;
    rBytes[15] &= 15;
    const r = little(rBytes);
    let acc = 0n;
    for (let offset = 0; offset < message.length; offset += 16) {
        const part = message.subarray(offset, Math.min(offset + 16, message.length));
        acc = ((acc + little(concat(part, Uint8Array.of(1)))) * r) % ((1n << 130n) - 5n);
    }
    const tagValue = (acc + little(key.subarray(16))) & ((1n << 128n) - 1n);
    const tag = new Uint8Array(16);
    for (let i = 0; i < tag.length; i++)
        tag[i] = Number(tagValue >> BigInt(8 * i) & 255n);
    return tag;
}
function macInput(ciphertext, aad) {
    const pad = (n) => new Uint8Array((16 - n % 16) % 16);
    const sizes = new Uint8Array(16);
    const view = new DataView(sizes.buffer);
    view.setBigUint64(0, BigInt(aad.length), true);
    view.setBigUint64(8, BigInt(ciphertext.length), true);
    return concat(aad, pad(aad.length), ciphertext, pad(ciphertext.length), sizes);
}
/**
 * Encrypts and authenticates with RFC 8439 ChaCha20-Poly1305; output is ciphertext followed by its 16-byte tag.
 * `key` is 32 bytes; `nonce` is 12 bytes and must never repeat under the same key.
 * The internal ChaCha block counter starts at 1, leaving at most 0xffffffff data
 * blocks (64 bytes each). Output allocation is proportional to plaintext size and
 * remains subject to the runtime's typed-array limit. JavaScript BigInt arithmetic
 * is not guaranteed constant-time; do not use this implementation where local timing
 * attacks are in scope without a separately audited, suitable implementation.
 */
export function chacha20Poly1305Encrypt(key, nonce, plaintext, aad = new Uint8Array()) {
    length(key, 32, "ChaCha20-Poly1305 key");
    length(nonce, 12, "ChaCha20-Poly1305 nonce");
    const oneTimeKey = chachaBlock(key, nonce, 0).slice(0, 32);
    const ciphertext = chacha20(key, nonce, plaintext, 1);
    return concat(ciphertext, poly1305(oneTimeKey, macInput(ciphertext, aad)));
}
/**
 * Authenticates before decrypting; rejects truncated or modified ciphertext.
 * `key` is 32 bytes and `nonce` is 12 bytes; the nonce must match the encryption
 * call and must not be reused under the same key. JavaScript BigInt arithmetic and
 * runtime execution are not guaranteed constant-time.
 */
export function chacha20Poly1305Decrypt(key, nonce, input, aad = new Uint8Array()) {
    length(key, 32, "ChaCha20-Poly1305 key");
    length(nonce, 12, "ChaCha20-Poly1305 nonce");
    if (input.length < 16)
        throw new RangeError("ChaCha20-Poly1305 input is truncated.");
    const ciphertext = input.subarray(0, -16);
    const tag = input.subarray(-16);
    const oneTimeKey = chachaBlock(key, nonce, 0).slice(0, 32);
    const expected = poly1305(oneTimeKey, macInput(ciphertext, aad));
    let diff = 0;
    for (let i = 0; i < 16; i++)
        diff |= expected[i] ^ tag[i];
    if (diff !== 0)
        throw new Error("ChaCha20-Poly1305 authentication failed.");
    return chacha20(key, nonce, ciphertext, 1);
}
