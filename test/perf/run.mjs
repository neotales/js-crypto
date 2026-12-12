import { performance } from "node:perf_hooks";
import {
  chacha20Poly1305Decrypt,
  chacha20Poly1305Encrypt,
  encryptDotNetAesGcm,
  decryptDotNetAesGcm,
  shamirSplit,
  shamirCombine,
} from "../../npm/crypto/mod.js";
import { chacha20poly1305 as nobleChaCha } from "./node_modules/@noble/ciphers/chacha.js";

const sizes = [1024, 64 * 1024, 1024 * 1024];
const password = new Uint8Array(32).fill(0x5a);
const key = new Uint8Array(32).fill(0x31);
const nonce = new Uint8Array(12).fill(0x42);
const aad = new Uint8Array(16).fill(0x17);
const now = () => performance.now();
const fmt = (n) => Number(n).toFixed(2);

async function measure(name, size, fn) {
  const coldStart = now();
  await fn();
  const coldMs = now() - coldStart;
  const warmup = size <= 1024 ? 8 : size <= 65536 ? 3 : 0;
  for (let i = 0; i < warmup; i++) await fn();
  const samples = [];
  const count = size <= 1024 ? 20 : size <= 65536 ? 5 : 1;
  for (let sample = 0; sample < 3; sample++) {
    const start = now();
    for (let i = 0; i < count; i++) await fn();
    samples.push((now() - start) / count);
  }
  samples.sort((a, b) => a - b);
  const ms = samples[1];
  console.log(
    `${name}\t${size}\t${fmt(coldMs)}\t${fmt(ms)}\t${fmt(1000 / ms)}\t${
      fmt(size / ms / 1024 / 1024 * 1000)
    }`,
  );
}

console.log(
  `runtime\tnode ${process.version}; platform=${process.platform}/${process.arch}; noble=@noble/ciphers 2.5.0`,
);
console.log("operation\tbytes\tcold-ms/op\tsteady-ms/op\tops/s\tMiB/s");

for (const size of sizes) {
  const input = new Uint8Array(size).fill(0xa5);
  const sealed = chacha20Poly1305Encrypt(key, nonce, input, aad);
  await measure("chacha20-poly1305 encrypt", size, () => chacha20Poly1305Encrypt(key, nonce, input, aad));
  await measure("chacha20-poly1305 decrypt", size, () => chacha20Poly1305Decrypt(key, nonce, sealed, aad));
  let nobleNonce = 0;
  const makeNobleNonce = () => {
    const value = new Uint8Array(nonce);
    new DataView(value.buffer).setUint32(8, nobleNonce++);
    return value;
  };
  await measure("noble chacha20-poly1305 encrypt", size, () =>
    nobleChaCha(key, makeNobleNonce(), aad).encrypt(input)
  );
  await measure("noble chacha20-poly1305 decrypt", size, () =>
    nobleChaCha(key, nonce, aad).decrypt(sealed)
  );

  const shares = shamirSplit(input, 3, 5);
  await measure("shamir split 3-of-5", size, () => shamirSplit(input, 3, 5));
  await measure("shamir combine 3-of-5", size, () =>
    shamirCombine(shares.slice(0, 3))
  );

  const envelope = await encryptDotNetAesGcm(password, input);
  await measure("AES-GCM envelope encrypt", size, () => encryptDotNetAesGcm(password, input));
  await measure("AES-GCM envelope decrypt", size, () => decryptDotNetAesGcm(password, envelope));
}

const rss = process.memoryUsage();
console.log(`rss-end\tresident=${rss.rss}\theapUsed=${rss.heapUsed}\texternal=${rss.external}\tarrayBuffers=${rss.arrayBuffers}`);
