# Crypto performance probe

This is an informational, synthetic-data benchmark of the built npm entrypoint
(`npm/crypto/mod.js`) on Node, plus an isolated reference comparison against
`@noble/ciphers` 2.5.0. It does not modify shipped packages. It measures
ChaCha20-Poly1305 encrypt/decrypt, 3-of-5 Shamir split/combine, and the current
.NET AES-GCM password envelope encrypt/decrypt at 1 KiB, 64 KiB, and 1 MiB.

## Run

From the repository root, install only the scratch dependency and run:

```sh
npm_config_cache="$PWD/test/perf/.npm-cache" npm ci --prefix test/perf --ignore-scripts
npm run build
node test/perf/run.mjs
```

Record Node version, OS/architecture, and the complete output when comparing
machines. The script prints the latency of the first call made by each
measurement ("cold") and then the median per-operation time from three repeated
samples after warmup (the largest size skips extra warmup/repetition to keep the
run bounded). This is not a pristine process cold start: module imports
and workload setup happen first, and setup may initialize runtime paths.
Throughput uses plaintext bytes per operation. For AES envelopes,
the fixed 60,000-iteration PBKDF2 work and Web Crypto dispatch are included;
encrypt/decrypt are end-to-end package calls. Noble uses the same key, nonce,
AAD, and plaintext-size workload, not the password envelope.

All inputs, keys, passwords, and nonces are deterministic synthetic bytes.
Never replace them with customer or private material. Reusing the fixed nonce
is solely for repeatable benchmarks and is not safe application behavior.

## Caveats

Cold timings can include first-call initialization and runtime/JIT effects but
not module loading or process startup. They are not a controlled cold-process
measurement; use an external process runner if startup latency is the question.
Steady times are lightweight directional samples, not statistically rigorous
claims. Run several times on an otherwise idle machine before drawing
conclusions.

The final RSS, heap, external, and ArrayBuffer figures are process-wide
snapshots, not per-operation allocation or peak measurements. RSS includes
runtime/native allocations, may remain elevated after garbage collection, and
varies with allocator and runtime state. Do not interpret it as secret retention
or as a comparable allocation metric across engines. The 1 MiB Shamir workload
is CPU- and allocation-heavy; it can take appreciable time.

## Results

### 2026-12-12 — Node v26.15.0, Linux x64

Command: `node test/perf/run.mjs` (after scratch dependency install).
Single run; values are directional, not a cross-machine claim.

| Operation | 1 KiB MiB/s | 64 KiB MiB/s | 1 MiB MiB/s |
| --- | ---: | ---: | ---: |
| Package ChaCha20-Poly1305 encrypt | 2.36 | 3.97 | 4.82 |
| Package ChaCha20-Poly1305 decrypt | 2.17 | 5.23 | 4.22 |
| Noble 2.5.0 encrypt | 17.06 | 61.58 | 117.96 |
| Noble 2.5.0 decrypt | 18.52 | 144.33 | 131.32 |
| Shamir 3-of-5 split | 0.21 | 0.20 | 0.17 |
| Shamir 3-of-5 combine | 7.30 | 13.97 | 7.45 |
| AES-GCM envelope encrypt | 0.02 | 1.28 | 16.91 |
| AES-GCM envelope decrypt | 0.02 | 0.54 | 19.38 |

Cold/steady milliseconds per operation:

| Operation | 1 KiB | 64 KiB | 1 MiB |
| --- | ---: | ---: | ---: |
| Package ChaCha20-Poly1305 encrypt | 1.56 / 0.41 | 15.77 / 15.74 | 251.49 / 207.46 |
| Package ChaCha20-Poly1305 decrypt | 0.53 / 0.45 | 16.18 / 11.95 | 220.33 / 237.06 |
| Noble 2.5.0 encrypt | 3.70 / 0.06 | 1.45 / 1.02 | 6.61 / 8.48 |
| Noble 2.5.0 decrypt | 0.41 / 0.05 | 0.62 / 0.43 | 8.85 / 7.62 |
| Shamir 3-of-5 split | 9.39 / 4.69 | 304.40 / 307.61 | 6576.45 / 5797.25 |
| Shamir 3-of-5 combine | 2.20 / 0.13 | 4.15 / 4.47 | 96.78 / 134.20 |
| AES-GCM envelope encrypt | 37.99 / 57.12 | 48.98 / 48.81 | 61.04 / 59.14 |
| AES-GCM envelope decrypt | 38.68 / 53.73 | 48.38 / 116.13 | 54.94 / 51.60 |

### Shamir batching comparison — Node v26.15.0, Linux x64

Measured immediately before and after the implementation change on the same
checkout/machine using `node test/perf/run.mjs`; each is a single directional
run. The before run used the per-byte default entropy provider and per-byte
Lagrange-basis calculation.

| Operation | Size | Before ms/op | After observed range | Approx. speedup range |
| --- | ---: | ---: | ---: | ---: |
| Shamir split 3-of-5 | 64 KiB | 389.12 | 6.63–11.16 | 34.9–58.7× |
| Shamir combine 3-of-5 | 64 KiB | 8.39 | 1.35–6.25 | 1.3–6.2× |
| Shamir split 3-of-5 | 1 MiB | 5486.46 | 105.73–263.28 | 20.8–51.9× |
| Shamir combine 3-of-5 | 1 MiB | 102.15 | 17.92–39.91 | 2.6–5.7× |

The range summarizes three after runs of the same default-provider/basis-weight
implementation. The spread reinforces that these short samples are directional.

The default split now fetches Web Crypto entropy in independent batches no
larger than 65,536 bytes, while custom providers retain one call of
`threshold - 1` bytes per secret byte. Combine computes each public interpolation
weight once. The 1 MiB split improved from ~0.18 to ~3.80–9.46 MiB/s; the remaining
split work is GF(256) share evaluation and allocation. Performance is still
machine- and run-sensitive; do not treat these ratios as a guarantee.

The hand-written AEAD remains slower than the Noble reference (about
3.70 MiB/s versus 99.77 MiB/s for 1 MiB encryption in the latest after run). Profile
ChaCha and Poly1305 separately before considering changes; any crypto change
needs independent correctness vectors, security review, and constant-time
caveats. The AES envelope's fixed 60,000-round PBKDF2 dominates small payload
costs; changing that compatibility profile is not a performance-only decision.

The latest after-run process snapshot was RSS 140,554,240 bytes, heap 6,346,176,
external 42,164,520, and ArrayBuffers 30,560,861. It follows all benchmark
allocations and is not attributable to an individual operation.
