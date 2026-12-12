# age interoperability regression

Run from the repository root after `npm ci` and building this harness:

```sh
cargo +1.100.0 build --locked --manifest-path test/interop/age/Cargo.toml
node --test test/interop/age/interop.test.mjs
```

The test requires Node, the pinned Rust harness, and the official age CLI v1.4.0
on `PATH`. It creates only ephemeral synthetic identities and temporary
ciphertext/plaintext files, removes the temporary directory even on failure, and
never prints key material, plaintext, or ciphertext. It covers JS/Rust X25519
and ML-KEM-768+X25519 bidirectional file encryption at empty, short binary,
chunk-boundary, and multi-chunk sizes; wrong-key, tampered, and truncated
ciphertext rejection; and CLI X25519 interoperability in both directions.

The .NET Age library at dn-lib commit
`2bd3108166c8725275011b49ffeb10cb6aac1d3f` has X25519, ML-KEM/X25519, and
scrypt APIs, but lives in a separate repository as a source project, not a
versioned package or executable test peer. Its existing `AgeCliInteropTests`
use embedded known-answer vectors, including fixed identities, which do not
meet this lane's synthetic-ephemeral-only constraint. A .NET leg needs a
separately pinned source checkout plus a synthetic runtime peer; until then this
lane does not claim .NET interop. This is an explicit coverage boundary, not a
skipped test.
