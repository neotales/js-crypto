# Tagged age v2 Rust/JS interop

This integration test checks that the generated public npm artifact emits
Rust-compatible tagged-v2 stanzas for classic P-256 and ML-KEM-768 + P-256,
through both byte and Web Stream encryption.

From the repository root, with staged `vjs`, Node.js, and Rust installed:

```sh
npm run build
cargo test --locked --manifest-path test/interop/age-tagged/Cargo.toml
```

The Rust test generates synthetic recipient keypairs in memory and sends only
their public age recipient strings to the Node peer over stdin. The peer returns
only synthetic age ciphertext over stdout. Private key material is neither
serialized nor passed through arguments, environment variables, or files.
Rust independently checks the TagV2 value and opens each wrapped file key with
the corresponding HPKE receiver context. A mutated tag must fail specifically
as `TagV2Mismatch`.
