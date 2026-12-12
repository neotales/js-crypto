# age interoperability regression

Run from the repository root after `npm ci`, with Rust 1.100.0 and .NET SDK
11.0.100 installed. `DnLibRoot` must point to a clean checkout of dn-lib at
`2bd3108166c8725275011b49ffeb10cb6aac1d3f`:

```sh
cargo +1.100.0 build --locked --manifest-path test/interop/age/Cargo.toml
dotnet build test/interop/age/dotnet/AgeInteropBridge.csproj -c Release \
  --property:DnLibRoot=/path/to/dn-lib
npm run build
node --test test/interop/age/interop.test.mjs
```

The test requires Node, the pinned Rust harness, and the official age CLI v1.4.0
on `PATH`. It creates only ephemeral synthetic identities and temporary
ciphertext/plaintext files, removes the temporary directory even on failure, and
never prints key material, plaintext, or ciphertext. It covers JS/Rust X25519
and ML-KEM-768+X25519 bidirectional file encryption at empty, short binary,
chunk-boundary, and multi-chunk sizes; wrong-key, tampered, and truncated
ciphertext rejection; and official age CLI v1.4.0 X25519 and ML-KEM hybrid
interoperability in both directions. CLI identities are piped through stdin and
are never written to disk. Native JS↔Rust and JS↔.NET profiles compare recovered
plaintext in both directions for every fixture: empty, short binary, exactly
65,536 bytes, and 65,537 bytes.
It also checks .NET↔Rust X25519 and hybrid age profiles on all fixture sizes.
For both X25519 and hybrid recipients, JS encrypts one 65,537-byte payload to
independent synthetic Rust and .NET peers and each peer decrypts it. The
official age CLI also encrypts to two same-class JS identities; JS decrypts the
same ciphertext separately with each identity.
Scrypt interoperability exercises all six directions (each implementation
encrypting for and decrypting from each of the other two) for those same four
payload sizes. The
bridge uses only stdin/stdout pipes; identity strings and passphrases are
transient process data, never written to files or included in diagnostics.
Scrypt interoperability keeps the existing valid minimum shared work factor
(logN 10) and synthetic passphrase, so this remains a compatibility lane rather
than a work-factor strength test.
CI generates the npm twin from the checked-out source with pinned VaelJS before
running this suite. For an isolated source-tree comparison, set
`NEOTALES_AGE_MODULE` to the built `npm/age/mod.js` file URL.
The checked-out package must export `generateHybridKeyPair` and
`encryptForHybridRecipient`; otherwise the hybrid cases fail at test startup.
The original `f680fec` baseline does not have these public wrappers, so the CI
gate requires the corresponding source change to land before it can pass.

The .NET hybrid bridge uses dn-lib's `MlKem768X25519AgeIdentity` and recipient
APIs. The upstream fixed-vector `AgeCliInteropTests` are not invoked by this lane.
Hybrid tests require the .NET ML-KEM/SHA3/SHAKE provider. The CI runner is pinned
to Ubuntu 26.04 (OpenSSL 3.5 series) and runs an explicit generation probe; a
missing provider is a hard failure with its platform exception, never a skip.
