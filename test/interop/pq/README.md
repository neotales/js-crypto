# Independent Rust ↔ JavaScript ML-DSA X.509 interop

Run from the repository root:

```sh
node --experimental-strip-types --test test/interop/pq/interop.test.mjs
```

The harness uses a private per-run temporary directory for its Cargo home,
target directory, and public DER exchange files. Rust dependencies are locked
in `rust/Cargo.lock`; `neotales-x509` is pinned to revision
`8ddc9b082da22f0bcc15a838741e141a5ee94fc5`, and RustCrypto `ml-dsa` is pinned
to `0.1.2`.

Each run uses ephemeral synthetic ML-DSA keys. Rust creates and signs a
certificate, which the built public `npm/x509/mod.js` API parses and verifies
using the exact issuer SPKI Rust supplied; the harness checks that SPKI matches
the certificate's subject key. JavaScript then uses the same public package API
to issue an ML-DSA-signed certificate with an ML-KEM-768 subject key, which
RustCrypto independently verifies using the explicit public issuer SPKI. Both
runtimes reject a modified TBS. The pinned `rs-x509` crate supplies canonical
OID and AlgorithmIdentifier constants to the Rust harness; RustCrypto
`ml-dsa` performs independent key generation, signing, and verification, while
the harness uses `yasna` for DER construction/parsing. JS certificate issuance,
parsing, OID classification, and signature verification use only the generated
public npm x509 API. Only public DER certificate/SPKI bytes cross the runtime
boundary. Private key material is never serialized or persisted; temporary
DER files and the per-run Cargo directories are removed after the test. This
is cryptographic and encoding interoperability coverage, not certificate-chain
validation or a trust test.
