# X.509 interoperability check

From the repository root, after `npm ci`, run:

```sh
npm run build
vjs --no-allow-remote --no-npm test/interop/x509/run.vts
```

The VaelJS entrypoint invokes the native Node test against the generated npm
twin. The test generates short-lived synthetic certificates and CSRs in
memory using both the JS builder and **pinned rs-x509 revision
`8ddc9b082da22f0bcc15a838741e141a5ee94fc5`**. Rust private keys are dropped
inside the producer; JS private keys stay nonextractable. Neither is
serialized. Only public certificate DER/PEM and public CSRs cross process
boundaries. Public PEM files and .NET/Cargo build output and caches are
confined to one temporary directory and removed on completion.

OpenSSL independently inspects leaf subject, issuer, validity, DNS/IP SAN,
key usage and EKU; verifies the certificate chain for server authentication;
and checks CSR proof of possession. CSR verification recognizes the explicit
self-signature success/failure diagnostics across stdout and stderr, because
OpenSSL versions differ in both channel and exit-status behavior. The only
zero status accepted for a failure is OpenSSL 3.0.13's verified `-noout`
behavior, and only alongside its exact failure diagnostic. Synthetic
classification tests cover OpenSSL 3.0.13 and 4.0.0 output and reject unrelated
nonzero exits, spawn errors, crashes and contradictory messages. JS and Rust
independently reject the altered CSR signature. A small .NET
`X509Certificate2` program
builds the chain against an explicitly supplied in-memory custom root (no
system roots or revocation lookups), checks SAN/EKU/key usage and validity,
and loads both JS- and Rust-produced CSRs with signature validation. It also
verifies a common ECDSA root/intermediate/leaf chain produced by Rust and
generates a separate synthetic public-only .NET certificate which is parsed
by JS and Rust. The Rust `x509-parser` independently checks JS-issued CA
constraints (including criticality and path length), key usage, DNS/IP SAN,
EKU, validity, and CSR authorization semantics. With `x509-parser`'s pinned
`verify` feature, Rust also cryptographically verifies JS root/intermediate/
leaf/CSR-issued signatures, the JS CSR, and the .NET self-signature. Altered
JS and .NET certificate signatures are negative controls and must fail
verification. JS parses and verifies the Rust-produced chain and CSR. .NET
restore uses the checked-in `NuGet.Config`
with sources cleared; its first-run behavior is disabled and CLI home,
package cache, and build output are isolated under the temporary directory.

Requirements: OpenSSL CLI, Node.js, Rust 1.100, a .NET 11 SDK/runtime, and
VaelJS. Cargo may download only the public, lock-pinned Rust dependencies into
the isolated temporary Cargo home; no other network access is required.
OpenSSL and .NET use explicit in-memory/custom roots, never system trust stores
or revocation/network lookups. The check does not alter system configuration.
The JS-generated leaf and CSR also carry synthetic OCSP/CA Issuers AIA URIs,
a certificate-policy OID, and an opaque noncritical custom DER extension.
Rust independently checks their URI methods/values, policy OID, custom value
bytes and criticality in both the issued certificate and CSR request; the AIA
URIs are parsed only and never fetched.
It validates signature and chain interoperability for these synthetic
profiles, not broad PKIX policy or compatibility with production certificates.

The version-specific classification is grounded in upstream
[`req.c` for OpenSSL 3.0.13](https://github.com/openssl/openssl/blob/openssl-3.0.13/apps/req.c)
and [`req.c` for OpenSSL 4.0.0](https://github.com/openssl/openssl/blob/openssl-4.0.0/apps/req.c):
both emit the exact self-signature failure diagnostic, while the `-noout`
control flow leaves a zero status in 3.0.13 and returns failure in 4.0.0.
