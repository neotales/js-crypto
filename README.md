# @neotales/js-crypto

TypeScript packages for Neotales: `crypto`, `age`, `keepass`, and `x509`. The crypto
package provides Shamir secret sharing over GF(256), ChaCha20, Salsa20,
ChaCha20-Poly1305, and password envelope compatibility APIs for .NET AES-GCM and
AES-CBC/HMAC. Raw stream ciphers are unauthenticated; Shamir shares are not
authenticated, and JavaScript cryptography has no constant-time guarantee. Use
the authenticated APIs where appropriate. The age package provides binary age
v1 passphrase, X25519, and hybrid ML-KEM-768 + X25519 encryption through the
pinned upstream `age-encryption` implementation. KeePass exposes bounded,
read-only KDBX4 outer-header metadata inspection and standalone HOTP/TOTP
helpers; the OTP API does not read or authenticate KeePass files. X.509 exposes
public certificate metadata and encoding utilities plus limited ML-DSA signature
verification, not trust validation. The in-repository cryptographic
implementations have not received an independent security audit.

## Packages

| Package     | JSR                 | npm                 |
| ----------- | ------------------- | ------------------- |
| Core crypto | `@neotales/crypto`  | `@neotales/crypto`  |
| age         | `@neotales/age`     | `@neotales/age`     |
| KeePass     | `@neotales/keepass` | `@neotales/keepass` |
| X.509       | `@neotales/x509`    | `@neotales/x509`    |

Every package starts at `0.0.0-alpha.0`. The age implementation supports Deno
and npm TypeScript runtimes supported by upstream `age-encryption@0.3.1`
(Node.js 20+, Bun, Deno, and recent browsers with Web Crypto; current Noble
dependencies declare Node.js 20.19+). It handles binary `Uint8Array` data and
native X25519, ML-KEM-768 + X25519 hybrid, and scrypt/passphrase age recipients.
SSH identities are out of scope; streams and ASCII armor are supported by the
package API. Passphrase ciphertexts permit offline guessing, so callers must
provide strong passphrases. Mixed classical and hybrid recipient sets are
rejected.
See [the age package README](jsr/age/README.md) for API and install details. Age
support is provided by upstream dependency and has not been independently
audited as integrated here.

The core package includes only the current supported .NET password-envelope
profiles, not historical formats or general-purpose serialization. See
[the core README](jsr/crypto/README.md) for limits, fixed derivation parameters,
and safety warnings.

## Install

The packages are not published yet. Once released, install an individual package
with:

```sh
deno add jsr:@neotales/crypto
npm install @neotales/crypto
```

Replace `crypto` with `age`, `keepass`, or `x509` as needed. Do not rely on these
commands succeeding until publication.

## Development

Requirements: VaelJS (`vjs`), Deno, Node.js, and npm. Validate package metadata
and generated twins with `vjs eng/check-packages.vts`. Run
`deno check jsr/crypto/mod.ts jsr/age/mod.ts jsr/keepass/mod.ts jsr/x509/mod.ts`,
`deno test jsr/`, and `npm run build`. These default Deno gates need no external
`age` executable or OS permissions. The separately opt-in interoperability check
is `deno run --allow-run=age --allow-read --allow-write jsr/age/cli-interop.ts`;
it requires the `age` CLI. The broader pinned Rust/.NET/CLI suite is documented
in [test/interop/age/README.md](test/interop/age/README.md) and is separate from
ordinary checks. `npm run build` compiles the JSR TypeScript sources to the npm
twins. The generated `npm/*/mod.js` and `mod.d.ts` files should not be
hand-edited.

The module path convention is `jsr/<area>/mod.ts` (source) and
`npm/<area>/mod.js` plus `mod.d.ts` (generated build), where `<area>` is
`crypto`, `age`, `keepass`, or `x509`. The Node-only npm consumer regressions are
`node --test test/node_envelope.test.mjs test/age-buffer.test.mjs`.
