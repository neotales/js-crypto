# @neotales/js-crypto

TypeScript packages for cryptographic primitives, age files, KeePass data
handling, and X.509/SSH formats. This repository publishes the four packages
listed below; it is not a general-purpose cryptographic framework. The public
surface, runnable examples, supported profiles, and tested interoperability
boundaries are described in [docs/interop.md](docs/interop.md).

| Package | Purpose |
| --- | --- |
| `@neotales/crypto` | Shamir sharing, stream/AEAD primitives, KeePass primitives, and fixed .NET password-envelope profiles |
| `@neotales/age` | Binary age v1 passphrase, X25519, hybrid, and SSH public-recipient operations |
| `@neotales/keepass` | In-memory KDBX operations with supplied derived key, XML model, and OTP helpers |
| `@neotales/x509` | Public certificate parsing/issuance utilities and bounded OpenSSH certificate operations |

The packages have not received an independent security audit. JavaScript
execution, garbage collection, JIT compilation, and scheduling provide no
constant-time assurance. This code does not establish trust in certificates,
SSH keys, recipients, databases, or identities; callers must make those
decisions. See each package README for the specific limits.

## Install

Packages are not published yet. After publication, install an individual package
with Deno or npm:

```sh
deno add jsr:@neotales/crypto
npm install @neotales/crypto
```

Replace `crypto` with `age`, `keepass`, or `x509`. Do not expect these commands
to resolve until publication.

## Develop and test

Requirements: VaelJS (`vjs`), Deno, Node.js, and npm. From the repository root:

```sh
vjs eng/check-packages.vts
deno check jsr/crypto/mod.ts jsr/age/mod.ts jsr/keepass/mod.ts jsr/x509/mod.ts
deno test jsr/
npm ci
npm run build
node --test test/node_envelope.test.mjs test/age-buffer.test.mjs
```

The Deno tests are the default source suite; the Node command covers consumer
regressions against generated npm output. `npm run build` compiles JSR sources
into the npm twins. Do not hand-edit generated `npm/*/mod.js` or `mod.d.ts`.
Runtime compatibility smoke-test lanes, supported scopes, and selection
commands are documented in [docs/runtime-testing.md](docs/runtime-testing.md).
VaelJS alpha.16 passed the compatibility-mode runtime matrix and native
crypto/HOTP checks; native OTP URI formatting remains limited by missing URL
globals. These are measured smoke-test results, not blanket runtime support
claims.
Commands for opt-in Rust/.NET/OpenSSL/CLI interoperability profiles and their
prerequisites are in [docs/interop.md](docs/interop.md). Encrypted KDBX
cross-language coverage is not equivalent across peers: Rust edit cases are
tested, while .NET encrypted KDBX interoperability is not established here.

Source modules live in `jsr/<area>/`; generated npm modules live in `npm/<area>/`.
