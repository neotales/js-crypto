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

> **Pre-1.0:** all four packages are at `0.0.0-alpha.0` and version in
> lockstep. Public APIs may change in any release until `1.0.0`. Pin an exact
> version. Release history is in [CHANGELOG.md](CHANGELOG.md); the release
> procedure is in [RELEASE.md](RELEASE.md).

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
to resolve until publication. `@neotales/x509/pem` and `@neotales/x509/oids` are
lightweight subpaths that avoid the heavy barrel for PEM/DER validation and OID
lookup.

## Develop and test

Requirements: VaelJS (`vjs` `v0.0.0-alpha.16`), Deno, Node.js (`>= 22`), npm,
and Bun. From the repository root:

```sh
npm ci
vjs tasks              # list every task
vjs check              # all gates: build, packages, pins, types, Deno, Node,
                       # Bun, four VaelJS profiles (16/16), packed consumers
```

Individual gates include `vjs build`, `vjs check:packages`, `vjs check:pins`,
`vjs test:types`, `vjs test:deno`, `vjs test:node`, and `vjs check:pack`.
`vjs bench` (or `vjs bench:fast`) writes the measured multi-runtime baseline to
[docs/benchmarks.md](docs/benchmarks.md). The Deno tests are the default source
suite; the Node command covers consumer regressions against generated npm
output. `vjs build` compiles JSR sources into the npm twins. Do not hand-edit
generated `npm/*/mod.js` or `mod.d.ts`.

Runtime compatibility smoke-test lanes, supported scopes, and selection
commands are documented in [docs/runtime-testing.md](docs/runtime-testing.md).
VaelJS and VaelJS Lite `v0.0.0-alpha.16` passed all 16 package/profile lanes;
QuickJS and workerd passed 4/4, and Bun/Node/Deno run the full suites. These
are measured smoke-test results, not blanket runtime support claims.
ClearScript support was retired because upcoming VaelJS .NET support replaces
it as the .NET JavaScript embedding path.

Commands for opt-in Rust/.NET/OpenSSL/CLI interoperability profiles and their
prerequisites are in [docs/interop.md](docs/interop.md). Encrypted KDBX
cross-language coverage is not equivalent across peers: Rust edit cases are
tested, while .NET encrypted KDBX interoperability is not established here.

Source modules live in `jsr/<area>/`; generated npm modules live in `npm/<area>/`.
