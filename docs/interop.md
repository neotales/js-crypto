# Interoperability and scope

This guide describes what the checked-in source and opt-in tests establish. A
successful comparison establishes compatibility for the tested inputs and
profiles only; it is not a security audit, universal format claim, or trust
decision. The ordinary package checks are separate from these slower,
toolchain-dependent peers.

## Choose the relevant API

- **.NET password envelopes:** `@neotales/crypto` implements only the current
  AES-GCM and AES-256-CBC/HMAC profiles, with fixed parameters. Passwords are
  bytes (encode .NET strings as UTF-8). It rejects historical layouts and does
  not offer general .NET serialization. See
  [the core README](../jsr/crypto/README.md#net-password-envelopes).
- **Age:** `@neotales/age` handles binary age files through pinned
  `age-encryption@0.3.1`. It supports passphrase, native X25519, hybrid
  ML-KEM-768 + X25519, SSH Ed25519/RSA public recipients, tagged-v2 recipients,
  Web Streams, ASCII armor, and bounded seek access. SSH recipient input is an
  unadorned OpenSSH public-key line; authorized_keys options and SSH private
  identities are not accepted. Tagged-v2 recipients can encrypt but do not
  decrypt. See [the seek contract](../jsr/age/SEEK.md).
- **KeePass:** the public package inspects bounded KDBX outer-header metadata,
  imports/exports XML database models, and has in-memory KDBX open/save
  operations using an already-derived 32-byte composite key. It does not
  process passwords, read files, or obtain credentials. KDBX3 uses separate
  explicit opt-in functions; legacy CBC and hashed-block checks are not
  cryptographic authentication. A successful parse or legacy check does not
  establish file integrity or password validity. HOTP/TOTP helpers do not read
  database files.
- **X.509 and SSH certificates:** parsing, encoding, issuance, and explicit-key
  signature verification are utilities, not a certificate path validator,
  production CA, SSH login implementation, trust store, or revocation checker.
  The SSH certificate verifier uses caller-supplied CA key, principal, type,
  time, and critical-option policy.

Public SSH-key formats are not interchangeable. Age accepts ordinary
`ssh-ed25519` and `ssh-rsa` public-key lines for encryption. X.509 SSH wire
helpers include a legacy two-field format (algorithm string plus DER
certificate), distinct from RFC 6187's certificate-list/OCSP framing. SSH
certificate verification is a separate API with a broader algorithm set; see
[the X.509 README](../jsr/x509/README.md#openssh-certificates). None of these
formats establishes that a key or certificate is trusted.

JavaScript does not provide constant-time execution guarantees. Garbage
collection, JIT compilation, scheduling, and data-dependent operations remain
outside the package's control; for example, Shamir's GF(256) uses
data-dependent table lookups. The ChaCha20-Poly1305 implementation delegates to
the pinned Noble cipher library, but that does not provide a constant-time
guarantee for JavaScript execution. Do not use these implementations where local
timing/cache resistance is a requirement. Secret buffers are ordinary
JavaScript memory: the library cannot promise zeroization or prevent copies made
by runtimes and callers.

## Tested interoperability profiles

| Area | Independent comparison | What the test covers | What it does not establish |
| --- | --- | --- | --- |
| .NET envelopes | Generated JS npm twin and pinned Neotales .NET implementation | Current AES-GCM and AES-256-CBC/HMAC in both directions; empty, unaligned, and block-sized payloads; CBC metadata; wrong password and tampering | Historical profiles, arbitrary .NET serialization, password-storage suitability |
| Shamir | Generated JS npm API and pinned Neotales .NET implementation | Synthetic split/combine, threshold/share cases, and entropy-provider ownership/size cases | A matching Rust implementation, a standardized wire format, authentication, tamper detection, or a safe share-distribution protocol |
| Age native | JS, pinned Rust `neotales-age`, official age CLI, and .NET bridge | X25519 and ML-KEM-768 + X25519 file encryption in both directions; tested binary sizes, rejection cases, CLI profiles, and bounded scrypt profile | General runtime/provider compatibility, production-strength assessment of minimum-work-factor test, SSH login |
| Age SSH recipients | JS ciphertext and pinned Rust age implementation | Public `ssh-ed25519` and `ssh-rsa` recipient encryption | Private-key parsing or decrypting through this API |
| Age tagged-v2 | Generated npm artifact and pinned Rust peer | Classic P-256 and ML-KEM-768 + P-256 tagged recipients; byte and Web Stream encryption; Rust checks TagV2 and opens wrapped file keys | Tagged-v2 decryption from JS, other tagged profiles |
| Age seek | JS source tests and two JS/Rust interoperability cases | Rust-produced X25519 and hybrid files are read through the JS seek API; each case checks ranged access and whole-file verification. Separate JS source tests cover boundaries, limits, concurrency/disposal, cancellation, tampering/truncation, and bounded header discovery | Whole-file integrity from partial reads; sender identity or intended-source trust |
| KeePass | Pinned Rust KeePass producer/consumer and JS model/adapter | Synthetic KDBX 4.1 and 3.1 profiles, XML semantic bridge, and title-only Rust edit cases for legacy and modern cases; peer verifies profile and preserved markers | .NET encrypted KDBX interoperability; untested ciphers/KDF combinations; password derivation by JS |
| KeePassXC | KeePassXC CLI 2.8.0 and generated public JS npm artifact | JS-created KDBX 4.1 AES-CBC/GZip/AES-KDF opened by KeePassXC; KeePassXC-created KDBX 3.1 AES-KDF database edited through the explicit legacy JS API and reopened by KeePassXC | Other KeePassXC versions/profiles; arbitrary databases or credentials |
| OTP | JS, pinned Rust `rs-keepass`, and pinned .NET | RFC 4226 HOTP and RFC 6238 TOTP profiles across all six writer-reader directions (12 checks); canonical URI and code agreement | Fields outside the shared profile, broader URI equivalence, real account secrets |
| X.509 | JS, pinned Rust `rs-x509`, OpenSSL, and .NET | Synthetic certificates/CSRs, signatures, selected extensions, explicitly rooted chain checks, and negative controls | Broad PKIX policy, system trust, revocation, or production certificate compatibility |
| PQ certificate encoding/signatures | Generated public JS npm x509 API and RustCrypto `ml-dsa` | RustCrypto ML-DSA-44 signs/verifies synthetic certificates; JS parses/verifies Rust output and issues an ML-DSA-signed ML-KEM-768 leaf; Rust checks parameter-absent OIDs and key length | Certificate-chain validation, trust, general certificate parsing, or broad PQ interoperability |
| SSH certificates | JS and pinned Rust verifier | Listed Ed25519, RSA/SHA-2, ECDSA, ML-DSA, and two hybrid profiles; signature and policy negatives | DSA, security-key certificates, unlisted composites, SSH authentication |
| SSH certificate wire | JS and pinned Rust codec | Exact bytes for the legacy two-field certificate representation | RFC 6187 interoperability or chain/OCSP validation |

The test fixtures are synthetic. The suites do not require private user
fixtures, and the documented interop commands do not connect to SSH hosts or
consult system trust stores. Rust KDBX edit cases verify title-only edits against
synthetic KDBX fixtures; do not generalize this to every format profile or to
.NET. The OTP shared profile deliberately omits issuer metadata and uses
unescaped ASCII labels because peer URI parsing/formatting differs outside that
intersection. Some tests create temporary build artifacts or ephemeral files;
details and cleanup behavior are in the linked peer READMEs.

## Run the opt-in peers

Run from the repository root. These checks are not prerequisites for ordinary
`deno test jsr/`; install only the tools required by the peer you choose.

### .NET envelope and Shamir peers

The envelope peer requires Node.js, Deno, .NET SDK 11.0.100, VaelJS
`v0.0.0-alpha.15`, and the pinned `neotales/dn-lib` source. Follow the pinned
checkout/build procedure and commands in
[`test/interop/dotnet/README.md`](../test/interop/dotnet/README.md). Its JS test
uses the built `npm/crypto` twin. The incoming Shamir cross-check adds a
separate JS/.NET peer. No matching public Neotales Rust Shamir implementation
was identified, and the tested JSON exchange is not a standardized wire format.
With `DN_LIB_ROOT` set to the pinned checkout, run:

```sh
npm ci
npm run build
node --test test/interop/shamir/shamir.test.mjs
```

See [`test/interop/shamir/README.md`](../test/interop/shamir/README.md) for
the exact .NET pin and the fields that an application would need to agree on
before treating shares as a protocol.

### Age peers

The Rust/official CLI/.NET matrix needs Node.js, Rust 1.100.0, .NET SDK
11.0.100, the pinned age CLI, and a clean pinned `dn-lib` checkout. Set
`DN_LIB_ROOT` to that checkout:

```sh
cargo +1.100.0 build --locked --manifest-path test/interop/age/Cargo.toml
dotnet build test/interop/age/dotnet/AgeInteropBridge.csproj -c Release \
  --property:DnLibRoot="$DN_LIB_ROOT"
npm run build
node --test test/interop/age/interop.test.mjs
```

The harness uses generated test identities and transient process data; its
scrypt interoperability profile uses the valid minimum shared work factor and
is explicitly not a strength test.
See [`test/interop/age/README.md`](../test/interop/age/README.md).

For SSH public-recipient checks, install Deno and Cargo/Rust, then run:

```sh
deno test --config jsr/age/deno.json --allow-read --allow-write --allow-run=cargo \
  test/interop/age-ssh/interop.test.ts
```

This starts the pinned Rust peer with generated identities; it does not contact
an SSH server. The separate age CLI check is
`deno run --allow-run=age --allow-read --allow-write jsr/age/cli-interop.ts`.

For tagged-v2 interoperability, with staged `vjs`, Node.js, and Rust installed:

```sh
npm run build
cargo test --locked --manifest-path test/interop/age-tagged/Cargo.toml
```

The peer uses synthetic keys in memory and tests Rust opening JS-produced
stanzas. It is not a tagged-v2 decryption API for JavaScript. See
[`test/interop/age-tagged/README.md`](../test/interop/age-tagged/README.md).

### KeePass and X.509/SSH peers

The Rust KeePass producer/consumer peer runs with:

```sh
cargo +1.100.0 test --locked --manifest-path test/interop/keepass/Cargo.toml
```

Its fixed edit modes are Rust harness cases; the JS package's in-memory KDBX
operations are separately documented in its
[package README](../jsr/keepass/README.md#open-edit-save). These cases do not
establish .NET encrypted KDBX interoperability. The peer README describes its
producer, framing, profiles, integrity limits, and synthetic edits:
[`test/interop/keepass/README.md`](../test/interop/keepass/README.md).

The separate KeePassXC comparison uses the installed `keepassxc-cli` 2.8.0
with synthetic databases only. One case has KeePassXC open and list markers in
a JS-created KDBX 4.1 AES-CBC/GZip/AES-KDF database. The other creates a default
KDBX 3.1 database with KeePassXC, edits it through the public JS legacy API,
then has KeePassXC reopen and list the markers. Both cases use isolated
temporary home/config/data/cache directories and the documented fixed
test-only passphrase. See
[`test/interop/keepassxc/README.md`](../test/interop/keepassxc/README.md).

The seven-case public npm Rust edit adapter also preserves the exact settings
returned by each reader: it snapshots those settings before the title-only edit,
passes the snapshot to the writer, and reopens the result to check settings and
remaining model semantics. From the repository root, install and build the
current npm artifact before running it:

```sh
npm ci
npm run build
node test/interop/keepass/npm-edit.mjs
```

For OTP comparison, both exact-pinned Rust and .NET source checkouts must be
available in the `RUST_KEEPASS_SOURCE` and `DN_LIB_SOURCE` environment
variables. With staged VaelJS, run:

```sh
vjs test test/interop/otp/otp.interop.test.ts
```

The peer uses RFC 4226/6238 public example material only. It checks the shared
profile, not every feature supported by each implementation; see
[`test/interop/otp/README.md`](../test/interop/otp/README.md).

The X.509 matrix needs OpenSSL, Node.js, Rust 1.100, .NET 11, and VaelJS:

```sh
npm ci
npm run build
vjs --no-allow-remote --no-npm test/interop/x509/run.vts
```

The separate PQ certificate peer uses the generated public `npm/x509/mod.js`
API for JS certificate operations and independent RustCrypto `ml-dsa` signing
and verification. The pinned `rs-x509` dependency supplies canonical OID and
AlgorithmIdentifier constants; the narrow Rust harness performs the DER field
extraction needed for this fixed profile, not general certificate parsing.
From the repository root, after building the npm twin:

```sh
npm ci
npm run build
node --test test/interop/pq/interop.test.mjs
```

See [`test/interop/pq/README.md`](../test/interop/pq/README.md) for the exact
scope, pins, and cleanup behavior.

The SSH certificate verifier comparison is:

```sh
deno test --allow-run=rustup \
  --allow-read --allow-write test/interop/ssh-cert/interop.test.ts
```

The SSH wire codec comparison is:

```sh
npm ci
node --experimental-strip-types --test test/interop/ssh-wire/interop.test.mjs
```

See the [X.509](../test/interop/x509/README.md), [SSH certificate](../test/interop/ssh-cert/README.md),
and [SSH wire](../test/interop/ssh-wire/README.md) peer notes for pins, exact
scope, and toolchain details.

## Evidence versus pending work

The crypto package includes Shamir entropy-provider coverage and independent
Shamir/.NET envelope checks; these do not make Shamir shares authenticated or
envelope parameters general-purpose. The documented JS KDBX APIs operate in
memory on supplied derived key material. The opt-in .NET KDBX diagnostic runs
against the exact unmodified pinned provider baseline and is intentionally
nonzero for known failures: .NET→JS passes 4/6 profiles and JS→.NET passes 0/6.
It does not apply provider patches or claim results for patched providers. See
[`test/interop/keepass-dotnet/README.md`](../test/interop/keepass-dotnet/README.md)
for exact per-profile outcomes and diagnosis.

Keep .NET encrypted KDBX status and scratch candidates separate from verified
Rust/JS cases. The documented .NET results are diagnostics of the unmodified
baseline only; no claims are made for patched providers. Likewise, tagged-v2
support is recipient-only in JS: its Rust interoperability test does not claim
JS decryption. Never infer tested coverage from an implementation target, an
internal helper, or a scratch experiment.
