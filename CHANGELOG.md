# Changelog

## [0.0.0-alpha.0] - Unreleased

### Pre-1.0 stability

**Everything here is pre-1.0.** Public APIs, package layout, and exported
types may change in any `0.0.0-alpha.N` release without a deprecation cycle.
Pin an exact version if you depend on this family, and treat upgrades as
potentially breaking.

### Security caveat

**Unaudited cryptography.** These packages have not received an independent
security audit and are not constant-time. JavaScript execution, garbage
collection, JIT compilation, and scheduling provide no constant-time
assurance. The code does not establish trust in certificates, SSH keys,
recipients, databases, or identities; callers must make those decisions.
Tested interoperability is bounded by `docs/interop.md`, and measured runtime
coverage by `docs/runtime-testing.md`.

### Packages

First family release of `neotales/js-crypto` under lockstep versioning. Four
packages, published at the same version, `crypto -> keepass` with `age` and
`x509` independent:

#### `@neotales/crypto`

- Cryptographic primitives with a stable error surface: `CryptoError` and
  `CryptoErrorCode` (key/IV/auth/format/limit/closed/random/backend/detached,
  Shamir duplicate/length/shared, .NET envelope).
- Byte helpers: `randomBytes` (with `MAX_RANDOM_BYTES` guard), `wipeBytes`,
  `assertAttachedBytes`, plus UTF-8/base64 helpers.
- Synchronous hashing and MACs used by the other packages: `sha256Sync`,
  `sha512Sync`, `hmacSha1`, `hmacSha256`, `hmacSha512` (and `*Sync` aliases).
- Shamir: `shamirSplit` returns frozen share objects and enforces 2..255
  thresholds; `shamirCombine(shares, threshold?)` optionally checks the
  original threshold and preserves the `vael:crypto` split/combine contract.
- Stream ciphers, KDBX primitives (AES-CBC/HMAC-SHA256 and ChaCha20 helpers),
  and the fixed .NET AES-GCM / AES-256-CBC+HMAC password-envelope profiles.
  Keyed resources implement `Symbol.dispose` and wipe buffers on disposal.

#### `@neotales/age`

- Binary age v1 through pinned `age-encryption`: passphrase, X25519, SSH
  recipients, encrypted streams with `AbortSignal`/`maxBytes`, armor, and
  bounded seekable readers (`openSeekableAge`, `createAgeSeekReader`).
- `AgeError` with machine-readable `AgeErrorCode`.
- `vael:age` parity: `generateIdentity({ algorithm })`,
  `generateKeyPair`/`generateX25519KeyPair`/`generateHybridKeyPair`,
  `identityToRecipient`, and synchronous header `inspect()` returning
  authenticated/stanza/PQ classification without decrypting.
- Post-quantum (ML-KEM-768 + X25519 / P-256 tagged) profiles where the pinned
  peer supports them. Not independently audited.

#### `@neotales/keepass`

- In-memory KDBX 4.1 inspection/editing with supplied derived keys, a typed
  XML model, path helpers, `VariantDictionary`, primitives, and explicit
  legacy KDBX 3.1 document access. Depends on `@neotales/crypto` and must
  publish after it.
- `KeePassError` with `kind`, `code`, and optional `limit` detail;
  `DEFAULT_LIMITS`/`resolveLimits` bound inputs, and compressed binaries
  enforce a cumulative decompression budget (decompression-bomb cap) instead
  of trusting declared sizes.
- Secret handling: `SecretString`/`SecretBytes`/`ProtectedValue` redact on
  `toString()` and wipe on `Symbol.dispose`; `Database` is disposable and
  closed guards reject use after dispose.
- Pure-JS OTP: `parseOtpUri`/`formatOtpUri` for `otpauth://`, synchronous
  HMAC-based HOTP/TOTP, `verifyHotp` (counter + lookahead) and `verifyTotp`
  (Unix ms / vael-style seconds + window), independent of runtime URL
  globals.

#### `@neotales/x509`

- Public certificate/CSR parsing, issuance, signature verification, DER
  extension input, and explicitly rooted chain checks; `X509Error`/`PemError`
  with stable codes.
- Lightweight subpaths `@neotales/x509/pem` and `@neotales/x509/oids` that
  avoid the heavy barrel for PEM/DER validation and OID lookup. On the
  measured run this cuts cold import from the barrel's 33–85 ms to
  0.37–1.64 ms — roughly **42×–229× faster** depending on runtime (see
  `docs/benchmarks.md`).
- Post-quantum issuance/parsing: ML-DSA signatures and ML-KEM-768 keys with
  RustCrypto-verified parameter-absent OIDs.
- Bounded OpenSSH certificate parsing/verification (Ed25519, RSA/SHA-2,
  ECDSA, ML-DSA, listed hybrids) plus exact-bytes SSH certificate wire codec.

### Interoperability

Cross-language coverage is opt-in and requires the documented toolchains
(`docs/interop.md`):

- **Rust:** `neotales-age`, `rs-keepass`, and `rs-x509`/RustCrypto peers for
  age, KDBX edits, KeePass OTP, X.509, PQ certificates, and SSH certificates.
- **.NET:** password envelopes (AES-GCM and AES-256-CBC/HMAC), Shamir, OTP,
  and X.509 peers.
- **age CLI:** official age CLI file encryption/decryption in both directions,
  including ML-KEM-768 + X25519 profiles.
- **KeePassXC CLI 2.8.0:** JS-created KDBX 4.1 opened by KeePassXC, and
  KeePassXC-created KDBX 3.1 edited through the legacy API and reopened.
- **OpenSSL:** certificate/CSR and signature checks against `openssl`.

Encrypted KDBX cross-language coverage is not equivalent across peers: Rust
edit cases are tested; .NET encrypted-KDBX interoperability is not established
here.

### Runtime support

Measured smoke-test snapshot (not a blanket support guarantee):

- **VaelJS and VaelJS Lite `v0.0.0-alpha.16`:** 16/16 across the four
  packages and four profiles (`vaeljs`, `vaeljs-native`, `vaeljs-lite`,
  `vaeljs-lite-native`), plus an independent public-package HOTP/TOTP probe
  (16/16 assertions).
- **QuickJS 4/4, workerd 4/4.**
- **ClearScript support retired.** The ClearScript host, `test:clearscript`
  script, and `clearscript` matrix lane were removed because upcoming VaelJS
  .NET support replaces ClearScript as the .NET JavaScript embedding path.
  Pure-JS fallbacks relied on by QuickJS-ng, JerryScript, and other minimal
  embedded JS engines are unchanged.
- **Bun, Node (`>= 22`), Deno:** full JSR/Node consumer suites and the packed
  offline-consumer gate.
- Browser (Chromium/Firefox via Playwright), Ende, and txiki lanes also run in
  the matrix. WebKit is reported unavailable on the measured host.

### Performance

`docs/benchmarks.md` records the portable five-runtime baseline (VaelJS,
VaelJS Lite, Bun, Node, Deno) over all four packages, including cold-import
costs, hot-case medians, and the `x509/pem` / `x509/oids` subpath speedup.
Reproduce with `vjs bench` (slow tier) or `vjs bench:fast`.

### Notes

- `jsr/` is the source of truth; `npm/` is generated by `vjs build`. Do not
  edit generated output by hand.
- Release procedure, registry bootstrap, and failure modes are in
  `RELEASE.md`.
