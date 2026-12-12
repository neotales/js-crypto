# neotales/js-crypto

Standalone source repository for the `crypto`, `age`, `keepass`, and `x509` JavaScript
packages. `jsr/` is the source of truth; `npm/` contains generated TypeScript
build output and package metadata. Each area has the same path under both roots.
Keep all eight package versions at `0.0.0-alpha.0` until a separately authorized
release plan.

`keepass` exposes bounded KDBX inspection, in-memory XML document modeling, and
format-scoped framing helpers; it does not perform password authentication,
decrypt encrypted database payloads, or save encrypted KDBX files. `x509` reads
public certificate metadata and converts/hashes encodings; it does not establish
certificate trust. Neither package includes credential sources or system
integrations.

Use VaelJS (`vjs`) for new repo scripts and validation. Run
`vjs eng/check-packages.vts`,
`deno check jsr/crypto/mod.ts jsr/age/mod.ts jsr/keepass/mod.ts jsr/x509/mod.ts`,
`deno test jsr/`, `node --test test/node_envelope.test.mjs`, and `npm run build`.
CI runs the same gates. `age` implements
binary age v1 passphrase and X25519 support by delegating to `age-encryption`;
its CLI interoperability script is separately opt-in and requires explicit Deno
permissions. Do not describe it as independently audited.

No release or publishing automation, tags, credentials, or secrets belong here.
Do not edit generated npm output by hand; use the build script.
