# neotales/js-crypto

Standalone source repository for the `crypto`, `age`, `keepass`, and `x509` JavaScript
packages. `jsr/` is the source of truth; `npm/` contains generated TypeScript
build output and package metadata. Each area has the same path under both roots.
Keep all eight package versions at `0.0.0-alpha.0` until a separately authorized
release plan.

The user-approved target is portable, in-memory Rust parity, including encrypted
KDBX read/write. This is a target, not a claim that it is implemented. Describe
actual capabilities only from the exported code and the profiles that have
actually been tested; do not turn the current baseline into a prohibition on
future work.

Use VaelJS (`vjs`) for new repo scripts and validation. Run
`vjs eng/check-packages.vts`,
`deno check jsr/crypto/mod.ts jsr/age/mod.ts jsr/keepass/mod.ts jsr/x509/mod.ts`,
`deno test jsr/`, `node --test test/node_envelope.test.mjs`, and `npm run build`.
CI runs the same gates. `age` implements
binary age v1 profiles through pinned `age-encryption`; its interoperability
scripts are separately opt-in and require their documented toolchains and
permissions. Do not describe it as independently audited.

No release or publishing automation, tags, credentials, or secrets belong here.
Do not edit generated npm output by hand; use the build script.
