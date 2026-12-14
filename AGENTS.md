# neotales/js-crypto

Standalone source repository for the `crypto`, `age`, `keepass`, and `x509` JavaScript
packages. `jsr/` is the source of truth; `npm/` contains generated TypeScript
build output and package metadata. Each area has the same path under both roots.
All four packages move in lockstep at `0.0.0-alpha.0`; bump them together.
Everything is **pre-1.0**: public APIs may break until `1.0.0`. The packages are
**not independently audited** and are not constant-time.

The user-approved target is portable, in-memory Rust parity, including encrypted
KDBX read/write. This is a target, not a claim that it is implemented. Describe
actual capabilities only from the exported code and the profiles that have
actually been tested; do not turn the current baseline into a prohibition on
future work.

## Tooling

Use VaelJS (`vjs`, pinned `v0.0.0-alpha.16`) for repo scripts, tasks, and
validation. `vael.jsonc` is the task map:

```sh
vjs tasks              # list tasks
vjs check              # build + packages + pins + typecheck + Deno/Node/Bun
                       # + all four VaelJS profiles (16/16) + packed consumers
vjs release:preflight  # live preflight against npm and JSR (no tag required)
vjs release:notes      # preview notes from git history
vjs bench              # slow multi-runtime benchmarks -> docs/benchmarks.md
```

Individual gates: `vjs build`, `vjs check:packages`, `vjs check:pins`,
`vjs test:types` (deno check the four `jsr/*/mod.ts`), `vjs test:deno`,
`vjs test:node`, `vjs test:bun`, `vjs test:vaeljs`,
`vjs test:vaeljs-native`, `vjs test:vaeljs-lite`,
`vjs test:vaeljs-lite-native`, and `vjs check:pack`. CI runs the same gates.

`age` implements binary age v1 profiles through pinned `age-encryption`; its
interoperability scripts are separately opt-in and require their documented
toolchains and permissions. Do not describe it as independently audited.

## Release

- Versioning is lockstep, tag-driven, and bare annotated SemVer
  (`v0.0.0-alpha.0`). Do not tag, push, or publish without a separate
  authorization.
- No credentials, secrets, or long-lived registry tokens belong here.
  Publishing runs from `.github/workflows/release.yml` with OIDC trusted
  publishing (`environment: production` on the publish job only).
- Do not edit generated npm output by hand; use `vjs build`.

## Docs

- `CHANGELOG.md` — what shipped in each release
- `RELEASE.md` — tagging, first-publish bootstrap, partial-retry behavior
- `docs/benchmarks.md` — measured multi-runtime baseline
- `docs/interop.md` — tested cross-language boundaries
- `docs/runtime-testing.md` — runtime matrix and profile results
