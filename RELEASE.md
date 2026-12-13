# Releasing neotales/js-crypto

Family versioning is lockstep and bare annotated SemVer: the tag is `v` plus
the exact version in every `jsr/*/deno.json`, its `ende.json` copy (if any),
and every generated `npm/*/package.json`. Only
`vMAJOR.MINOR.PATCH[-(alpha|beta|rc).N]` tags publish; CalVer (`v2026.*`),
prefixed, and lightweight tags are rejected by
`eng/release-preflight.vts --check-ref`.

## Pre-tag local gate

```sh
npm ci
vjs check
vjs release:preflight   # offline dry-run (--skip-registry)
```

`vjs check` runs build, package/pin checks, typecheck, Deno and Node suites,
and the packed-consumer smoke test. `vjs release:notes` previews notes
(`--allow-missing-tag` for the first release).

## Tag and push

```sh
git tag -a v0.0.0-alpha.0 -m "v0.0.0-alpha.0"
git push origin v0.0.0-alpha.0
```

`.github/workflows/release.yml` then runs: cross-OS tests
(`ubuntu-24.04`, `macos-latest`, `windows-latest`, `shell: bash`), a
Linux-only preflight (strict `deno publish --dry-run`, `npm pack` guards,
registry state, plan artifact), and — tag triggers only — a publish job with
`environment: production` + `id-token: write` using OIDC trusted publishing.
There are no long-lived registry tokens and no `pull_request_target` /
`workflow_run` publishing. Publishing order is topological:
`crypto -> keepass`, with `age` and `x509` independent.

## First-publish bootstrap (one-time, human/admin)

All four packages are new on npm and JSR, so OIDC cannot cold-start them:

1. Create `@neotales/{crypto,age,keepass,x509}` on npmjs.com and jsr.io
   (link each JSR package to `neotales/js-crypto`), or perform an initial
   manual publish at `0.0.0-alpha.0` in dependency order
   (`npm/crypto`, `npm/age`, `npm/x509`, then `npm/keepass`) with
   `--access public --tag alpha` using a short-lived token/2FA.
2. Configure Trusted Publishing on all four npm packages
   (org `neotales`, repo `js-crypto`, workflow `release.yml`, environment
   `production`), set Publishing access to require 2FA and disallow tokens,
   and revoke the bootstrap token. OIDC connections expire if unused for
   2 days — configure them immediately before the first tagged release.

## Partial-release retries

Preflight is fail-closed and idempotent: JSR `skip-existing` (content
unverified), npm `verified-skip` only when the published `sha512-…`
integrity equals the locally packed tarball. A mismatch fails with
"already exists on npm with different content; bump the version" — never
overwrite. Re-running after a partial failure re-verifies each package and
publishes only what is missing, in topo order.

## Failure modes

| Symptom | Meaning / fix |
| --- | --- |
| Tag rejected | Not strict bare SemVer, lightweight, or tag != manifest version. Retag correctly; never move a published tag. |
| `deno publish --dry-run` dirty-tree abort | CI preflight is strict (no `--allow-dirty`); commit or use the offline `vjs release:preflight` locally. |
| npm integrity mismatch | Version already exists with different content. Bump the whole family version. |
| Registry malformed/5xx | Fail closed by design. Retry when the registry recovers; do not add skip flags to publish. |
| OIDC exchange failure | Trusted publisher mismatch (repo / `release.yml` / `production`). Fix registry settings; do not add tokens. |
