# Releasing neotales/js-crypto

Publishing runs from `.github/workflows/release.yml`, driven by a bare
annotated SemVer tag. Authentication is short-lived OIDC trusted publishing:
there is no long-lived npm or JSR token in this repository, in `vael.jsonc`,
or in GitHub secrets. See `CHANGELOG.md` for what changed in each release and
`atlas/projects/js-lib/reports/release-readiness-spec.md` §3 for the spec.

## The version rule

Family versioning is lockstep. The tag is `v` plus the exact version in every
`jsr/*/deno.json`, its synced `ende.json` copy (if present), and every
generated `npm/*/package.json`:

| Package | JSR manifest | npm twin |
| --- | --- | --- |
| `@neotales/crypto` | `jsr/crypto/deno.json` | `npm/crypto/package.json` |
| `@neotales/age` | `jsr/age/deno.json` | `npm/age/package.json` |
| `@neotales/keepass` | `jsr/keepass/deno.json` | `npm/keepass/package.json` |
| `@neotales/x509` | `jsr/x509/deno.json` | `npm/x509/package.json` |

Only `vMAJOR.MINOR.PATCH[-(alpha|beta|rc).N]` tags publish. CalVer
(`v2026.*`), prefixed (`std/v*`), lightweight, and unrecognized prerelease
tags are rejected by `eng/release-preflight.vts`. Bump all four JSR manifests,
run `vjs build` (regenerates the npm twins and their exact
`@neotales/crypto` pin for `keepass`), and never hand-edit `npm/*`.

## Pre-tag local gate

Run these exact commands locally, on a clean committed tree, before tagging:

```sh
npm ci
vjs check
vjs release:preflight
vjs release:notes
```

- `vjs check` — build, package/pin checks, typecheck, the Deno and Node
  suites, the packed-consumer smoke test, and all four VaelJS profiles
  (`vaeljs`, `vaeljs-native`, `vaeljs-lite`, `vaeljs-lite-native`) over all
  four packages: 16/16 lanes.
- `vjs release:preflight` — **live** preflight against npm and JSR. The task
  passes `--preflight --allow-missing-tag`, so no git tag needs to exist yet:
  manifest alignment is validated against the lockstep manifest version
  shared by all four JSR/npm pairs, export graphs are audited,
  `deno publish --dry-run` runs per JSR package (strict — commit first), and
  `npm pack` runs per npm package with the `workspace:` guard. Every package
  is classified against both registries: `404 -> publish`, `200 -> skip`
  (`verified-skip` on npm only when the published `sha512-…` equals the
  locally packed tarball; `skip-existing` on JSR, which exposes no content
  hash). Malformed or failed registry responses abort instead of publishing.
  Whenever a tag *is* present — an explicit `--tag`/`RELEASE_TAG`, or a bare
  SemVer `GITHUB_REF_NAME` on a tag/`workflow_dispatch` run — strict
  verification applies instead: the tag must be annotated and, when
  `GITHUB_SHA` is set, both `HEAD` and `refs/tags/<tag>^{commit}` must equal
  it. `--publish` always requires such a tag and re-verifies it.
- `vjs release:notes` — preview release notes from first-parent history since
  the previous bare SemVer tag. It does not create a GitHub Release.

After creating the annotated tag, re-run the gate against the tagged commit
so strict tag checks run on the exact tagged tree:

```sh
RELEASE_TAG=v0.0.0-alpha.0 vjs release:preflight
```

Fully offline variants still exist for local convenience only:

```sh
vjs eng/release-preflight.vts --preflight --allow-missing-tag --skip-registry
```

`--skip-registry` reports every package as `publish (registry skipped)` and
passes `--allow-dirty` to the Deno dry run. Its plan cannot be published
(`--publish` refuses it), so it is not a substitute for the live gate.

## Tagging and pushing

Bump, commit, then tag that exact commit with a bare annotated SemVer tag:

```sh
git tag -a v0.0.0-alpha.0 -m 'v0.0.0-alpha.0'
# re-run the gate against the tagged commit:
vjs check
RELEASE_TAG=v0.0.0-alpha.0 vjs release:preflight
vjs release:notes
git push origin dev
git push origin v0.0.0-alpha.0
```

`release.yml` then runs: cross-OS tests (`ubuntu-24.04`, `macos-latest`,
`windows-latest`, bash steps with `shell: bash`), a Linux-only preflight
(strict Deno dry run, `npm pack` guards, live registry state, plan artifact),
and — tag triggers only — a publish job with `environment: production` +
`id-token: write`. Publishing is topological: `crypto` before `keepass`
(keepass depends on crypto); `age` and `x509` are independent. Preflight
reports its deterministic alphabetical tie-break among independents.

Rules:

- **Never publish from a branch or a dirty tree.** The publish job is gated
  by `if: startsWith(github.ref, 'refs/tags/v')`. A `workflow_dispatch` run
  executes tests and preflight only and never publishes.
- **Never re-tag a published version.** Registries reject republishing. If a
  published `0.0.0-alpha.0` is wrong, bump the whole family to the next
  version and release that instead.

## First-publish bootstrap (one-time, human/admin)

All four packages are new on npm and JSR, so OIDC cannot cold-start them
(there is no package settings page before the first publish). This is the
only step that uses a token, and the token is short-lived.

### npm

1. From a clean `js-crypto` `dev` checkout, with `npm ci` and `vjs build`
   already run, publish once manually at `0.0.0-alpha.0` in dependency order
   — `npm/crypto`, `npm/age`, `npm/x509`, then `npm/keepass` (crypto must come
   before keepass) — using a short-lived granular publish token and 2FA:

   ```sh
   npm publish --access public --tag alpha npm/crypto
   npm publish --access public --tag alpha npm/age
   npm publish --access public --tag alpha npm/x509
   npm publish --access public --tag alpha npm/keepass
   ```

2. Immediately configure Trusted Publishing on all four npm packages
   (npmjs.com → Package → Settings → Trusted publishing):
   - Organization/user: `neotales`
   - Repository: `js-crypto`
   - Workflow filename: `release.yml`
   - Environment name: `production`
   - Allowed actions: `npm publish`
3. Set Publishing access to **"Require two-factor authentication and
   disallow tokens"** on all four packages, then **revoke the bootstrap
   token**. No token remains that can publish these packages.
4. Do this immediately before the first tagged release: npm deletes
   unvalidated trusted-publisher connections after 2 days without a
   successful publish.

The subsequent `v0.0.0-alpha.0` tag run then reports npm `verified-skip` for
all four (bytes match) and publishes JSR; or bump to `v0.0.0-alpha.1` to
exercise live OIDC end-to-end on both registries.

### JSR

Create `@neotales/crypto`, `@neotales/age`, `@neotales/keepass`, and
`@neotales/x509` on jsr.io and link each to GitHub repository
`neotales/js-crypto` (or run an initial interactive `deno publish` in
`jsr/crypto`, `jsr/age`, `jsr/x509`, then `jsr/keepass` and confirm the repo
link). Keep the `@neotales` scope setting "Require scope member" matching the
GitHub user who pushes the release tag.

### GitHub environment

Ensure `neotales/js-crypto` has a `production` environment (optionally with a
tag-only policy `v*`) so OIDC tokens carry `environment: production` for
every npm trusted publisher above.

## Partial-release retry

Preflight is fail-closed and idempotent. Per package it records one of:

| Action | Meaning |
| --- | --- |
| `publish` | Version absent from the registry; this run will publish it. |
| `verified-skip` (npm) | Version exists **and** its registry `dist.integrity` equals the locally packed tarball's sha512. Nothing to do. |
| `skip-existing` (JSR) | Version exists on JSR. JSR exposes no content hash, so this is trusted as-is (unverified-content caveat). |
| *(fail)* | Version exists on npm with a **different** integrity, or a registry/network response is malformed or 5xx. Preflight aborts; nothing publishes. |

If a run dies halfway — say JSR published but npm failed — do not bump and do
not delete anything. Fix the cause and re-run the same tag's workflow:
`--publish` recomputes the plan, `comparePlan` allows only
`publish -> verified-skip/skip-existing` drift, and packages already published
come back as skips so only the missing ones publish, in topo order. **Only**
bump the version when npm already holds that version with different content
(the fail-closed integrity case): that content can never be replaced.

## OIDC rules

`release.yml` is the publish identity. Do not move publishing into a reusable
workflow (`workflow_call`): npm validates the calling workflow filename
(`release.yml`) and the environment name.

- **`environment: production` on the `publish` job only.** The `test` and
  `preflight` jobs carry no environment and only `contents: read`, so they
  cannot mint an OIDC token.
- **No tokens.** Long-lived npm/JSR tokens must not be added to secrets, the
  workflow, or `vael.jsonc`.
- **No `pull_request_target` / `workflow_run` anywhere.**

## Failure modes

| Symptom | Cause / fix |
| --- | --- |
| `preflight`: tag is not a bare SemVer tag | Tag does not match `^vX.Y.Z[-(alpha\|beta\|rc).N]$` (CalVer `v2026.*`, area-prefixed, lightweight). Delete it, re-tag annotated and bare. |
| `preflight`: `refs/tags/<tag>` is a commit, not a tag | Lightweight tag. `git tag -d <tag>`, re-create with `git tag -a`. |
| `preflight`: manifest version ≠ tag | A `deno.json` / `ende.json` / `package.json` version differs from the tag. Bump all four, `vjs build`, commit, re-tag. |
| `preflight`: `workspace:` in a packed tarball | Stale or hand-edited npm twin. `vjs build`; never edit `npm/*` by hand. |
| `preflight`: Deno dry run aborts on uncommitted changes | Commit first. The only `--allow-dirty` path is the offline `--skip-registry` dry run. |
| `preflight`: Deno dry run lists a test/`ende.json`/`deno.lock` file | `publish.exclude` in that `deno.json` is incomplete. Fix the manifest and re-check. |
| `preflight`: already exists on npm with different content | That version was published with different bytes. It cannot be overwritten — bump the family version. |
| `preflight`: registry/network error (fail closed) | Malformed or 5xx response. Nothing published; retry when the registry answers cleanly. |
| Publish job: OIDC token exchange fails | Trusted publisher mismatch: wrong repo, wrong workflow filename (must be `release.yml`), or environment mismatch (`production`). Fix npm settings; mind the 2-day expiry. |
| Publish job: version already uploaded | Prior partial run succeeded for that package. Re-run the same tag — preflight turns it into a skip — unless npm integrity differs, in which case bump. |
| `vjs check` / `actionlint` fails in CI but passed locally | Toolchain drift. CI pins VaelJS `v0.0.0-alpha.16`, Bun, Node, and Deno; reproduce with `vjs tasks` at those pins. |
