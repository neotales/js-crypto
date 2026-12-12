# KDBX interop

The tests use only fixed synthetic databases: recognizable marker fields,
protected password bytes, and a five-byte dummy attachment. No path or document
input, real password/key, or database file is accepted. Rust bridge payloads
travel over anonymous stdin/stdout pipes; adapter fixture frames use fixed
ordinals and little-endian `u32` lengths capped at 1 MiB in disposable scratch.
Errors identify only the fixed profile and failure category.

## .NET writer → Rust reader

`write-to-rust.vts` creates a fresh in-memory database with the public
`Neotales.KeePass` API and writes all six KDBX 4.1 writer profiles:

| Ordinal | Cipher | KDF |
| --- | --- | --- |
| 0 | AES-CBC | AES-KDF (8 rounds) |
| 1 | AES-CBC | Argon2d (8 MiB, 1 pass, 1 lane) |
| 2 | AES-CBC | Argon2id (8 MiB, 1 pass, 1 lane) |
| 3 | ChaCha20 | AES-KDF (8 rounds) |
| 4 | ChaCha20 | Argon2d (8 MiB, 1 pass, 1 lane) |
| 5 | ChaCha20 | Argon2id (8 MiB, 1 pass, 1 lane) |

The Rust consumer uses the public `neotales-keepass` revision pinned by the
fixed `6c6bebe` peer. It checks the wire version and cipher/KDF UUIDs, opens
with the fixed test password, and independently verifies the database name,
history setting, group/entry fields, protected marker bytes, and attachment
bytes. It consumes every profile even when one fails, so the result identifies
each failing profile. Small KDF costs are test-only and must not be copied into
production. The provider's public writer emits KDBX 4.1; KDBX 3.1 writing is
not part of its public API, so this direction does not claim KDBX 3.1 writer
coverage.

Run from the checkout root:

```sh
DN_LIB_ROOT=<pinned-dn-lib-checkout> \
  vjs test/interop/keepass-dotnet/write-to-rust.vts
```

The script checks `DN_LIB_ROOT` is exactly
`2bd3108166c8725275011b49ffeb10cb6aac1d3f`. It stages its own committed
sources with `git archive` in a temporary directory and isolates Cargo and
NuGet/.NET caches there. The .NET first-run development certificate is
disabled. The Rust crate pins its source revision and commits its lockfile.

## Rust writer → .NET reader

`run.vts` runs seven synthetic cases: six KDBX 4.1 cipher/KDF variants and a
KDBX 3.1 AES-KDF fixture. It requires semantic, attachment, protected-marker,
and source cipher/KDF assertions and rewrites every accepted input as KDBX
4.1. The 3.1→4.1 conversion is intentional; it does not claim byte-version
preservation. The Rust harness has an explicit `--dotnet-interop` profile using
the .NET writer's valid Argon2 settings (1024 KiB, one pass, one lane); its
default 32 KiB profile remains unchanged for Rust↔JS tests and Rust's
self-test.

The pinned provider is known to reject the 1024-KiB/one-lane Argon2id cases at
header HMAC authentication. Its KDBX 3.1 reader also fails to resolve the
fixture's legacy attachment reference from `Meta/Binaries` into the binary
pool, before the intended 4.1 rewrite. These cases remain in the gate and must
not be removed or weakened.

## .NET writer → JavaScript reader

`dotnet-to-js.vts` runs `npm ci` and `npm run build`, then imports the current
public `npm/keepass/mod.js` adapter. It builds the pinned .NET writer in scratch
and passes six bounded synthetic frames to `openDatabase(bytes, compositeKey)`.
Deno checks KDBX settings and the database, protected marker, custom marker
field, and attachment bytes. It also creates six independent JS fixtures with
public `saveDatabase`; a separate .NET consumer checks their profiles,
protected marker borrow, attachment bytes, and title.

Run from a disposable package checkout with `DN_LIB_ROOT` set to the pinned
provider checkout:

```sh
DN_LIB_ROOT=<pinned-dn-lib-checkout> \
  vjs test/interop/keepass-dotnet/dotnet-to-js.vts
```

The runner verifies the exact unmodified provider commit before archiving it;
it has no provider patch mode. The baseline attempts all six cases in both
directions and remains nonzero on known failures: .NET→JS passes AES-KDF and
Argon2d (4/6), while both 8192-KiB Argon2id profiles fail header HMAC
authentication. In JS→.NET, both Argon2id profiles fail authentication; the
other four pass loading, group/entry lookup, metadata, username, URL,
borrowed protected-value, attachment, and profile checks, then fail the title
assertion. No case is skipped.

The JS→.NET title failure is in the pinned .NET XML reader. `ReadTimesAsync`
advances past adjacent `Entry/Times` children and can consume the following
first `String` field instead of returning it to the entry reader. Independently,
the group/entry default branches advance after `SkipElementAsync`, although
that helper already leaves the cursor after the element; this can skip the
next group or entry. Scratch diagnostics confirmed both cursor corrections are
needed for the JS fixtures. No provider fixes are included here.

Further confirmed pinned-provider failures remain distinct from this adapter
result:

- The Argon2id address-block refresh is misaligned after the first partially
  initialized segment. It causes authenticated-header failures for the
  8192-KiB .NET→JS cases and the write-valid 1024-KiB/one-lane Rust→.NET
  profile. Argon2d is a passing control; the pinned baseline does not change
  KDFs, costs, or lanes to hide this.
- KDBX 3.1 `Meta/Binaries` attachment IDs are not normalized into the binary
  pool before tree references resolve. The failing reference is ordinal 6 of
  the Rust→.NET gate.
- Separate scratch metadata controls confirmed unsupported nested/empty
  `Meta/Times` and nested unknown direct metadata; malformed known scalar
  containers remain rejected. These diagnostics do not imply that the
  baseline reader supports those forms.

All checks use synthetic inputs, run against the unmodified provider pin, and
report failures rather than implying success.
