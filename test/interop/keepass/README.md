# Rust KeePass interoperability peer

This isolated fixture exercises the pinned `neotales/rs-keepass` Rust API using
synthetic in-memory KDBX 4.1 and 3.1 documents. It uses only fixed harmless
fixture strings and a dummy attachment; it accepts no external vault, key, or
credential input, writes no files, and does not log fixture values.

Run Rust tests with
`cargo +1.100.0 test --locked --manifest-path test/interop/keepass/Cargo.toml`.
`Cargo.lock` pins the Rust dependency graph and its git source revision. All
cryptographic settings are small test-only costs (AES-KDF, 8 rounds) and must
not be copied into production.

The producer serializes a database into an in-memory byte vector; the consumer
opens that vector with the same ephemeral test password and asserts the model.
The test also checks wrong-password rejection. Unknown XML element handling is
covered with the Rust XML importer: it accepts an unknown element but marks the
resulting database as not losslessly saveable. This is Rust-specific behavior,
not proof of cross-language preservation.

## Pairing interface

The Rust KDBX producer/consumer tests remain in memory. `src/bin/xml_pipe.rs`
is a separate two-way framed protocol: the Rust process emits one fixed XML
document on stdout and accepts exactly one bounded response on stdin. The Node
bridge starts it with anonymous pipes, imports and exports only through the
compiled public `npm/keepass/mod.js`, and never accepts a caller-supplied path,
document, key, or credential. Framing is little-endian u32 length plus at most
64 KiB of XML. Rust reimports and asserts semantic fields and resolved marker
bytes for current and history attachments.

From the repository root, build the generated npm package and run the XML bridge:

```sh
npm ci
npm run build
node test/interop/keepass/bridge.mjs
```

The XML bridge uses the compiled public KeePass module and its XML import/export
API. Its protocol self-test (pipe and Rust assertions only) is:

```sh
node test/interop/keepass/bridge.mjs --self-test
```

## KDBX byte-pipe peer

`src/bin/kdbx_pipe.rs` emits seven bounded, encrypted synthetic fixtures in a
fixed order: KDBX 4.1 AES-CBC with AES-KDF, Argon2d, and Argon2id; KDBX 4.1
ChaCha20 with the same three KDFs; then KDBX 3.1 AES-CBC/AES-KDF. The KDBX4
Argon2 settings are deliberately tiny test costs (32 KiB, one pass, one lane);
AES-KDF uses eight rounds. These settings are unsuitable for production.

The binary protocol is only on anonymous stdin/stdout pipes. For each fixture
Rust writes a one-byte ordinal followed by a little-endian u32 length and up to
1 MiB of KDBX bytes. The adapter returns one little-endian u32 length and at
most 1 MiB of rewritten KDBX bytes. Rust then opens the response under bounded
default read limits and checks the synthetic tree, metadata, field/password
markers, and distinct dummy attachment bytes. Ordinals are fixed `0..6`; `0xff`
ends the sequence. The no-argument mode keeps the original echo-only behavior.

Fixed edit modes enforce a title-only rewrite:

| Mode | Ordinals |
| --- | --- |
| `--edit-legacy` | `6` (KDBX 3.1) |
| `--edit-modern` | `0..5` (KDBX 4.1 matrix) |
| `--edit-all` | `0..6` |

For each edit response, Rust requires the exact title `edited-synthetic-entry`,
checks all other fixture semantics and marker bytes, parses the returned public
header to verify the original version/cipher/KDF profile, and rejects bytes
identical to the input ciphertext. Rust self-tests prove rejection of echo,
attachment loss, wrong profile, and wrong title. Unsupported mode arguments
fail closed. There is no mode for files, caller-supplied keys, credentials,
URLs, or arbitrary vault inputs.

Run the edit-guard self-test directly from this peer directory with
`cargo +1.100.0 run --locked --manifest-path Cargo.toml --bin kdbx_pipe -- --self-test-edits`.
An adapter can select a live mode using the same fixed command form with
`--edit-legacy`, `--edit-modern`, or `--edit-all`; keep the Rust process attached
only to anonymous stdin/stdout pipes.

Verify the transport and Rust producer/consumer matrix without a JS KDBX API:

```sh
node test/interop/keepass/kdbx-pipe-self-test.mjs
```

`npm-edit.mjs` is the seven-case public npm adapter. From the repository root,
after the build above, run:

```sh
node test/interop/keepass/npm-edit.mjs
```

The script imports only the named functions from the generated public
`npm/keepass/mod.js`: KDBX4 uses `openDatabase`/`saveDatabase`, and KDBX3 uses
`readLegacyDatabase`/`writeLegacyDatabase` with the required
`allowLegacyKdbx3: true` opt-in. It asserts lossless-model flags, exact returned
settings for each fixture, and untouched marker fields/attachment bytes before
changing only `entry.title`. Rust verifies the saved document's title,
remaining semantics, profile, and changed ciphertext.

The adapter derives the test-only 32-byte composite as
`SHA256(SHA256(UTF8(MARKER)))` in memory, matching Rust's
`KdbxCredentials::password(MARKER)` derivation. It wipes temporary key bytes;
the key is never sent through the pipe, read from the environment, prompted for,
or logged. The path above is fixed by the script and it accepts no CLI arguments,
file input, or caller credential. The source-level Deno checks for this
repository are:

```sh
deno check jsr/crypto/mod.ts jsr/age/mod.ts jsr/keepass/mod.ts jsr/x509/mod.ts
deno test jsr/
```

The edit pipe covers all six KDBX 4.1 combinations of AES-CBC/ChaCha20 with
AES-KDF/Argon2d/Argon2id, plus KDBX 3.1 AES-CBC/AES-KDF. The fixtures use no
compression; AES-KDF uses eight rounds and Argon2 uses 32 KiB, one pass, and one
lane. These reduced parameters are for synthetic tests only. Rust reads use the
library's default limits, and invalid credentials fail with an error.
