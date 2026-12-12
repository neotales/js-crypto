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

From the JS crypto checkout root, invoke this script by its path within the Rust
peer checkout:

```sh
node <rust-peer-checkout>/test/interop/keepass/bridge.mjs
```

The bridge self-test (pipe and Rust assertions only, no JS API) is:

```sh
node <rust-peer-checkout>/test/interop/keepass/bridge.mjs --self-test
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
node <rust-peer-checkout>/test/interop/keepass/kdbx-pipe-self-test.mjs
```

For a future JS adapter, consume only these framed bytes, parse them in memory,
assert the agreed synthetic semantics, and return the rewritten KDBX bytes.
Use the local fixture marker (`MARKER` in `kdbx_pipe.rs`) to derive the
test-only composite credential entirely in adapter memory; do not send it in
the pipe, read it from the environment, prompt for it, or log it. The Rust
producer supplies it to `KdbxCredentials::password`, which derives the Rust
composite internally. The JavaScript source interface inspected for this task
does not yet expose a public KDBX read/write API; do not guess a method name.
The exact adapter invocation is therefore pending that public API. Existing
public `npm/keepass/mod.js` header inspection is not a decrypt/read/write gate.

The source interface at JS commit `a1f6d3b` exports `importXml` and
`exportSemanticXml`; the generated public npm package in the checkout used here
does not yet include that XML API. Once the generated artifact includes it, run
the integration invocation above from that checkout root.

Rust supports KDBX 4.1 with selectable AES/ChaCha20, None/GZip and AES-KDF or
Argon2d/Argon2id; this test pins AES-CBC, no compression, AES-KDF. KDBX 3.1
supports AES-CBC/AES-KDF and None/GZip; this test pins no compression. Read
limits use the library defaults. Invalid credentials fail with an error.
