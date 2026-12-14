# `@neotales/keepass`: in-memory KeePass database operations

The header reader reads public outer-header metadata from KDBX4.0/4.1 bytes:
version, outer cipher, compression, and KDF identifier. Header parsing is capped
at 1 MiB. The document-model surface depends on `@neotales/crypto@0.0.0-alpha.0`
for cryptographic primitives.

The package also exposes an in-memory KeePass database model and bounded XML
import/export (`importXml`, `exportXml`, `Database`). XML export is plaintext
KeePass XML, not an encrypted KDBX save. Unknown XML is retained only when
`preserveUnknown: true` is supplied; documents with unknown or duplicate
extensions are marked `canSaveLosslessly: false` and export fails closed.
Protected XML requires a supplied inner stream or the stream ID and key provided
in the XML import options. High-level APIs open and save KDBX4 in memory using
an already-derived 32-byte composite key. They do not process passwords, read
files, or obtain credentials. No keyring or system integration is included.

## Open, edit, save

```ts
import { openDatabase, saveDatabase } from "jsr:@neotales/keepass";

// Both byte arrays come from the caller; compositeKey is already-derived.
async function editDatabase(
  inputBytes: Uint8Array,
  compositeKey: Uint8Array, // exactly 32 bytes
  signal?: AbortSignal,
): Promise<Uint8Array> {
  const opened = await openDatabase(inputBytes, compositeKey, { signal });
  try {
    const first = opened.database.root.entries[0];
    if (first) first.setTitle("Updated title");
    return await saveDatabase(opened.database, compositeKey, opened.settings, { signal });
  } finally {
    // The database is caller-owned; inputBytes and compositeKey remain caller-owned.
    opened.database.dispose();
  }
}
```

`openDatabase` supports KDBX4.0/4.1 and returns a caller-owned mutable database
and versioned nonsecret settings. Supported profiles use AES-256-CBC or
ChaCha20, no compression or gzip, and AES-KDF, Argon2d or Argon2id within
transport bounds. Open defaults to a 64 MiB payload maximum and 10,000,000
AES-KDF rounds. Save profile bounds are 10,000,000 AES-KDF rounds, 64 MiB
Argon2 memory, 100 iterations and 16 lanes. The default save KDF — both for
`saveDatabase(db, key)` / `preset: "recommended"` with no explicit settings
and for the low-level transport without an explicit KDF — is AES-KDF at
600,000 rounds, never a weaker value. Faster synthetic KDF costs are used
only when explicit settings are passed, as tests and benchmarks do. The
high-level settings snapshot carries the parsed KDF and profile validation
enforces these stated maxima. `openDatabase` passes its resolved limits
(`limits` merged over `DEFAULT_LIMITS`, with `profile: "trusted"` raising
the Argon2 memory/work ceilings for caller-vetted input) to the transport,
which enforces the input/header/decompressed sizes, the AES-KDF round cap,
and the Argon2 memory/iteration/lane/total-work ceilings against the header
parameters before the KDF runs; `maxEntries` is enforced incrementally
during XML parsing. Reusing settings preserves version,
cipher, compression, KDF kind/cost and protected-stream identifier; salts, IVs
and stream keys are fresh for each save. Inputs and key are snapshotted but
remain caller-owned. Do not mutate the model during save. Cancellation is
checked during XML parsing and between KDF, compression/decompression, cipher,
header-authentication and authenticated payload-block operations. A single
active crypto primitive cannot be interrupted; abort is observed when it
completes. Expected input/profile/limit/authentication/cancellation failures throw
`KeePassError` with stable `kind` values: `truncated`, `malformed`,
`unsupported`, `resource_limit`, `authentication`, `invalid_argument`,
`cancelled`, or `runtime`. Wrapped framing/header errors are available as
`cause`. Unexpected host/runtime exceptions not classified by the transport
may propagate unchanged. Save failures return no partial output.

KDBX4 inner-header attachment fields have a 1 MiB encoded-field limit including
the one-byte protected flag, so an individual attachment's data is limited to
1 MiB minus one byte. The aggregate inner payload is separately bounded by the
64 MiB transport limit. Exceeding either limit is reported as
`KeePassError.kind === "resource_limit"`.

KDBX3 uses separate explicit opt-in functions:
`readLegacyDatabase(bytes, key, { allowLegacyKdbx3: true })` returns a database
and nonsecret settings, while `writeLegacyDatabase(database, key,
{ allowLegacyKdbx3: true, settings })` writes KDBX 3.1. Legacy CBC and
hashed-block checks are not cryptographic authentication; successful parsing
does not establish file integrity or password validity. Unknown state is
rejected rather than silently discarded.

The immutable `DEFAULT_LEGACY_DOCUMENT_LIMITS` is exported for legacy read and
write overrides. It defaults to 64 MiB input/payload/GZip bytes, a 1 MiB header,
1,048,576 blocks of at most 1 MiB each, and 1,000,000 AES-KDF rounds. Each
`limits` field overrides only its corresponding default; it does not implicitly
raise any other bound. Writes require AES-KDF rounds explicitly or from
settings. Explicit write options override settings, which override defaults
(compression 0, stream ID 2, block size 1024); rounds have no implicit default.
The caller owns and must dispose returned models. Legacy cancellation is
cooperative between stages and within cancellable document operations;
synchronous XML/model conversion cannot be preempted.

### Editing the in-memory model

The model preserves explicit KeePass string fields as the serialization source
of truth. Use `Entry.setTitle`, `setUsername`, `setUrl`, `setNotes`, and
`setPassword` (or the corresponding projection property setters) to update both
the explicit field and its live projection. `Entry.setField` also immediately
refreshes the matching projection, so path lookup observes title changes without
a conversion or export step. Replacements retain the field's `protectedValue`
and `protectInMemory` flags. `overrideUrl` is a separate XML element and is not
an alias for the `URL` string field.

Password values passed to `setPassword` remain caller-owned; the entry retains
independent copies for its field and projection. `Entry.clone()` likewise owns
independent values. Removing or disposing an entry disposes its own values;
clones remain usable. History snapshots are independent entries and are not
rewritten when the live entry is edited.

## HOTP and TOTP

`hotp`, `totp`, Base32 secret encoding, and `otpauth://` URI helpers are
available from the package root. Secret bytes and the HOTP counter or TOTP
timestamp are explicit inputs; the API does not read a system clock or store
credentials. See [OTP.md](./OTP.md) for parameter bounds, examples, and error
behavior.

The separate, currently non-exported `framing/` integration surface can
authenticate serialized header and payload framing when supplied already-derived
key material; it does not authenticate passwords or decrypt payloads. Parsed
values are untrusted metadata and do not establish password validity, file
integrity, or safety.

## Deno

Save this as `inspect-kdbx.ts`, then run
`deno run --allow-read inspect-kdbx.ts ./example.kdbx`:

```ts
import { readKdbx4Header } from "jsr:@neotales/keepass";

const inputPath = Deno.args[0];
if (!inputPath) {
  throw new Error(
    "Usage: deno run --allow-read inspect-kdbx.ts <database.kdbx>",
  );
}
const inputBytes = await Deno.readFile(inputPath);
const header = readKdbx4Header(inputBytes);
console.log(header.version, header.cipher, header.compression, header.kdf);
```

## npm

Save this as `inspect-kdbx.mjs`, install `@neotales/keepass`, then run
`node inspect-kdbx.mjs ./example.kdbx`:

```js
import { readFile } from "node:fs/promises";
import { readKdbx4Header } from "@neotales/keepass";

const inputPath = process.argv[2];
if (!inputPath) {
  throw new Error("Usage: node inspect-kdbx.mjs <database.kdbx>");
}
const inputBytes = new Uint8Array(await readFile(inputPath));
const header = readKdbx4Header(inputBytes);
console.log(header.version, header.cipher, header.compression, header.kdf);
```

Malformed or truncated input throws `KdbxHeaderError` with a stable `code`.
Tests construct synthetic KDBX4 headers in memory; no real database,
credentials, or fixtures are used. The parser is adapted from Neotales'
MIT-licensed KDBX4 header-inspection implementation. The applicable MIT notice
is preserved in [LICENSE.md](./LICENSE.md).

## Framing primitives (internal integration surface)

`framing/mod.ts` adds bounded in-memory KDBX4 framing primitives, without adding
exports to the package entry point. It parses/serializes outer header fields,
verifies authenticated header hash/HMAC, reads/writes indexed HMAC payload
blocks, handles inner headers/attachment records, and uses platform gzip
streams. HMAC functions take already-derived 64-byte HMAC base material; no
password, KDF, outer-cipher encryption/decryption, or XML work is performed. The
serializer accepts KDF VariantDictionary bytes as an opaque argument and
validates the completed outer header using this package's existing metadata
parser.

All data in framing tests is synthetic and constructed in memory. The framing
algorithms are adapted from the Neotales MIT-licensed KDBX implementation in the
archived crypto library (`hmac_blocks.ts`, `inner_header.ts`, `outer_header.ts`,
and `compression.ts`); the package MIT notice is in [LICENSE.md](./LICENSE.md).
No archived fixture or database content is used.
