import { utf8Decode, utf8Encode } from "../text.ts";
import { createInnerStream } from "../inner_stream.ts";
import { cancelled, KeePassError, unsupported } from "../errors.ts";
import type { Database } from "../database.ts";
import {
  semanticToDatabase,
  wipeSemanticDatabase,
} from "../xml/model_codec.ts";
import { importXml } from "../xml.ts";
import { writeEncryptedDatabaseXml } from "../xml/encrypted_writer.ts";
import {
  DEFAULT_LEGACY_DOCUMENT_LIMITS,
  type LegacyDocumentLimits,
  type LegacySaveOptions,
  type LegacySaveSettings,
  readLegacyDocument,
  writeLegacyDocument,
} from "../legacy/document.ts";

/** The explicit format opt-in required for legacy database operations. */
export interface LegacyKdbx3OptIn {
  /** Explicitly permit use of the unauthenticated KDBX3 format. */
  readonly allowLegacyKdbx3: true;
}

/** Options for opening a legacy database. */
export interface LegacyDatabaseReadOptions extends LegacyKdbx3OptIn {
  /** Per-limit overrides; unspecified values use {@link DEFAULT_LEGACY_DOCUMENT_LIMITS}. */
  readonly limits?: Partial<LegacyDocumentLimits>;
  /** Cooperative cancellation; active WebCrypto operations cannot be interrupted. */
  readonly signal?: AbortSignal;
}

/** Options for saving a legacy database. */
export interface LegacyDatabaseWriteOptions extends LegacyKdbx3OptIn {
  /** Previously returned settings; individual options below override corresponding settings. */
  readonly settings?: LegacySaveSettings;
  /** Required unless supplied through settings; default maximum is `DEFAULT_LEGACY_DOCUMENT_LIMITS.maxAesKdfRounds` (1,000,000). */
  readonly transformRounds?: number;
  /** Overrides settings, otherwise settings or default 0 (no compression). */
  readonly compression?: 0 | 1;
  /** Overrides settings, otherwise settings or default stream id 2. */
  readonly innerStreamId?: 2 | 3;
  /** Overrides settings, otherwise settings or default 1024 bytes. */
  readonly blockBytes?: number;
  /** Per-limit overrides; unspecified values use {@link DEFAULT_LEGACY_DOCUMENT_LIMITS}. */
  readonly limits?: Partial<LegacyDocumentLimits>;
  /** Cooperative cancellation between stages and within cancellable document/WebCrypto operations. */
  readonly signal?: AbortSignal;
}

/**
 * Opens a KDBX3.0/3.1 document into the mutable model.
 *
 * The caller supplies a 32-byte composite key and must opt into legacy format
 * handling. Unknown header/XML state is rejected. The returned model contains
 * no stream key; temporary inner-stream material is wiped on exit. The caller
 * owns and must dispose the returned database. Caller input/key are not modified.
 * This format uses legacy CBC and checksums, not authenticated encryption;
 * successful parsing does not prove integrity. Errors are thrown (stable
 * `KeePassError.kind` for normalized codec failures). Cancellation is cooperative:
 * cancellable document/WebCrypto work receives the signal; synchronous XML/model
 * conversion observes it at stage boundaries.
 *
 * @param input KDBX3 file bytes.
 * @param compositeKey Already-derived 32-byte composite key.
 * @param options Explicit legacy opt-in, limits and cancellation.
 * @returns The owned database and nonsecret save settings.
 * @throws {KeePassError} For missing opt-in, invalid or unsupported input, exceeded limits or cancellation.
 * @example
 * ```ts
 * import { readLegacyDatabase } from "@neotales/keepass";
 * declare const fileBytes: Uint8Array, compositeKey: Uint8Array;
 * const opened = await readLegacyDatabase(fileBytes, compositeKey, { allowLegacyKdbx3: true });
 * opened.database.dispose();
 * ```
 */
export async function readLegacyDatabase(
  input: Uint8Array,
  compositeKey: Uint8Array,
  options: LegacyDatabaseReadOptions,
): Promise<{ database: Database; settings: LegacySaveSettings }> {
  requireOptIn(options);
  check(options.signal);
  let document;
  try {
    document = await readLegacyDocument(
      input,
      compositeKey,
      options.limits,
      options.signal,
    );
  } catch (error) {
    throw normalizeError(error, options.signal);
  }
  let stream: ReturnType<typeof createInnerStream> | undefined;
  try {
    check(options.signal);
    const streamKey = document.innerStream.key;
    stream = createInnerStream(document.innerStream.id, streamKey);
    if (document.unknownHeaderFields.length > 0) {
      throw unsupported("unknown KDBX3 header fields cannot be preserved");
    }
    const semantic = await importXml(document.xml, {
      innerStream: stream,
      legacyBinaryReferences: true,
    });
    check(options.signal);
    if (!semantic.canSaveLosslessly) {
      throw unsupported("KDBX3 document contains unsupported XML state");
    }
    if (semantic.meta.color === "") {
      semantic.meta.color = undefined;
    }
    // Wipe the semantic document in `finally`: conversion failures must not
    // leave decrypted field/binary buffers in the heap.
    let database: ReturnType<typeof semanticToDatabase>;
    try {
      database = semanticToDatabase(semantic);
    } finally {
      wipeSemanticDatabase(semantic);
    }
    try {
      check(options.signal);
      return { database, settings: document.saveSettings };
    } catch (error) {
      database.dispose();
      throw error;
    }
  } catch (error) {
    throw normalizeError(error, options.signal);
  } finally {
    stream?.dispose();
    document.innerStream.key.fill(0);
    document.innerStream.startBytes.fill(0);
    document.xml.fill(0);
    for (const field of document.unknownHeaderFields) field.value.fill(0);
  }
}

/**
 * Writes a KDBX3.1 database using a fresh inner stream and fresh encryption
 * seeds. Requires the explicit legacy opt-in and a caller-selected AES-KDF
 * cost. No inner-stream key is returned or accepted from the caller. Option
 * precedence is individual `transformRounds`, `compression`, `innerStreamId`,
 * and `blockBytes`, then matching `settings`, then documented defaults for all
 * but required rounds. Concurrent model mutation during serialization is unsupported.
 *
 * @param database Database to serialize.
 * @param compositeKey Already-derived 32-byte composite key.
 * @param options Explicit opt-in, KDF rounds or settings, limits and cancellation.
 * @returns KDBX3.1 file bytes.
 * @throws {KeePassError} For missing opt-in or rounds, unsupported settings, limits or cancellation.
 * @example
 * ```ts
 * import { writeLegacyDatabase, type Database } from "@neotales/keepass";
 * declare const database: Database, compositeKey: Uint8Array;
 * const bytes = await writeLegacyDatabase(database, compositeKey, { allowLegacyKdbx3: true, transformRounds: 600000 });
 * ```
 */
export async function writeLegacyDatabase(
  database: Database,
  compositeKey: Uint8Array,
  options: LegacyDatabaseWriteOptions,
): Promise<Uint8Array> {
  requireOptIn(options);
  check(options.signal);
  const settings = options.settings;
  if (settings !== undefined && settings.version !== "3.1") {
    throw unsupported("Only KDBX 3.1 save settings are supported.");
  }
  const transformRounds = options.transformRounds ?? settings?.transformRounds;
  if (transformRounds === undefined) {
    throw unsupported(
      "AES-KDF rounds or preserved save settings are required.",
    );
  }
  const innerStreamId = options.innerStreamId ?? settings?.innerStreamId ?? 2;
  const compression = options.compression ?? settings?.compression ?? 0;
  const blockBytes = options.blockBytes ?? settings?.blockBytes ?? 1024;
  const masterSeed = randomBytes(32);
  const transformSeed = randomBytes(32);
  const iv = randomBytes(16);
  const innerStreamKey = randomBytes(32);
  const streamStartBytes = randomBytes(32);
  let stream: ReturnType<typeof createInnerStream> | undefined;
  let xml: Uint8Array | undefined;
  try {
    stream = createInnerStream(innerStreamId, innerStreamKey);
    try {
      xml = writeEncryptedDatabaseXml(database, stream, "legacy-xml");
    } finally {
      stream?.dispose();
      stream = undefined;
    }
    check(options.signal);
    const text = utf8Decode(xml, true);
    if (
      !text.startsWith(
        '<?xml version="1.0" encoding="utf-8"?><KeePassFile><Meta>',
      )
    ) {
      throw unsupported("KDBX3 XML writer produced an unexpected document");
    }
    const withHeaderHash = utf8Encode(
      text.replace("<Meta>", "<Meta><HeaderHash></HeaderHash>"),
    );
    const saveOptions: LegacySaveOptions = {
      compositeKey,
      masterSeed,
      transformSeed,
      transformRounds,
      iv,
      innerStreamKey,
      streamStartBytes,
      innerStreamId,
      compression,
      blockBytes,
    };
    try {
      const output = await writeLegacyDocument(
        withHeaderHash,
        saveOptions,
        options.limits,
        options.signal,
      );
      check(options.signal);
      return output;
    } finally {
      withHeaderHash.fill(0);
    }
  } catch (error) {
    throw normalizeError(error, options.signal);
  } finally {
    stream?.dispose();
    xml?.fill(0);
    masterSeed.fill(0);
    transformSeed.fill(0);
    iv.fill(0);
    innerStreamKey.fill(0);
    streamStartBytes.fill(0);
  }
}

function check(signal?: AbortSignal): void {
  if (signal?.aborted) throw cancelled();
}

function normalizeError(error: unknown, signal?: AbortSignal): unknown {
  if (signal?.aborted) return cancelled();
  if (error instanceof KeePassError) return error;
  if (error instanceof Error && error.name === "LegacyCodecError") {
    const code = "code" in error ? error.code : undefined;
    const kind = code === "TRUNCATED"
      ? "truncated"
      : code === "UNSUPPORTED"
      ? "unsupported"
      : code === "LIMIT"
      ? "resource_limit"
      : code === "CHECKSUM"
      ? "malformed"
      : "malformed";
    return new KeePassError(kind, "Legacy KDBX operation failed.", {
      cause: error,
    });
  }
  return error;
}

function requireOptIn(options: LegacyKdbx3OptIn): void {
  if (options?.allowLegacyKdbx3 !== true) {
    throw unsupported("KDBX3 support requires explicit legacy opt-in");
  }
}

function randomBytes(length: number): Uint8Array {
  const output = new Uint8Array(length);
  crypto.getRandomValues(output);
  return output;
}
