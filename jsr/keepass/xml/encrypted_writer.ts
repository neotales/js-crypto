import { unsupported } from "../errors.ts";
import type { Database } from "../database.ts";
import type { InnerRandomStream } from "../inner_stream.ts";
import type { KeePassUuid } from "../primitives.ts";
import { databaseToSemantic, wipeSemanticDatabase } from "./model_codec.ts";
import {
  type SemanticDatabase,
  type SemanticEntry,
  type SemanticGroup,
  writeEncryptedSemanticXml,
} from "../xml.ts";

/**
 * Produces the XML payload used inside an encrypted KDBX file.
 *
 * `inner-header` leaves attachment bytes to the KDBX4 inner-header codec and
 * writes their pool positions as `Ref` values. `legacy-xml` embeds the binary
 * pool in Meta using legacy IDs, as required by KDBX3. The stream is
 * caller-owned, already initialized for the file, and advanced in XML order.
 * The complete model is validated before the first transform. Any unexpected
 * failure after transformation begins invalidates the stream; discard it and
 * retry only with a freshly initialized stream. This internal helper never
 * creates or exposes a stream key.
 */
export function writeEncryptedDatabaseXml(
  database: Database,
  protectedStream: InnerRandomStream,
  binaryStorage: "legacy-xml" | "inner-header",
): Uint8Array {
  if (!database.canSaveLosslessly) {
    throw unsupported("database cannot be serialized losslessly");
  }
  const semantic = databaseToSemantic(database);
  try {
    validateSemanticForEncryptedXml(semantic);
    return writeEncryptedSemanticXml(semantic, protectedStream, binaryStorage);
  } finally {
    // Revealed field/binary copies are temporary; wipe after serialization.
    wipeSemanticDatabase(semantic);
  }
}

function validateSemanticForEncryptedXml(database: SemanticDatabase): void {
  const binaryCount = database.binaries.length ||
    database.meta.legacyBinaries.length;
  const groups = new Set<string>();
  const entryIds = new Set<string>();
  const iconIds = new Set(
    database.meta.customIcons.map((icon) => icon.id.toBase64()),
  );

  const validateCustomData = (
    data: { items: Array<{ key: string; lastModification?: number }> },
    allowTimestamp: boolean,
  ): void => {
    const keys = new Set<string>();
    for (const item of data.items) {
      if (item.key.length === 0 || keys.has(item.key)) {
        throw unsupported(
          "duplicate or empty custom-data keys cannot be written",
        );
      }
      if (!allowTimestamp && item.lastModification !== undefined) {
        throw unsupported("tree custom-data timestamps cannot be written");
      }
      keys.add(item.key);
    }
  };

  const checkIcon = (icon: KeePassUuid | undefined): void => {
    if (icon !== undefined && icon.bytes.some((byte) => byte !== 0)) {
      if (!iconIds.has(icon.toBase64())) {
        throw unsupported("custom icon reference is missing");
      }
    }
  };

  const validateEntry = (entry: SemanticEntry, isHistory = false): void => {
    const id = entry.id.toBase64();
    if (!isHistory && entryIds.has(id)) {
      throw unsupported("duplicate entry UUID cannot be written");
    }
    if (!isHistory) entryIds.add(id);
    const fieldKeys = new Set<string>();
    for (const field of entry.fields) {
      if (field.key.length === 0 || fieldKeys.has(field.key)) {
        throw unsupported("duplicate or empty field keys cannot be written");
      }
      fieldKeys.add(field.key);
    }
    for (const attachment of entry.attachments) {
      const reference = attachment.reference;
      if (
        reference === undefined || !Number.isSafeInteger(reference) ||
        reference < 0 || reference >= binaryCount
      ) {
        throw unsupported("attachment references a missing binary");
      }
    }
    checkIcon(entry.customIconId);
    validateCustomData(entry.customData, false);
    for (const history of entry.history) validateEntry(history, true);
  };

  const validateGroup = (group: SemanticGroup): void => {
    const id = group.id.toBase64();
    if (groups.has(id)) {
      throw unsupported("duplicate or cyclic group UUID cannot be written");
    }
    groups.add(id);
    checkIcon(group.customIconId);
    validateCustomData(group.customData, false);
    for (const entry of group.entries) validateEntry(entry);
    for (const child of group.groups) validateGroup(child);
  };

  validateCustomData(database.meta.customData, true);
  validateGroup(database.root);
}
