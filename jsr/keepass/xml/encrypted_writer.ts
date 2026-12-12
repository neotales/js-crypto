import { unsupported } from "../errors.ts";
import type { Database } from "../database.ts";
import type { InnerRandomStream } from "../inner_stream.ts";
import { databaseToSemantic } from "./model_codec.ts";
import { writeEncryptedSemanticXml } from "../xml.ts";

/**
 * Produces the XML payload used inside an encrypted KDBX file.
 *
 * `inner-header` leaves attachment bytes to the KDBX4 inner-header codec and
 * writes their pool positions as `Ref` values. `legacy-xml` embeds the binary
 * pool in Meta using legacy IDs, as required by KDBX3. The stream is
 * caller-owned, already initialized for the file, and advanced in XML order.
 * This internal codec helper never creates or exposes a stream key.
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
  return writeEncryptedSemanticXml(semantic, protectedStream, binaryStorage);
}
