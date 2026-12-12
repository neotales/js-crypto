import type { Database } from "../database.ts";
import type { InnerRandomStream } from "../inner_stream.ts";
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
export declare function writeEncryptedDatabaseXml(database: Database, protectedStream: InnerRandomStream, binaryStorage: "legacy-xml" | "inner-header"): Uint8Array;
