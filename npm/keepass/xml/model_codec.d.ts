import { Database } from "../database.ts";
import type { SemanticDatabase } from "../xml.ts";
/**
 * Converts parsed XML semantics to the mutable database model. XML metadata
 * remains in `database.meta`; outer-header custom data stays empty because
 * plaintext XML cannot carry that data.
 */
export declare function semanticToDatabase(document: SemanticDatabase): Database;
/**
 * Converts a database to plain XML semantics. Throws when outer-header custom
 * data is present rather than silently dropping data XML cannot represent.
 */
export declare function databaseToSemantic(database: Database): SemanticDatabase;
/**
 * Wipe temporary revealed field/binary/icon byte buffers held by a semantic
 * document. Call only after the document's bytes have been copied into their
 * final owner (Database model or serialized XML); buffers shared with a
 * retained semantic document must not be wiped.
 */
export declare function wipeSemanticDatabase(document: SemanticDatabase): void;
