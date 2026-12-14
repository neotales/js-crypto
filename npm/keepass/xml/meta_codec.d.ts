import { type KeePassLimits } from "../limits.ts";
import type { InnerRandomStream } from "../inner_stream.ts";
import type { XmlNode } from "./ast.ts";
import type { SemanticCustomData, SemanticMeta, SemanticTimes } from "../xml.ts";
export interface LegacyBinaryContext {
    stream: InnerRandomStream;
    streamOffset: number;
    binaries: Array<{
        data: Uint8Array;
        protected: boolean;
    }>;
    /** Cumulative decoded binary bytes tracked incrementally (O(1) per add). */
    totalBinaryBytes?: number;
    /** Entries (including history snapshots) seen so far during parsing; checked against `limits.maxEntries` on every entry. */
    entryCount?: number;
    legacyReferences: Map<number, number>;
    legacyBinaryReferences: boolean;
    limits: KeePassLimits;
    signal?: AbortSignal;
}
export declare function parseMetaXml(node: XmlNode, context: LegacyBinaryContext): Promise<SemanticMeta>;
export declare function parseTimes(node: XmlNode): SemanticTimes;
export declare function parseCustomData(node: XmlNode | undefined, allowTimestamps: boolean): SemanticCustomData;
export declare function decodeBinary(node: XmlNode, context: LegacyBinaryContext): Uint8Array;
export declare function addBinary(context: LegacyBinaryContext, data: Uint8Array, protectedValue: boolean): number;
