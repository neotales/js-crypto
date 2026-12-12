import { type KeePassLimits } from "../limits.ts";
import { type XmlDocument } from "./ast.ts";
export interface XmlParserOptions {
    limits?: Partial<KeePassLimits>;
    signal?: AbortSignal;
    expectedRoot?: string;
}
export declare function parseXmlStream(source: ReadableStream<Uint8Array>, options?: XmlParserOptions): Promise<XmlDocument>;
export declare function parseXml(input: Uint8Array | string, options?: XmlParserOptions): Promise<XmlDocument>;
