import { type KeePassLimits } from "../limits.ts";
import { type XmlDocument } from "./ast.ts";
/** Limits and validation options for XML parsing. */
export interface XmlParserOptions {
    /** Overrides for the default XML character and nesting limits. */
    limits?: Partial<KeePassLimits>;
    /** Signal checked while reading and parsing. */
    signal?: AbortSignal;
    /** Required root element name, if specified. */
    expectedRoot?: string;
}
/**
 * Reads a bounded UTF-8 stream and parses its XML document.
 *
 * @param source Byte stream containing UTF-8 XML.
 * @param options Parser limits, root requirement, and optional cancellation signal.
 * @returns The parsed XML document.
 * @throws {KeePassError} With kind `malformed` for invalid UTF-8 or XML, `unsupported`
 * for forbidden XML features, `resource_limit` for size or depth limits, or `cancelled`
 * when the signal is aborted.
 * @throws {TypeError} If the stream cannot be read, such as when it is locked.
 * @example
 * ```ts
 * import { importXml } from "@neotales/keepass";
 * const source = new Blob(['<KeePassFile><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID></Group></Root></KeePassFile>']).stream();
 * const database = await importXml(source);
 * ```
 */
export declare function parseXmlStream(source: ReadableStream<Uint8Array>, options?: XmlParserOptions): Promise<XmlDocument>;
/**
 * Parses a UTF-8 byte array or string as bounded XML.
 *
 * @param input XML text or UTF-8 bytes.
 * @param options Parser limits, root requirement, and optional cancellation signal.
 * @returns The parsed XML document.
 * @throws {KeePassError} For malformed or unsupported XML, exceeded limits, or cancellation.
 * @example
 * ```ts
 * import { importXml } from "@neotales/keepass";
 * const database = await importXml('<KeePassFile><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID></Group></Root></KeePassFile>');
 * ```
 */
export declare function parseXml(input: Uint8Array | string, options?: XmlParserOptions): Promise<XmlDocument>;
