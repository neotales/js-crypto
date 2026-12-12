import type { XmlNode } from "./ast.ts";
import { type LegacyBinaryContext } from "./meta_codec.ts";
import type { SemanticGroup } from "../xml.ts";
export declare function parseTreeXml(node: XmlNode, context: LegacyBinaryContext): Promise<SemanticGroup>;
