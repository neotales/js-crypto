import type { XmlNode } from "./ast.ts";
export interface XmlExtensionPolicyOptions {
    preserveUnknown?: boolean;
}
export interface XmlExtensionReport {
    losslessSaveBlocked: boolean;
    preservedUnknown: XmlNode[];
    unknownNodes: XmlNode[];
    duplicateNonRepeatableNodes: XmlNode[];
}
export declare function analyzeXmlExtensions(root: XmlNode, options?: XmlExtensionPolicyOptions): XmlExtensionReport;
export declare function assertLosslessXml(root: XmlNode, options?: XmlExtensionPolicyOptions): void;
