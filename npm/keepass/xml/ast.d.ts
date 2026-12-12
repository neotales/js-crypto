export interface XmlAttribute {
    name: string;
    value: string;
}
export declare class XmlNode {
    readonly name: string;
    readonly attributes: Map<string, string>;
    readonly children: XmlNode[];
    text: string;
    parent: XmlNode | undefined;
    constructor(name: string);
    attribute(name: string): string | undefined;
    child(name: string): XmlNode | undefined;
    childrenNamed(name: string): XmlNode[];
}
export interface XmlDocument {
    root: XmlNode;
    declaration?: string;
}
