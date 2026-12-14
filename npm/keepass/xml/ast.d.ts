/** An XML attribute name and decoded value. */
export interface XmlAttribute {
    /** Attribute name. */
    name: string;
    /** Decoded attribute value. */
    value: string;
}
/** A mutable XML element and its parsed contents. */
export declare class XmlNode {
    /** Element name. */
    readonly name: string;
    /** Attributes indexed by name. */
    readonly attributes: Map<string, string>;
    /** Child elements in document order. */
    readonly children: XmlNode[];
    /** Decoded text directly contained in the element. */
    text: string;
    /** Parent element, if attached to one. */
    parent: XmlNode | undefined;
    /**
     * Creates an XML element.
     *
     * @param name Element name using the supported ASCII name syntax.
     * @throws {Error} If the name is invalid.
     * @example
     * ```ts
     * import type { XmlNode } from "@neotales/keepass";
     * declare const Node: new (name: string) => XmlNode;
     * const node = new Node("Group");
     * ```
     */
    constructor(name: string);
    /**
     * Looks up an attribute.
     *
     * @param name Attribute name.
     * @returns The attribute value, or undefined if absent.
     * @example
     * ```ts
     * import type { XmlNode } from "@neotales/keepass";
     * declare const node: XmlNode;
     * const value = node.attribute("id");
     * ```
     */
    attribute(name: string): string | undefined;
    /**
     * Finds the first child with a given name.
     *
     * @param name Element name.
     * @returns The first matching child, or undefined.
     * @example
     * ```ts
     * import type { XmlNode } from "@neotales/keepass";
     * declare const node: XmlNode;
     * const child = node.child("Group");
     * ```
     */
    child(name: string): XmlNode | undefined;
    /**
     * Finds all children with a given name.
     *
     * @param name Element name.
     * @returns Matching children in document order.
     * @example
     * ```ts
     * import type { XmlNode } from "@neotales/keepass";
     * declare const node: XmlNode;
     * const groups = node.childrenNamed("Group");
     * ```
     */
    childrenNamed(name: string): XmlNode[];
}
/** A parsed XML document. */
export interface XmlDocument {
    /** Root element. */
    root: XmlNode;
    /** XML declaration contents, when present. */
    declaration?: string;
}
