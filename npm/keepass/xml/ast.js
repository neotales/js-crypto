/** A mutable XML element and its parsed contents. */
export class XmlNode {
    /** Element name. */
    name;
    /** Attributes indexed by name. */
    attributes = new Map();
    /** Child elements in document order. */
    children = [];
    /** Decoded text directly contained in the element. */
    text = "";
    /** Parent element, if attached to one. */
    parent;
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
    constructor(name) {
        if (!/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(name)) {
            throw new Error("invalid XML element name");
        }
        this.name = name;
    }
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
    attribute(name) {
        return this.attributes.get(name);
    }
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
    child(name) {
        return this.children.find((child) => child.name === name);
    }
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
    childrenNamed(name) {
        return this.children.filter((child) => child.name === name);
    }
}
