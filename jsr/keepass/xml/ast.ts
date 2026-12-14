/** An XML attribute name and decoded value. */
export interface XmlAttribute {
  /** Attribute name. */
  name: string;
  /** Decoded attribute value. */
  value: string;
}

/** A mutable XML element and its parsed contents. */
export class XmlNode {
  /** Element name. */
  public readonly name: string;
  /** Attributes indexed by name. */
  public readonly attributes: Map<string, string> = new Map();
  /** Child elements in document order. */
  public readonly children: XmlNode[] = [];
  /** Decoded text directly contained in the element. */
  public text = "";
  /** Parent element, if attached to one. */
  public parent: XmlNode | undefined;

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
  public constructor(name: string) {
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
  public attribute(name: string): string | undefined {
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
  public child(name: string): XmlNode | undefined {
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
  public childrenNamed(name: string): XmlNode[] {
    return this.children.filter((child) => child.name === name);
  }
}

/** A parsed XML document. */
export interface XmlDocument {
  /** Root element. */
  root: XmlNode;
  /** XML declaration contents, when present. */
  declaration?: string;
}
