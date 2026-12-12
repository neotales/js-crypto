export interface XmlAttribute {
  name: string;
  value: string;
}

export class XmlNode {
  public readonly name: string;
  public readonly attributes: Map<string, string> = new Map();
  public readonly children: XmlNode[] = [];
  public text = "";
  public parent: XmlNode | undefined;

  public constructor(name: string) {
    if (!/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(name)) {
      throw new Error("invalid XML element name");
    }
    this.name = name;
  }

  public attribute(name: string): string | undefined {
    return this.attributes.get(name);
  }

  public child(name: string): XmlNode | undefined {
    return this.children.find((child) => child.name === name);
  }

  public childrenNamed(name: string): XmlNode[] {
    return this.children.filter((child) => child.name === name);
  }
}

export interface XmlDocument {
  root: XmlNode;
  declaration?: string;
}
