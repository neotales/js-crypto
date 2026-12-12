export class XmlNode {
    name;
    attributes = new Map();
    children = [];
    text = "";
    parent;
    constructor(name) {
        if (!/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(name)) {
            throw new Error("invalid XML element name");
        }
        this.name = name;
    }
    attribute(name) {
        return this.attributes.get(name);
    }
    child(name) {
        return this.children.find((child) => child.name === name);
    }
    childrenNamed(name) {
        return this.children.filter((child) => child.name === name);
    }
}
