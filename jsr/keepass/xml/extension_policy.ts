import { malformed, unsupported } from "../errors.ts";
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

const children: Record<string, readonly string[]> = {
  KeePassFile: ["Meta", "Root"],
  Meta: [
    "Generator",
    "Times",
    "HeaderHash",
    "SettingsChanged",
    "DatabaseName",
    "DatabaseNameChanged",
    "DatabaseDescription",
    "DatabaseDescriptionChanged",
    "DefaultUserName",
    "DefaultUserNameChanged",
    "MaintenanceHistoryDays",
    "Color",
    "MasterKeyChanged",
    "MasterKeyChangeRec",
    "MasterKeyChangeForce",
    "MasterKeyChangeForceOnce",
    "MemoryProtection",
    "CustomIcons",
    "RecycleBinEnabled",
    "RecycleBinUUID",
    "RecycleBinChanged",
    "EntryTemplatesGroup",
    "EntryTemplatesGroupChanged",
    "LastSelectedGroup",
    "LastTopVisibleGroup",
    "HistoryMaxItems",
    "HistoryMaxSize",
    "Binaries",
    "CustomData",
  ],
  MemoryProtection: [
    "ProtectTitle",
    "ProtectUserName",
    "ProtectPassword",
    "ProtectURL",
    "ProtectNotes",
  ],
  CustomIcons: ["Icon"],
  Icon: ["UUID", "Data", "Name", "LastModificationTime"],
  Binaries: ["Binary"],
  CustomData: ["Item"],
  Item: ["Key", "Value", "LastModificationTime"],
  Root: ["Group", "DeletedObjects"],
  DeletedObjects: ["DeletedObject"],
  DeletedObject: ["UUID", "DeletionTime"],
  Group: [
    "UUID",
    "Name",
    "Notes",
    "IconID",
    "CustomIconUUID",
    "IsExpanded",
    "DefaultAutoTypeSequence",
    "EnableAutoType",
    "EnableSearching",
    "LastTopVisibleEntry",
    "PreviousParentGroup",
    "Times",
    "CustomData",
    "Tags",
    "Entry",
    "Group",
  ],
  Entry: [
    "UUID",
    "Name",
    "OverrideURL",
    "IconID",
    "CustomIconUUID",
    "ForegroundColor",
    "BackgroundColor",
    "QualityCheck",
    "PreviousParentGroup",
    "Tags",
    "Times",
    "String",
    "Binary",
    "AutoType",
    "CustomData",
    "History",
  ],
  Times: [
    "CreationTime",
    "LastModificationTime",
    "LastAccessTime",
    "ExpiryTime",
    "Expires",
    "UsageCount",
    "LocationChanged",
  ],
  String: ["Key", "Value"],
  Binary: ["Key", "Value"],
  AutoType: [
    "Enabled",
    "Obfuscated",
    "DataTransferObfuscation",
    "DefaultSequence",
    "Association",
  ],
  Association: ["Window", "Keystrokes", "KeystrokeSequence"],
  History: ["Entry"],
};

const attributes: Record<string, readonly string[]> = {
  "Icon>Data": ["Protected"],
  "Binaries>Binary": ["ID", "Compressed", "Protected"],
  "String>Value": ["Protected", "ProtectInMemory"],
  "Binary>Value": ["Ref", "Protected"],
};

const repeatable = new Set([
  "Group>Entry",
  "Group>Group",
  "Entry>String",
  "Entry>Binary",
  "History>Entry",
  "CustomData>Item",
  "CustomIcons>Icon",
  "Binaries>Binary",
  "DeletedObjects>DeletedObject",
  "AutoType>Association",
]);

export function analyzeXmlExtensions(
  root: XmlNode,
  options: XmlExtensionPolicyOptions = {},
): XmlExtensionReport {
  if (root.name !== "KeePassFile") {
    throw malformed("KDBX XML root must be KeePassFile");
  }
  const report: XmlExtensionReport = {
    losslessSaveBlocked: false,
    preservedUnknown: [],
    unknownNodes: [],
    duplicateNonRepeatableNodes: [],
  };
  visit(root, undefined, report, options.preserveUnknown === true);
  return report;
}

export function assertLosslessXml(
  root: XmlNode,
  options: XmlExtensionPolicyOptions = {},
): void {
  const report = analyzeXmlExtensions(root, options);
  if (report.losslessSaveBlocked) {
    throw unsupported("XML document cannot be saved losslessly");
  }
}

function visit(
  node: XmlNode,
  parent: string | undefined,
  report: XmlExtensionReport,
  preserve: boolean,
): void {
  const allowedChildren = children[node.name] ?? [];
  const seen = new Set<string>();
  for (const child of node.children) {
    if (!allowedChildren.includes(child.name)) {
      report.unknownNodes.push(child);
      report.losslessSaveBlocked = true;
      if (hasProtectedPayload(child)) {
        throw unsupported("protected KDBX XML extension data is unsupported");
      }
      if (preserve) {
        report.preservedUnknown.push(child);
      }
    } else {
      const key = `${node.name}>${child.name}`;
      if (!repeatable.has(key) && seen.has(child.name)) {
        report.duplicateNonRepeatableNodes.push(child);
        report.losslessSaveBlocked = true;
      }
      seen.add(child.name);
    }
    visit(child, node.name, report, preserve);
  }
  const key = parent === undefined ? undefined : `${parent}>${node.name}`;
  const allowedAttributes = key === undefined ? [] : attributes[key] ?? [];
  for (const [name, value] of node.attributes) {
    if (!allowedAttributes.includes(name)) {
      report.losslessSaveBlocked = true;
      if (name === "Protected" && truthy(value)) {
        throw unsupported("protected KDBX XML extension data is unsupported");
      }
    }
  }
}

function hasProtectedPayload(node: XmlNode): boolean {
  for (const [name, value] of node.attributes) {
    if (name === "Protected" && truthy(value)) {
      return true;
    }
  }
  return node.children.some((child) => hasProtectedPayload(child));
}

function truthy(value: string): boolean {
  return value === "True" || value === "true" || value === "1";
}
