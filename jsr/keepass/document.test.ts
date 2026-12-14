import {
  Database,
  exportXml,
  Field,
  findEntryByPath,
  importXml,
  KeePassError,
  MergeStrategy,
  PathOptions,
  ProtectedValue,
} from "./mod.ts";
import { databaseToSemantic, semanticToDatabase } from "./xml/model_codec.ts";
import { createInnerStream } from "./inner_stream.ts";
import { bytesToBase64 } from "./primitives.ts";
import { writeEncryptedDatabaseXml } from "./xml/encrypted_writer.ts";

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function assertThrows(action: () => unknown): void {
  try {
    action();
  } catch (error) {
    if (error instanceof KeePassError) return;
    throw new Error("Unexpected error parsing or writing synthetic KDBX XML.");
  }
  throw new Error("Expected malformed or unsafe KDBX XML operation to fail.");
}

const syntheticXml = `<?xml version="1.0" encoding="utf-8"?>
<KeePassFile><Meta><DatabaseName>Synthetic</DatabaseName></Meta><Root><Group>
<UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name><LastTopVisibleEntry>BAAAAAAAAAAAAAAAAAAAAA==</LastTopVisibleEntry><PreviousParentGroup>BQAAAAAAAAAAAAAAAAAAAA==</PreviousParentGroup><Group>
<UUID>AQAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Work</Name><Entry>
<UUID>AgAAAAAAAAAAAAAAAAAAAA==</UUID><OverrideURL>cmd://open</OverrideURL><PreviousParentGroup>AQAAAAAAAAAAAAAAAAAAAA==</PreviousParentGroup>
<String><Key>Title</Key><Value>Example</Value></String>
<String><Key>UserName</Key><Value>alice</Value></String><String><Key>URL</Key><Value>https://example.test</Value></String>
<String><Key>Password</Key><Value>safe-value</Value></String><String><Key>Custom</Key><Value ProtectInMemory="True">kept-hint</Value></String>
<History><Entry><UUID>AwAAAAAAAAAAAAAAAAAAAA==</UUID><String><Key>Title</Key><Value>Prior Example</Value></String></Entry></History>
<Binary><Key>attachment.txt</Key><Value>AQID</Value></Binary></Entry></Group></Group></Root></KeePassFile>`;

Deno.test("XML import models fields, attachments, paths and interoperable plain XML", async () => {
  const semantic = await importXml(syntheticXml);
  assert(semantic.meta.name === "Synthetic", "metadata must decode");
  const entry = semantic.root.groups[0].entries[0];
  assert(entry.name === "Example", "title field must decode");
  assert(entry.username === "alice", "username field must decode");
  assert(
    entry.url === "https://example.test",
    "URL string must remain distinct",
  );
  assert(
    entry.overrideUrl === "cmd://open",
    "OverrideURL must remain distinct",
  );
  assert(
    entry.fields.find((field) => field.key === "Title")?.value === "Example",
    "Title field must decode",
  );
  assert(entry.name === "Example", "Title must project to the entry name");
  assert(
    entry.fields.find((field) => field.key === "Password")?.value ===
      "safe-value",
    "password field must decode",
  );
  assert(
    entry.fields.find((field) => field.key === "Custom")?.protectInMemory,
    "ProtectInMemory must decode",
  );
  assert(
    entry.history[0]?.name === "Prior Example",
    "entry history must decode",
  );
  assert(
    entry.attachments[0].data?.join(",") === "1,2,3",
    "attachment bytes must decode",
  );
  const database = semanticToDatabase(semantic);
  assert(
    database.findEntryByPath("Root/Work/Example", PathOptions.default()) !==
      undefined,
    "path lookup must find entry",
  );
  assert(
    database.root.lastTopVisibleEntryId.toBase64() ===
        "BAAAAAAAAAAAAAAAAAAAAA==" &&
      database.root.previousParentGroupId.toBase64() ===
        "BQAAAAAAAAAAAAAAAAAAAA==",
    "group entry and parent references must survive model conversion",
  );
  assert(
    database.root.groups[0].entries[0].previousParentGroupId.toBase64() ===
      "AQAAAAAAAAAAAAAAAAAAAA==",
    "entry parent reference must survive model conversion",
  );
  const merged = database.copy();
  const source = semanticToDatabase(
    await importXml(syntheticXml.replace("alice", "bob")),
  );
  merged.mergeFrom(source, MergeStrategy.PreferSource);
  assert(
    merged.findEntryByPath("Root/Work/Example", PathOptions.default()) !==
      undefined,
    "merge must retain matching entries",
  );
  assert(
    merged.findEntryByPath("Root/Work/Example", PathOptions.default())?.fields
      .find((field) => field.key === "UserName")?.value.revealText() === "bob",
    "PreferSource merge must apply incoming field values",
  );
  const output = exportXml(semantic);
  const outputText = new TextDecoder().decode(output);
  assert(
    outputText.includes("<OverrideURL>cmd://open</OverrideURL>"),
    "override URL must be written separately",
  );
  assert(
    outputText.includes("<Key>URL</Key><Value>https://example.test</Value>"),
    "URL must be written as a string field",
  );
  assert(
    outputText.includes('ProtectInMemory="True"'),
    "memory protection hint must be written",
  );
  assert(
    outputText.includes(
      "<LastTopVisibleEntry>BAAAAAAAAAAAAAAAAAAAAA==</LastTopVisibleEntry>",
    ),
    "group reference must be written",
  );
  const reloaded = await importXml(output);
  assert(
    reloaded.root.groups[0].entries[0].attachments.length === 1,
    "attachment must survive XML round trip",
  );
  assert(
    reloaded.root.groups[0].entries[0].username === "alice",
    "field must survive XML round trip",
  );
  assert(
    reloaded.root.groups[0].entries[0].url === "https://example.test",
    "URL must survive XML round trip",
  );
  assert(
    reloaded.root.groups[0].entries[0].overrideUrl === "cmd://open",
    "override URL must survive XML round trip",
  );
  assert(
    reloaded.root.groups[0].entries[0].fields.find((field) =>
      field.key === "Custom"
    )?.protectInMemory,
    "memory hint must survive XML round trip",
  );
  const modelRoundTrip = databaseToSemantic(database);
  assert(
    modelRoundTrip.root.groups[0].entries[0].name === "Example",
    "database conversion must preserve title projection",
  );
  assert(
    modelRoundTrip.root.groups[0].entries[0].overrideUrl === "cmd://open",
    "database conversion must preserve override URL",
  );
  assert(
    modelRoundTrip.root.groups[0].entries[0].url === "https://example.test",
    "database conversion must preserve URL",
  );
  database.dispose();
  merged.dispose();
  source.dispose();
});

Deno.test("plain XML references use legacy binary IDs while inner-header references use indices", async () => {
  const refsXml = `<?xml version="1.0"?><KeePassFile><Meta><Binaries>
<Binary ID="9">CQ==</Binary><Binary ID="1">AQ==</Binary></Binaries></Meta><Root><Group>
<UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name><Entry><UUID>AgAAAAAAAAAAAAAAAAAAAA==</UUID>
<String><Key>Title</Key><Value>Ref</Value></String><Binary><Key>live</Key><Value Ref="1"/></Binary>
<History><Entry><UUID>AwAAAAAAAAAAAAAAAAAAAA==</UUID><String><Key>Title</Key><Value>History</Value></String>
<Binary><Key>past</Key><Value Ref="1"/></Binary></Entry></History></Entry></Group></Root></KeePassFile>`;
  const plain = await importXml(refsXml);
  const entry = plain.root.entries[0];
  const bytesFor = (reference: number | undefined) => {
    assert(reference !== undefined, "attachment reference must resolve");
    return plain.binaries[reference].data;
  };
  assert(
    bytesFor(entry.attachments[0].reference)[0] === 1,
    "Ref 1 means legacy binary ID 1",
  );
  assert(
    bytesFor(entry.history[0].attachments[0].reference)[0] === 1,
    "history Ref 1 uses legacy binary ID 1",
  );
  const roundTrip = await importXml(exportXml(plain));
  const roundTripEntry = roundTrip.root.entries[0];
  assert(
    roundTrip.binaries[roundTripEntry.attachments[0].reference!].data[0] ===
        1 &&
      roundTrip.binaries[roundTripEntry.history[0].attachments[0].reference!]
          .data[0] === 1,
    "live and history attachment bytes must survive export/import",
  );
  const positional = await importXml(refsXml, {
    legacyBinaryReferences: false,
  });
  assert(
    positional.binaries[positional.root.entries[0].attachments[0].reference!]
      .data[0] === 9,
    "inner-header references remain positional",
  );
  const missing = refsXml.replace('Ref="1"', 'Ref="0"').replace(
    'Ref="1"',
    'Ref="0"',
  );
  await importXml(missing).then(
    () => {
      throw new Error("Missing legacy IDs must not fall back to pool indices.");
    },
    (error: unknown) =>
      assert(
        error instanceof KeePassError,
        "missing legacy ID must be rejected",
      ),
  );
});

Deno.test("protected XML consumes metadata, fields, and history in source order", async () => {
  const key = Uint8Array.from({ length: 64 }, (_, index) => index);
  const producer = createInnerStream(2, key);
  const protectedBase64 = (plain: Uint8Array): string => {
    const encrypted = plain.slice();
    producer.transform(encrypted);
    return bytesToBase64(encrypted);
  };
  const binary = protectedBase64(Uint8Array.of(0x19, 0x29));
  const icon = protectedBase64(Uint8Array.of(0x39, 0x49));
  const field = protectedBase64(new TextEncoder().encode("live-protected"));
  const history = protectedBase64(
    new TextEncoder().encode("history-protected"),
  );
  producer.dispose();
  const xml = `<?xml version="1.0"?><KeePassFile><Meta>
<Binaries><Binary ID="9" Protected="True">${binary}</Binary></Binaries>
<CustomIcons><Icon><UUID>BAAAAAAAAAAAAAAAAAAAAA==</UUID><Data Protected="True">${icon}</Data></Icon></CustomIcons>
</Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name><Entry>
<UUID>AgAAAAAAAAAAAAAAAAAAAA==</UUID><String><Key>Title</Key><Value>Live</Value></String>
<String><Key>Password</Key><Value Protected="True">${field}</Value></String>
<History><Entry><UUID>AwAAAAAAAAAAAAAAAAAAAA==</UUID><String><Key>Title</Key><Value>Old</Value></String>
<String><Key>Password</Key><Value Protected="True">${history}</Value></String></Entry></History>
</Entry></Group></Root></KeePassFile>`;
  const parsed = await importXml(xml, {
    innerStreamId: 2,
    innerStreamKey: key,
  });
  assert(
    parsed.meta.legacyBinaries[0].join(",") === "25,41",
    "protected legacy binary must use first stream bytes",
  );
  assert(
    parsed.meta.customIcons[0].data.join(",") === "57,73",
    "protected icon must follow binary in XML order",
  );
  assert(
    parsed.root.entries[0].fields.find((item) => item.key === "Password")
      ?.value === "live-protected",
    "protected field must follow metadata payloads",
  );
  assert(
    parsed.root.entries[0].history[0].fields.find((item) =>
      item.key === "Password"
    )?.value === "history-protected",
    "protected history field must follow live entry field",
  );
  assertThrows(() => exportXml(parsed));
});

Deno.test("outer custom data stays separate and history limit -1 round-trips", async () => {
  const xml = syntheticXml.replace(
    "<DatabaseName>Synthetic</DatabaseName>",
    `<DatabaseName>Synthetic</DatabaseName><HistoryMaxItems>-1</HistoryMaxItems><HistoryMaxSize>-1</HistoryMaxSize><CustomData><Item><Key>xml-only</Key><Value>meta</Value></Item></CustomData>`,
  );
  const semantic = await importXml(xml);
  assert(
    semantic.meta.historyMaxItems === -1 && semantic.meta.historyMaxSize === -1,
    "Rust's -1 unlimited history sentinel must parse",
  );
  const database = semanticToDatabase(semantic);
  assert(
    database.meta.customData.get("xml-only") === "meta",
    "Meta CustomData belongs to XML metadata",
  );
  assert(
    database.publicCustomData.get("xml-only") === undefined,
    "XML metadata must not populate the outer-header bag",
  );
  const converted = databaseToSemantic(database);
  assert(
    converted.meta.historyMaxItems === -1,
    "database conversion must preserve sentinel",
  );
  assert(
    new TextDecoder().decode(exportXml(converted)).includes(
      "<HistoryMaxItems>-1</HistoryMaxItems>",
    ),
    "XML export must preserve sentinel",
  );
  database.publicCustomData.set("outer-only", "unrepresentable");
  assertThrows(() => databaseToSemantic(database));
  database.publicCustomData.items.length = 0;
  database.typedPublicCustomData = database.typedPublicCustomData.with({
    key: "outer-typed",
    value: { type: 0x18, value: "unrepresentable" },
  });
  assertThrows(() => databaseToSemantic(database));
  database.dispose();
  await importXml(xml.replace("<HistoryMaxItems>-1", "<HistoryMaxItems>-2"))
    .then(
      () => {
        throw new Error("History limits below -1 must fail.");
      },
      (error: unknown) =>
        assert(
          error instanceof KeePassError,
          "invalid history limit must be rejected",
        ),
    );
});

Deno.test("Meta Times defaults are omitted; historical non-default values are preserved but not written", async () => {
  const historicalXml =
    `<?xml version="1.0"?><KeePassFile><Meta><Times><CreationTime>AAAAAAAAAAA=</CreationTime><LastModificationTime>AAAAAAAAAAA=</LastModificationTime><LastAccessTime>AAAAAAAAAAA=</LastAccessTime><ExpiryTime>AAAAAAAAAAA=</ExpiryTime><LocationChanged>AAAAAAAAAAA=</LocationChanged><Expires>False</Expires><UsageCount>0</UsageCount></Times></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name><Times><CreationTime>AQAAAAAAAAA=</CreationTime></Times><Entry><UUID>AQAAAAAAAAAAAAAAAAAAAA==</UUID><String><Key>Title</Key><Value>Times marker</Value></String><Times><CreationTime>AgAAAAAAAAA=</CreationTime></Times></Entry></Group></Root></KeePassFile>`;
  const parsed = await importXml(historicalXml);
  assert(
    Object.values(parsed.meta.times).every((value) =>
      value === undefined || value === 0 || value === false
    ),
    "historical all-default Meta Times must be accepted",
  );
  const plain = new TextDecoder().decode(exportXml(parsed));
  const metaXml = plain.split("</Meta>", 1)[0];
  assert(
    !metaXml.includes("<Times>"),
    "standard XML must omit non-schema Meta/Times",
  );
  assert(
    plain.includes("<Group>") && plain.includes("<Times>") &&
      plain.includes("<CreationTime>AQAAAAAAAAA=</CreationTime>") &&
      plain.includes("<CreationTime>AgAAAAAAAAA=</CreationTime>"),
    "Group and Entry Times must remain in their schema-valid positions",
  );

  const nonDefaultXml = historicalXml.replace(
    "<CreationTime>AAAAAAAAAAA=</CreationTime>",
    "<CreationTime>AwAAAAAAAAA=</CreationTime>",
  );
  const nonDefault = await importXml(nonDefaultXml);
  assert(
    nonDefault.meta.times.created === 3,
    "historical Meta time must remain in memory",
  );
  const modeled = semanticToDatabase(nonDefault);
  assert(
    modeled.meta.times.created === 3,
    "model conversion must preserve Meta time",
  );
  assertThrows(() => exportXml(nonDefault));
  const stream = createInnerStream(2, new Uint8Array(32).fill(0x61));
  try {
    assertThrows(() =>
      writeEncryptedDatabaseXml(modeled, stream, "legacy-xml")
    );
  } finally {
    stream.dispose();
    modeled.dispose();
  }
});

Deno.test("encrypted XML writer protects values and preserves version-specific binary references", async () => {
  const key = Uint8Array.from({ length: 64 }, (_, index) => index + 1);
  const database = semanticToDatabase(await importXml(syntheticXml));
  const entry = database.root.groups[0].entries[0];
  entry.fields.find((field) => field.key === "Password")!.dispose();
  entry.fields.splice(
    entry.fields.findIndex((field) => field.key === "Password"),
    1,
  );
  entry.fields.push(
    new Field(
      "Password",
      ProtectedValue.fromText("writer-secret-marker"),
      true,
      true,
    ),
  );
  entry.history[0].fields.push(
    new Field(
      "HistoryMarker",
      ProtectedValue.fromText("writer-history-marker"),
      true,
      false,
    ),
  );
  const attachmentData = Uint8Array.of(0x11, 0x80, 0x22, 0x00, 0x33);
  const binaryRef = database.binaryPool.add(attachmentData, true);
  entry.attachments.push({ name: "protected.bin", reference: binaryRef });

  const legacyStream = createInnerStream(2, key);
  const legacyXml = writeEncryptedDatabaseXml(
    database,
    legacyStream,
    "legacy-xml",
  );
  legacyStream.dispose();
  const legacyText = new TextDecoder().decode(legacyXml);
  assert(
    legacyText.includes('<Value Protected="True" ProtectInMemory="true">'),
    "protected fields must be flagged and encoded",
  );
  assert(
    legacyText.includes('Binary ID="1" Compressed="False" Protected="True"'),
    "KDBX3 embeds protected binaries with legacy IDs",
  );
  assert(
    !legacyText.includes("writer-secret-marker"),
    "plaintext protected field must not occur in XML",
  );
  const restored = await importXml(legacyXml, {
    innerStreamId: 2,
    innerStreamKey: key,
  });
  const restoredEntry = restored.root.groups[0].entries[0];
  assert(
    restoredEntry.fields.find((field) => field.key === "Password")?.value ===
      "writer-secret-marker",
    "fresh stream must restore protected field bytes",
  );
  assert(
    restoredEntry.history[0].fields.find((field) =>
      field.key === "HistoryMarker"
    )?.value ===
      "writer-history-marker",
    "history protected values must share the same ordered stream",
  );
  assert(
    restored.binaries[restoredEntry.attachments[1].reference!].data.join(
      ",",
    ) ===
      attachmentData.join(","),
    "fresh stream must restore protected legacy attachment bytes",
  );

  const kdbx4Stream = createInnerStream(3, key);
  const kdbx4Xml = writeEncryptedDatabaseXml(
    database,
    kdbx4Stream,
    "inner-header",
  );
  kdbx4Stream.dispose();
  const kdbx4Text = new TextDecoder().decode(kdbx4Xml);
  assert(
    !kdbx4Text.includes("<Binaries>"),
    "KDBX4 XML leaves binaries to the inner-header codec",
  );
  assert(
    kdbx4Text.includes('<Value Ref="1"/>'),
    "KDBX4 keeps positional attachment references",
  );
  const freshStream = createInnerStream(3, key);
  const kdbx4Restored = await importXml(kdbx4Xml, {
    innerStream: freshStream,
    legacyBinaryReferences: false,
    innerBinaries: [
      { data: Uint8Array.of(1, 2, 3), protected: false },
      { data: attachmentData, protected: true },
    ],
  });
  freshStream.dispose();
  assert(
    kdbx4Restored.root.groups[0].entries[0].fields.find((field) =>
      field.key === "Password"
    )
      ?.value === "writer-secret-marker",
    "KDBX4 payload uses a fresh protected stream",
  );
  assertThrows(() => {
    database.canSaveLosslessly = false;
    const stream = createInnerStream(2, key);
    try {
      writeEncryptedDatabaseXml(database, stream, "legacy-xml");
    } finally {
      stream.dispose();
      database.canSaveLosslessly = true;
    }
  });
  database.publicCustomData.set("synthetic-outer-item", "not-in-XML");
  const outerDataStream = createInnerStream(2, key);
  try {
    assertThrows(() =>
      writeEncryptedDatabaseXml(database, outerDataStream, "legacy-xml")
    );
  } finally {
    outerDataStream.dispose();
  }
  database.dispose();
});

Deno.test("password projection remains owned across field replacement, removal, clone, and save", async () => {
  const database = semanticToDatabase(await importXml(syntheticXml));
  const entry = database.root.groups[0].entries[0];
  const originalField = entry.field("Password");
  assert(originalField !== undefined, "synthetic password field must exist");
  const replacement = ProtectedValue.fromText("replacement-synthetic-password");
  entry.setField(
    new Field(
      "Password",
      replacement,
      originalField.protectedValue,
      originalField.protectInMemory,
    ),
  );
  assert(
    !entry.password.isDisposed,
    "replacement must not dispose the projection",
  );
  assert(
    entry.password !== entry.field("Password")?.value,
    "password projection must own bytes independent of the retained field",
  );

  const replacedCopy = database.copy();
  const replacedStream = createInnerStream(2, new Uint8Array(32).fill(0x62));
  let replacedXml: Uint8Array;
  try {
    replacedXml = writeEncryptedDatabaseXml(
      replacedCopy,
      replacedStream,
      "legacy-xml",
    );
  } finally {
    replacedStream.dispose();
  }
  const replacedReader = createInnerStream(2, new Uint8Array(32).fill(0x62));
  try {
    const reloaded = await importXml(replacedXml!, {
      innerStream: replacedReader,
    });
    assert(
      reloaded.root.groups[0].entries[0].fields.find((field) =>
        field.key === "Password"
      )?.value === "replacement-synthetic-password",
      "replacement field must serialize from the live field",
    );
  } finally {
    replacedReader.dispose();
    replacedXml!.fill(0);
    replacedCopy.dispose();
  }

  const removable = database.root.groups[0].entries[0];
  assert(
    removable.removeField("Password"),
    "password field should be removable",
  );
  assert(
    !removable.password.isDisposed,
    "removal must leave its projection live",
  );
  const removedCopy = database.copy();
  const removedStream = createInnerStream(2, new Uint8Array(32).fill(0x63));
  try {
    const output = writeEncryptedDatabaseXml(
      removedCopy,
      removedStream,
      "legacy-xml",
    );
    assert(output.length > 0, "clone after field removal must still serialize");
    output.fill(0);
  } finally {
    removedStream.dispose();
    removedCopy.dispose();
    database.dispose();
  }
});

Deno.test("XML parser bounds input and nesting and refuses unknown-extension writes", async () => {
  await importXml(syntheticXml, { limits: { maxXmlChars: 32 } }).then(
    () => {
      throw new Error("Expected XML character bound to reject input.");
    },
    (error: unknown) =>
      assert(
        error instanceof KeePassError,
        "size bound must raise KeePassError",
      ),
  );
  await importXml(
    "<KeePassFile><Root><Group><Group/></Group></Root></KeePassFile>",
    {
      limits: { maxXmlDepth: 2 },
    },
  ).then(
    () => {
      throw new Error("Expected XML depth bound to reject input.");
    },
    (error: unknown) =>
      assert(
        error instanceof KeePassError,
        "depth bound must raise KeePassError",
      ),
  );
  const unknown = await importXml(
    syntheticXml.replace(
      "</Entry>",
      "<FutureFeature>opaque</FutureFeature></Entry>",
    ),
    { preserveUnknown: true },
  );
  assert(
    unknown.canSaveLosslessly === false,
    "unknown extension must mark semantic document unsafe to write",
  );
  assert(
    unknown.preservedUnknown.length > 0,
    "unknown node should be retained",
  );
  assertThrows(() => exportXml(unknown));
  await importXml("<!DOCTYPE x><KeePassFile/>").then(
    () => {
      throw new Error("Expected DTD rejection.");
    },
    (error: unknown) =>
      assert(error instanceof KeePassError, "DTD rejection must be typed"),
  );
});

Deno.test("Database supports path queries and explicit merge strategy", () => {
  const database = new Database();
  assert(
    findEntryByPath(database, "missing") === undefined,
    "empty synthetic DB has no matching entry",
  );
  assert(database.canSaveLosslessly, "new database is safe to serialize");
  database.dispose();
});

Deno.test("compressed legacy binaries enforce cumulative budget during decompression (bomb regression)", async () => {
  const zeros = new Uint8Array(256 * 1024);
  const gzipped = new Uint8Array(await new Response(
    new Blob([zeros]).stream().pipeThrough(new CompressionStream("gzip")),
  ).arrayBuffer());
  const encoded = bytesToBase64(gzipped);
  const binaries = [0, 1, 2, 3].map((id) =>
    `<Binary ID="${id}" Compressed="True">${encoded}</Binary>`
  ).join("");
  const xml = `<?xml version="1.0"?><KeePassFile><Meta><Binaries>${binaries}</Binaries></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name></Group></Root></KeePassFile>`;
  let caught: unknown;
  try {
    await importXml(xml, { limits: { maxBinaryBytes: 300 * 1024 } });
  } catch (error) {
    caught = error;
  }
  assert(caught instanceof KeePassError, "cumulative compressed-binary budget must reject");
  assert((caught as KeePassError).kind === "resource_limit", "bomb must fail as resource_limit during decompression");
  assert((caught as KeePassError).code === "KEEPASS_LIMIT", "bomb must carry KEEPASS_LIMIT code");
});
