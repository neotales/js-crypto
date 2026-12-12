import assert from "node:assert/strict";
import test from "node:test";
import { inspect } from "node:util";
import {
  CustomIcon,
  KeePassUuid,
  ProtectedValue,
  VariantDictionary,
  importXml,
} from "../npm/keepass/mod.js";
import { databaseToSemantic, semanticToDatabase } from "../npm/keepass/xml/model_codec.js";

const viewOf = (bytes) =>
  Buffer.concat([Buffer.from([0xaa]), Buffer.from(bytes), Buffer.from([0xbb])])
    .subarray(1, -1);
const values = (bytes) => Array.from(bytes);

test("KeePass UUID and protected values copy Node Buffer views at ownership boundaries", () => {
  const uuidInput = viewOf(Array.from({ length: 16 }, (_, index) => index + 1));
  const uuid = new KeePassUuid(uuidInput);
  uuidInput.fill(0);
  assert.deepEqual(values(uuid.bytes), Array.from({ length: 16 }, (_, i) => i + 1));

  const input = viewOf([0x31, 0x42, 0x53]);
  const protectedValue = ProtectedValue.fromBytes(input);
  input.fill(0);
  assert.deepEqual(values(protectedValue.revealBytes()), [0x31, 0x42, 0x53]);

  const clone = protectedValue.clone();
  const firstReveal = protectedValue.revealBytes();
  const secondReveal = protectedValue.revealBytes();
  firstReveal.fill(0);
  assert.deepEqual(values(secondReveal), [0x31, 0x42, 0x53]);
  assert.deepEqual(values(clone.revealBytes()), [0x31, 0x42, 0x53]);

  protectedValue.dispose();
  assert.deepEqual(values(secondReveal), [0x31, 0x42, 0x53]);
  assert.deepEqual(values(clone.revealBytes()), [0x31, 0x42, 0x53]);
  assert.doesNotMatch(JSON.stringify(clone), /49|66|83/);
  assert.doesNotMatch(JSON.stringify({ value: clone }), /encrypted|nonce|key/);
  assert.doesNotMatch(inspect(clone), /encrypted|nonce|key|49,66,83/);
  clone.dispose();
});

test("custom icons, legacy XML binaries, and variant dictionary bytes are independent copies", async () => {
  const iconInput = viewOf([0x11, 0x22]);
  const icon = new CustomIcon(new KeePassUuid(new Uint8Array(16)), iconInput);
  iconInput.fill(0);
  assert.deepEqual(values(icon.data), [0x11, 0x22]);
  const iconClone = icon.clone();
  iconClone.data.fill(0);
  assert.deepEqual(values(icon.data), [0x11, 0x22]);

  const dictionaryInput = viewOf([0x71, 0x82]);
  const dictionary = new VariantDictionary([{
    key: "opaque",
    value: { type: 0x42, value: dictionaryInput },
  }]);
  dictionaryInput.fill(0);
  const returned = dictionary.get("opaque").value;
  assert.deepEqual(values(returned), [0x71, 0x82]);
  returned.fill(0);
  assert.deepEqual(
    values(dictionary.get("opaque").value),
    [0x71, 0x82],
  );

  const semantic = await importXml(
    `<KeePassFile><Meta><Binaries><Binary ID="1">ESI=</Binary></Binaries><CustomIcons><Icon><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Data>MzQ=</Data></Icon></CustomIcons></Meta><Root><Group><UUID>AQAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name></Group></Root></KeePassFile>`,
  );
  const database = semanticToDatabase(semantic);
  semantic.meta.customIcons[0].data.fill(0);
  semantic.meta.legacyBinaries[0].fill(0);
  assert.deepEqual(values(database.meta.customIcons[0].data), [0x33, 0x34]);
  assert.deepEqual(values(database.meta.legacyBinaries[0]), [0x11, 0x22]);

  const converted = databaseToSemantic(database);
  converted.meta.customIcons[0].data.fill(0);
  converted.meta.legacyBinaries[0].fill(0);
  assert.deepEqual(values(database.meta.customIcons[0].data), [0x33, 0x34]);
  assert.deepEqual(values(database.meta.legacyBinaries[0]), [0x11, 0x22]);
  database.dispose();
});
