import {
  decryptDotNetAes256CbcHmac,
  decryptDotNetAesGcm,
  DotNetEnvelopeError,
} from "./dotnet_envelope.ts";

// Frozen outputs produced by the corresponding Neotales .NET implementation; inputs are synthetic.
const vectors = {
  "password": "7075626C69632073796E7468657469632070C3A4737320F09F9490",
  "plaintext": "000102030405060708090A0B0C0D0E0F10",
  "metadata": "00017F80FF",
  "frozen": {
    "gcm":
      "01002000200004000C00100060EA000068291C1231F68AFA84C8CC9DF201702D05FD9FADA1D08E2A7F71BA98C0CC313CEC7EAA855A7FA5EB2BD0CCCF259C1C91C0EB923687F4A6A3F499806CA8457097E27A6259DB780AAD3403105D13",
    "cbc":
      "0100080020000400040060EA000005000000EE2A6B104B851D6FB47C60D8295FDF60A97571966F8E05AD00017F80FF073E59567A36E3CFE33DA7E8389CAA30D2BCA0A819F5E16306F71291AD3F4F7FE9D8FB2149AF4E2B05CFEAA3C1A2D3BA6C0EDB6D42D10DFF0E1527182DAEB97E",
  },
  "boundaries": [
    {
      "length": 0,
      "plaintext": "",
      "gcm":
        "01002000200004000C00100060EA0000905FE22464AFF1E9D162014A3B66F7439CC482C56D741CEAE02C6CECE703EBF60DA51ED42E8EBA1FF647D35070E6EC4DA11444E1CAA741A5D99BEFF2",
      "cbc":
        "0100080020000400040060EA000000000000631EFAFAD85ED923AFDB8E2FCC2493E793DBAF5409B09002092D4ED9C4A6F696DE3A21FBECF2BEE7D922D7889CA02FF3CC02FB8B2454EFFECD17E855D50EA3C03F24E2DD7ED3AD25",
    },
    {
      "length": 16,
      "plaintext": "000102030405060708090A0B0C0D0E0F",
      "gcm":
        "01002000200004000C00100060EA0000DE0882EF0B722DB6812480147A63ADF267CF36EEA9CD5765C5ED77D37F8C002BB0AB0CD8AE1C548E6088ABBFC1E7478C0C740B43C86192AFF8D5DBBC0AC3A5FD6E09EE16D5373AF9BDBEE1D2",
      "cbc":
        "0100080020000400040060EA0000000000004DAADC80A07A88821F5DCF0382CD586AF3190419AB30A3C3EFF3A8A19142F6B1E39E8AEDB79707081A69AEEA7486436F04CD70894C74D704791A9927F4ED4DB44D8B55531849EE2FFA5A0C17407D6EAF83F349614805BF6A",
    },
    {
      "length": 32,
      "plaintext":
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
      "gcm":
        "01002000200004000C00100060EA000026FDD22F9F5DAD16ECE59DA9CE789009F043600D69336CA19A968F6699DA3F18D6379FA1FA59AEE7A87839AC5BA120E0F70F30B4630CE20394D803BCE300692C73C5224359DC958BA4C6A2BF1AD8C4CAF46F05A013E4B29F9E29FD81",
      "cbc":
        "0100080020000400040060EA0000000000005253DC1B30CE980B02C8DDF6FDE18016CF47E6F7BFB608BD8B375A4C8444B3F061A8D1847EBFA498277EED7F8FC36DEA31B2EF25955526A4C19DBEDB237BCF2B7DB61CD18CB4D05A58F54F09E7925FA7DFB791CFDA223869525C5F833F772D034E66B1FD9314670C",
    },
  ],
} as const;
const bytes = (hex: string): Uint8Array =>
  Uint8Array.from(
    hex.match(/.{2}/g) ?? [],
    (pair) => Number.parseInt(pair, 16),
  );
const hex = (data: Uint8Array): string =>
  Array.from(data, (byte) => byte.toString(16).padStart(2, "0")).join("")
    .toUpperCase();
const password = bytes(vectors.password);
function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}
async function rejects(operation: () => Promise<unknown>): Promise<void> {
  try {
    await operation();
  } catch (error) {
    assert(
      error instanceof DotNetEnvelopeError,
      "failure must be generic DotNetEnvelopeError",
    );
    return;
  }
  throw new Error("expected envelope rejection");
}

Deno.test("dn-lib frozen GCM and CBC vectors decrypt", async () => {
  const expected = vectors.plaintext;
  assert(
    hex(await decryptDotNetAesGcm(password, bytes(vectors.frozen.gcm))) ===
      expected,
    "frozen GCM plaintext mismatch",
  );
  const cbc = await decryptDotNetAes256CbcHmac(
    password,
    bytes(vectors.frozen.cbc),
  );
  assert(hex(cbc.plaintext) === expected, "frozen CBC plaintext mismatch");
  assert(
    hex(cbc.metadata) === vectors.metadata,
    "frozen CBC metadata mismatch",
  );
});

Deno.test("default .NET GCM and CBC vectors cover 0/16/32-byte plaintexts", async () => {
  for (const vector of vectors.boundaries) {
    assert(
      hex(await decryptDotNetAesGcm(password, bytes(vector.gcm))) ===
        vector.plaintext,
      "GCM boundary " + vector.length + " mismatch",
    );
    const result = await decryptDotNetAes256CbcHmac(
      password,
      bytes(vector.cbc),
    );
    assert(
      hex(result.plaintext) === vector.plaintext,
      "CBC boundary " + vector.length + " mismatch",
    );
    assert(result.metadata.length === 0, "default CBC metadata must be empty");
  }
});

Deno.test(".NET frozen and boundary envelopes reject wrong passwords and tampering", async () => {
  const wrong = new TextEncoder().encode("wrong synthetic password");
  const all = [
    { gcm: vectors.frozen.gcm, cbc: vectors.frozen.cbc },
    ...vectors.boundaries,
  ];
  for (const item of all) {
    const gcm = bytes(item.gcm), cbc = bytes(item.cbc);
    await rejects(() => decryptDotNetAesGcm(wrong, gcm));
    await rejects(() => decryptDotNetAes256CbcHmac(wrong, cbc));
    const changedGcm = gcm.slice();
    changedGcm[changedGcm.length - 1] ^= 1;
    const changedCbc = cbc.slice();
    changedCbc[changedCbc.length - 1] ^= 1;
    await rejects(() => decryptDotNetAesGcm(password, changedGcm));
    await rejects(() => decryptDotNetAes256CbcHmac(password, changedCbc));
  }
});
