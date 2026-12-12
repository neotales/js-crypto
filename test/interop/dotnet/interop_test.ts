import {
  decryptDotNetAes256CbcHmac,
  decryptDotNetAesGcm,
  encryptDotNetAes256CbcHmac,
  encryptDotNetAesGcm,
  DotNetEnvelopeError,
} from "../../../npm/crypto/dotnet_envelope.js";

const password = new TextEncoder().encode("public synthetic päss 🔐");
const metadata = Uint8Array.of(0, 1, 127, 128, 255);
const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
const bytes = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
const reject = async (fn: () => Promise<unknown>) => {
  try { await fn(); } catch (e) {
    if (e instanceof DotNetEnvelopeError) return;
    throw e;
  }
  throw new Error("expected generic envelope rejection");
};

Deno.test("JS writes .NET-readable GCM/CBC cases and reads independent .NET output", async () => {
  const cases = [];
  for (const length of [0, 1, 15, 16, 17, 31, 32, 33]) {
    const plain = Uint8Array.from({ length }, (_, i) => i);
    const gcm = await encryptDotNetAesGcm(password, plain);
    const cbc = await encryptDotNetAes256CbcHmac(password, plain, metadata);
    cases.push({ length, plaintext: hex(plain), gcm: hex(gcm), cbc: hex(cbc) });
    const openedGcm = await decryptDotNetAesGcm(password, gcm);
    const openedCbc = await decryptDotNetAes256CbcHmac(password, cbc);
    if (hex(openedGcm!) !== hex(plain) || hex(openedCbc!.plaintext) !== hex(plain) ||
      hex(openedCbc!.metadata) !== hex(metadata)) throw new Error(`JS self round-trip failed at ${length}`);
  }
  await Deno.writeTextFile("interop-js.json", JSON.stringify({ cases }));
  const dotnet = JSON.parse(await Deno.readTextFile("interop-dotnet.json")) as { cases: { length: number; plaintext: string; gcm: string; cbc: string }[] };
  for (const item of dotnet.cases) {
    if (hex((await decryptDotNetAesGcm(password, bytes(item.gcm)))!) !== item.plaintext) throw new Error(`.NET GCM mismatch at ${item.length}`);
    const opened = (await decryptDotNetAes256CbcHmac(password, bytes(item.cbc)))!;
    if (hex(opened.plaintext) !== item.plaintext || hex(opened.metadata) !== hex(metadata)) throw new Error(`.NET CBC mismatch at ${item.length}`);
  }
  for (const item of dotnet.cases.slice(0, 2)) {
    await reject(() => decryptDotNetAesGcm(new TextEncoder().encode("wrong synthetic password"), bytes(item.gcm)));
    await reject(() => decryptDotNetAes256CbcHmac(password, bytes(item.cbc.slice(0, -2) + "00")));
  }
});
