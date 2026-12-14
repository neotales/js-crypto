import { openKdbx4, sealKdbx4 } from "./mod.ts";
import { resolveLimits } from "../limits.ts";
import { exportSemanticXml, importXml } from "../xml.ts";
import { Buffer } from "node:buffer";
import assert from "node:assert/strict";

const SEMANTIC_FIXTURE =
  `<?xml version="1.0" encoding="utf-8"?><KeePassFile><Meta><DatabaseName>Synthetic</DatabaseName></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name><Group><UUID>AQAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Work</Name><Entry><UUID>AgAAAAAAAAAAAAAAAAAAAA==</UUID><String><Key>Title</Key><Value>Example</Value></String><String><Key>UserName</Key><Value>test-user</Value></String><String><Key>Password</Key><Value>synthetic-only</Value></String></Entry></Group></Group></Root></KeePassFile>`;

function equalBytes(actual: Uint8Array, expected: Uint8Array): boolean {
  return actual.length === expected.length &&
    actual.every((value, index) => value === expected[index]);
}

Deno.test("sealKdbx4/openKdbx4: authenticated AES-CBC and AES-KDF synthetic XML roundtrip", async () => {
  const compositeKey = new Uint8Array(32).fill(0x51);
  const xml = exportSemanticXml(await importXml(SEMANTIC_FIXTURE));
  const sealed = await sealKdbx4(xml, {
    compositeKey,
    kdf: { kind: "aes-kdf", rounds: 8 },
    compression: "gzip",
    binaries: [{ data: Uint8Array.of(1, 2, 3), protected: true }],
  });
  const opened = await openKdbx4(sealed, { compositeKey });
  if (!equalBytes(opened.xml, xml)) {
    throw new Error("XML bytes changed in transport.");
  }
  const semantic = await importXml(opened.xml);
  if (semantic.root.groups[0]?.name !== "Work") {
    throw new Error("Semantic fixture did not survive transport.");
  }
  if (
    opened.binaries.length !== 1 || !opened.binaries[0].protected ||
    !equalBytes(opened.binaries[0].data, Uint8Array.of(1, 2, 3))
  ) throw new Error("Attachment record changed.");
  if (sealed.length < 100) {
    throw new Error("Sealed output is incomplete.");
  }
});

Deno.test("sealKdbx4/openKdbx4: authenticated ChaCha20 and Argon2id roundtrip", async () => {
  const compositeKey = new Uint8Array(32).fill(0x29);
  const xml = new TextEncoder().encode("<synthetic/>");
  const sealed = await sealKdbx4(xml, {
    compositeKey,
    cipher: "chacha20",
    kdf: { kind: "argon2id", memoryKiB: 32, iterations: 1, parallelism: 1 },
  });
  const opened = await openKdbx4(sealed, { compositeKey });
  if (!equalBytes(opened.xml, xml)) {
    throw new Error("XML bytes changed in transport.");
  }
});

Deno.test("openKdbx4: refuses altered authenticated ciphertext before decrypting", async () => {
  const compositeKey = new Uint8Array(32).fill(0x71);
  const sealed = await sealKdbx4(new TextEncoder().encode("<x/>"), {
    compositeKey,
    kdf: { kind: "aes-kdf", rounds: 8 },
  });
  sealed[sealed.length - 37] ^= 1;
  let rejected = false;
  try {
    await openKdbx4(sealed, { compositeKey });
  } catch {
    rejected = true;
  }
  if (!rejected) throw new Error("Altered payload was accepted.");
});

Deno.test("sealKdbx4/openKdbx4: Argon2d profile roundtrips", async () => {
  const compositeKey = new Uint8Array(32).fill(0x42);
  const xml = new TextEncoder().encode("<synthetic/>");
  const sealed = await sealKdbx4(xml, {
    compositeKey,
    cipher: "chacha20",
    kdf: { kind: "argon2d", memoryKiB: 32, iterations: 1, parallelism: 1 },
  });
  const opened = await openKdbx4(sealed, { compositeKey });
  if (!equalBytes(opened.xml, xml)) {
    throw new Error("XML bytes changed in Argon2d transport.");
  }
});

Deno.test("seal and open snapshot caller buffers before asynchronous KDF work", async () => {
  const keyBacking = Buffer.alloc(34, 0x26);
  const compositeKey = keyBacking.subarray(1, 33);
  const keyCopy = Uint8Array.from(compositeKey);
  const xmlBacking = Buffer.from("xx<stable/>yy");
  const xml = xmlBacking.subarray(2, xmlBacking.length - 2);
  const binaryBacking = Buffer.from([9, 5, 6, 7, 8]);
  const binary = binaryBacking.subarray(1, 4);
  const sealing = sealKdbx4(xml, {
    compositeKey,
    kdf: { kind: "aes-kdf", rounds: 200_000 },
    binaries: [{ data: binary, protected: false }],
  });
  assert.deepEqual(Uint8Array.from(compositeKey), keyCopy);
  assert.deepEqual(Uint8Array.from(xml), new TextEncoder().encode("<stable/>"));
  assert.deepEqual(Uint8Array.from(binary), Uint8Array.of(5, 6, 7));
  xmlBacking.fill(0);
  binaryBacking.fill(0);
  keyBacking.fill(0);
  const sealed = await sealing;
  const inputBacking = Buffer.concat([Buffer.from([1, 2]), Buffer.from(sealed), Buffer.from([3, 4])]);
  const input = inputBacking.subarray(2, inputBacking.length - 2);
  const openKeyBacking = Buffer.alloc(34, 0x26);
  const openKey = openKeyBacking.subarray(1, 33);
  const opening = openKdbx4(input, { compositeKey: openKey });
  inputBacking.fill(0);
  openKeyBacking.fill(0);
  const opened = await opening;
  if (new TextDecoder().decode(opened.xml) !== "<stable/>" ||
    !equalBytes(opened.binaries[0].data, Uint8Array.of(5, 6, 7))) {
    throw new Error("Transport read mutable caller buffers after asynchronous work.");
  }
});

Deno.test("transport observes real aborts after an active KDF and preserves caller buffers", async () => {
  const compositeKey = new Uint8Array(32).fill(0x62);
  const xml = new TextEncoder().encode("<synthetic/>");
  const keyBefore = compositeKey.slice();
  const xmlBefore = xml.slice();
  let ticks = 0;
  const interval = setInterval(() => {
    ticks++;
  }, 1);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1);
  try {
    await assert.rejects(
      sealKdbx4(xml, {
        compositeKey,
        kdf: { kind: "argon2id", memoryKiB: 8192, iterations: 2, parallelism: 1 },
        signal: controller.signal,
      }),
      { kind: "cancelled" },
    );
  } finally {
    clearTimeout(timer);
    clearInterval(interval);
  }
  assert.ok(ticks > 0);
  assert.deepEqual(compositeKey, keyBefore);
  assert.deepEqual(xml, xmlBefore);

  const sealed = await sealKdbx4(xml, {
    compositeKey,
    kdf: { kind: "argon2id", memoryKiB: 8192, iterations: 2, parallelism: 1 },
  });
  const inputBefore = sealed.slice();
  let openTicks = 0;
  const openInterval = setInterval(() => {
    openTicks++;
  }, 1);
  const openController = new AbortController();
  const openTimer = setTimeout(() => openController.abort(), 1);
  try {
    await assert.rejects(
      openKdbx4(sealed, { compositeKey, signal: openController.signal }),
      { kind: "cancelled" },
    );
  } finally {
    clearTimeout(openTimer);
    clearInterval(openInterval);
  }
  assert.ok(openTicks > 0);
  assert.deepEqual(compositeKey, keyBefore);
  assert.deepEqual(sealed, inputBefore);
});

Deno.test("open checks cancellation immediately after authenticated block output", async () => {
  const compositeKey = new Uint8Array(32).fill(0x24);
  const input = await sealKdbx4(new TextEncoder().encode("<synthetic/>"), {
    compositeKey,
    kdf: { kind: "aes-kdf", rounds: 1 },
  });
  const original = input.slice();
  let checks = 0;
  const signal = Object.defineProperty({}, "aborted", {
    get() {
      checks++;
      return checks >= 9;
    },
  }) as AbortSignal;
  await assert.rejects(openKdbx4(input, { compositeKey, signal }), {
    kind: "cancelled",
  });
  assert.equal(checks, 9);
  assert.deepEqual(input, original);
  assert.deepEqual(compositeKey, new Uint8Array(32).fill(0x24));
});

Deno.test("inner attachment field cap includes its protection flag and exposes resource_limit", async () => {
  const compositeKey = new Uint8Array(32).fill(0x37);
  const xml = new TextEncoder().encode("<synthetic/>");
  const key = { kind: "aes-kdf" as const, rounds: 1 };
  const maxAttachment = new Uint8Array(1024 * 1024 - 1);
  const accepted = await sealKdbx4(xml, {
    compositeKey,
    kdf: key,
    binaries: [{ data: maxAttachment, protected: false }],
  });
  assert.ok(accepted.length > maxAttachment.length);
  await assert.rejects(
    sealKdbx4(xml, {
      compositeKey,
      kdf: key,
      binaries: [{ data: new Uint8Array(1024 * 1024), protected: false }],
    }),
    { kind: "resource_limit" },
  );
});

Deno.test("openKdbx4 enforces resolved Argon2 limits before running the KDF", async () => {
  const compositeKey = new Uint8Array(32).fill(0x33);
  const xml = new TextEncoder().encode("<synthetic/>");
  // memoryKiB * iterations = 3072 KiB-passes.
  const sealed = await sealKdbx4(xml, {
    compositeKey,
    kdf: { kind: "argon2id", memoryKiB: 1024, iterations: 3, parallelism: 2 },
  });
  // Positive control: default limits accept the same file.
  const opened = await openKdbx4(sealed, { compositeKey });
  if (!equalBytes(opened.xml, xml)) throw new Error("Argon2 fixture did not round-trip under default limits.");
  // Total-work ceiling rejects before Argon2 runs.
  await assert.rejects(
    openKdbx4(sealed, { compositeKey, limits: resolveLimits({ maxArgon2WorkKibPasses: 1024 }) }),
    { kind: "resource_limit" },
  );
  // Memory ceiling rejects.
  await assert.rejects(
    openKdbx4(sealed, { compositeKey, limits: resolveLimits({ maxArgon2MemoryKiB: 512 }) }),
    { kind: "resource_limit" },
  );
  // Iteration ceiling rejects.
  await assert.rejects(
    openKdbx4(sealed, { compositeKey, limits: resolveLimits({ maxArgon2Iterations: 2 }) }),
    { kind: "resource_limit" },
  );
  // Lane ceiling rejects.
  await assert.rejects(
    openKdbx4(sealed, { compositeKey, limits: resolveLimits({ maxArgon2Lanes: 1 }) }),
    { kind: "resource_limit" },
  );
  // AES round ceiling from limits rejects a fast-sealed file too when lowered below its rounds.
  const aesSealed = await sealKdbx4(xml, {
    compositeKey,
    kdf: { kind: "aes-kdf", rounds: 8 },
  });
  await assert.rejects(
    openKdbx4(aesSealed, { compositeKey, limits: resolveLimits({ maxAesKdfRounds: 4 }) }),
    { kind: "resource_limit" },
  );
});
