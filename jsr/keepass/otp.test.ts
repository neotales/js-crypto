import {
  decodeOtpSecret,
  encodeOtpSecret,
  formatOtpUri,
  hotp,
  verifyHotp,
  verifyTotp,
  OtpError,
  parseOtpUri,
  totp,
} from "./otp.ts";

Deno.test("HOTP matches RFC 4226 Appendix D vectors", async () => {
  const secret = new TextEncoder().encode("12345678901234567890");
  const expected = [
    "755224",
    "287082",
    "359152",
    "969429",
    "338314",
    "254676",
    "287922",
    "162583",
    "399871",
    "520489",
  ];
  for (let counter = 0; counter < expected.length; counter++) {
    assertEquals(await hotp(secret, BigInt(counter)), expected[counter]);
  }
});

Deno.test("HOTP uses pure-JS HMAC with no Vael/process/WebCrypto probing (regression: capability-denial bypass removed)", () => {
  const target = globalThis as unknown as { Vael?: unknown; process?: unknown };
  const previousVael = target.Vael;
  const previousProcess = target.process;
  try {
    target.Vael = {
      getBuiltInModule() {
        throw new Error("capability denied");
      },
    };
    target.process = {
      getBuiltinModule() {
        throw new Error("capability denied");
      },
    };
    assertEquals(hotp(new TextEncoder().encode("12345678901234567890"), 0n), "755224");
    assertEquals(verifyHotp("755224", new TextEncoder().encode("12345678901234567890"), 0n), true);
    assertEquals(verifyTotp("287082", new TextEncoder().encode("12345678901234567890"), 59_000), true);
  } finally {
    if (previousVael === undefined) delete target.Vael;
    else target.Vael = previousVael;
    if (previousProcess === undefined) delete target.process;
    else target.process = previousProcess;
  }
});

Deno.test("TOTP matches RFC 6238 Appendix B SHA-1, SHA-256, and SHA-512 vectors", async () => {
  const vectors = [
    { time: 59, sha1: "94287082", sha256: "46119246", sha512: "90693936" },
    {
      time: 1_111_111_109,
      sha1: "07081804",
      sha256: "68084774",
      sha512: "25091201",
    },
    {
      time: 1_111_111_111,
      sha1: "14050471",
      sha256: "67062674",
      sha512: "99943326",
    },
    {
      time: 1_234_567_890,
      sha1: "89005924",
      sha256: "91819424",
      sha512: "93441116",
    },
    {
      time: 2_000_000_000,
      sha1: "69279037",
      sha256: "90698825",
      sha512: "38618901",
    },
    {
      time: 20_000_000_000,
      sha1: "65353130",
      sha256: "77737706",
      sha512: "47863826",
    },
  ];
  const sha1 = new TextEncoder().encode("12345678901234567890");
  const sha256 = new TextEncoder().encode("12345678901234567890123456789012");
  const sha512 = new TextEncoder().encode(
    "1234567890123456789012345678901234567890123456789012345678901234",
  );
  for (const vector of vectors) {
    const timeMs = vector.time * 1000;
    assertEquals(await totp(sha1, timeMs, { digits: 8 }), vector.sha1);
    assertEquals(
      await totp(sha256, timeMs, { digits: 8, algorithm: "SHA256" }),
      vector.sha256,
    );
    assertEquals(
      await totp(sha512, timeMs, { digits: 8, algorithm: "SHA512" }),
      vector.sha512,
    );
  }
});

Deno.test("Base32 encoding and otpauth URI round-trip validated fields", () => {
  const secret = new TextEncoder().encode("1234567890");
  assertEquals(encodeOtpSecret(secret), "GEZDGNBVGY3TQOJQ");
  assertBytes(decodeOtpSecret("gezdgnbvgy3tqojq"), secret);
  const uri = formatOtpUri({
    type: "totp",
    secret: "GEZDGNBVGY3TQOJQ",
    label: "alice@example.test",
    issuer: "Example",
    algorithm: "SHA256",
    digits: 8,
    period: 45,
    image: "https://example.test/icon.png",
  });
  const parsed = parseOtpUri(uri);
  assertEquals(parsed.type, "totp");
  assertEquals(parsed.secret, "GEZDGNBVGY3TQOJQ");
  assertEquals(parsed.label, "alice@example.test");
  assertEquals(parsed.issuer, "Example");
  assertEquals(parsed.algorithm, "SHA256");
  assertEquals(parsed.digits, 8);
  assertEquals(parsed.period, 45);
  assertEquals(parsed.image, "https://example.test/icon.png");
});

Deno.test("otpauth labels preserve colons in issuer and account asymmetrically", () => {
  for (
    const otp of [
      {
        type: "totp" as const,
        secret: "GEZDGNBVGY3TQOJQ",
        label: "team:alice",
      },
      {
        type: "totp" as const,
        secret: "GEZDGNBVGY3TQOJQ",
        label: "team:alice",
        issuer: "Issuer:Division",
      },
    ]
  ) {
    const uri = formatOtpUri(otp);
    const parsed = parseOtpUri(uri);
    assertEquals(parsed.label, otp.label);
    assertEquals(parsed.issuer, otp.issuer);
  }
});

Deno.test("otpauth enforces type-specific fields and exact Base32 padding", () => {
  const secret = "GEZDGNBVGY3TQOJQ";
  assertThrows(
    () =>
      formatOtpUri({
        type: "hotp",
        secret,
        label: "account",
        counter: 1n,
        period: 30,
      }),
    "INVALID_INPUT",
  );
  assertThrows(
    () =>
      parseOtpUri(
        `otpauth://hotp/account?secret=${secret}&counter=1&period=30`,
      ),
    "INVALID_URI",
  );
  assertThrows(
    () =>
      formatOtpUri({
        type: "totp",
        secret,
        label: "account",
        counter: 1n,
      }),
    "INVALID_INPUT",
  );
  assertThrows(
    () => parseOtpUri(`otpauth://totp/account?secret=${secret}&counter=1`),
    "INVALID_URI",
  );
  assertThrows(
    () => parseOtpUri(`otpauth://totp/Issuer:account:part?secret=${secret}`),
    "INVALID_URI",
  );
  assertThrows(() => decodeOtpSecret("MY="), "INVALID_INPUT");
  assertThrows(() => decodeOtpSecret("MY====="), "INVALID_INPUT");
  assertBytes(decodeOtpSecret("MY======"), Uint8Array.of(102));
  assertThrows(() => decodeOtpSecret("MFRGGZDFMZTWQ=="), "INVALID_INPUT");
  assertBytes(
    decodeOtpSecret("MFRG GZDF MZTW Q==="),
    new TextEncoder().encode("abcdefgh"),
  );
});

Deno.test("Steam URI profile remains portable TOTP metadata and encoding", async () => {
  const uri = formatOtpUri({
    type: "totp",
    secret: "GEZDGNBVGY3TQOJQ",
    label: "account",
    issuer: "Steam",
    encoder: "steam",
  });
  const parsed = parseOtpUri(uri);
  assertEquals(parsed.encoder, "steam");
  const code = await totp(decodeOtpSecret(parsed.secret), 59_000, {
    encoder: "steam",
  });
  assertEquals(code.length, 5);
  assertEquals(
    [...code].every((character) =>
      "23456789BCDFGHJKMNPQRTVWXY".includes(character)
    ),
    true,
  );
  assertThrows(
    () =>
      parseOtpUri(
        `otpauth://hotp/Steam:account?secret=${parsed.secret}&counter=1&encoder=steam`,
      ),
    "INVALID_URI",
  );
  assertEquals(
    totp(decodeOtpSecret(parsed.secret), 59_000, {
      encoder: "steam",
      digits: 5,
    }).length,
    5,
  );
  assertThrows(
    () => hotp(decodeOtpSecret(parsed.secret), 1n, { digits: 5 }),
    "INVALID_INPUT",
  );
});

Deno.test("HOTP URI requires a bounded counter; malformed values never echo input", () => {
  const parsed = parseOtpUri(
    "otpauth://hotp/Example%3Aalice?secret=GEZDGNBVGY3TQOJQ&counter=9",
  );
  assertEquals(parsed.type, "hotp");
  assertEquals(parsed.counter, 9n);
  assertThrows(
    () => parseOtpUri("otpauth://totp/a?secret=GEZDGNBVGY3TQOJQ&counter=1"),
    "INVALID_URI",
  );
  const sensitive = "do-not-echo-this-secret";
  try {
    parseOtpUri(`bad://${sensitive}`);
  } catch (error) {
    if (!(error instanceof OtpError)) throw error;
    assertEquals(error.code, "INVALID_URI");
    assertEquals(error.message.includes(sensitive), false);
    return;
  }
  throw new Error("Expected invalid URI to be rejected.");
});

function assertEquals(actual: unknown, expected: unknown): void {
  if (actual !== expected) {
    throw new Error(
      `Expected ${String(expected)}, received ${String(actual)}.`,
    );
  }
}
function assertBytes(actual: Uint8Array, expected: Uint8Array): void {
  assertEquals(Array.from(actual).join(","), Array.from(expected).join(","));
}
function assertThrows(action: () => unknown, code: OtpError["code"]): void {
  try {
    action();
  } catch (error) {
    if (error instanceof OtpError && error.code === code) return;
    throw new Error("Unexpected error type.");
  }
  throw new Error("Expected invalid input to be rejected.");
}
async function assertRejects(
  operation: Promise<unknown>,
  code: OtpError["code"],
): Promise<void> {
  try {
    await operation;
  } catch (error) {
    if (error instanceof OtpError && error.code === code) return;
    throw new Error("Unexpected error type.");
  }
  throw new Error("Expected invalid input to be rejected.");
}
