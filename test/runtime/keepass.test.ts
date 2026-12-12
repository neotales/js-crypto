import { decodeOtpSecret, encodeOtpSecret, formatOtpUri, hotp, parseOtpUri } from "@neotales/keepass";
import { assert, equalBytes } from "./assert.ts";

export async function run(): Promise<number> {
  const secret = new TextEncoder().encode("12345678901234567890");
  const encoded = encodeOtpSecret(secret);
  equalBytes(decodeOtpSecret(encoded), secret, "OTP secret base32 round trip");
  const otp = { type: "hotp" as const, secret: encoded, algorithm: "SHA1" as const, digits: 6, counter: 0n, issuer: "Example", label: "alice" };
  const uri = formatOtpUri(otp);
  const parsed = parseOtpUri(uri);
  assert(parsed.type === "hotp" && parsed.issuer === "Example" && parsed.label === "alice", "OTP URI retains profile metadata");
  assert(await hotp(secret, 0n) === "755224", "RFC 4226 HOTP counter zero vector");
  assert(await hotp(secret, 1n) === "287082", "RFC 4226 HOTP counter one vector");
  return 4;
}
