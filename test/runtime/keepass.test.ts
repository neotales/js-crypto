import { decodeOtpSecret, encodeOtpSecret, formatOtpUri, hotp, parseOtpUri, verifyHotp, verifyTotp } from "@neotales/keepass";
import { assert, equalBytes } from "./assert.ts";

export async function run(): Promise<number> {
  const secret = Uint8Array.from("12345678901234567890", (c) => c.charCodeAt(0));
  const encoded = encodeOtpSecret(secret);
  equalBytes(decodeOtpSecret(encoded), secret, "OTP secret base32 round trip");
  const otp = { type: "hotp" as const, secret: encoded, algorithm: "SHA1" as const, digits: 6, counter: 0n, issuer: "Example", label: "alice" };
  const uri = formatOtpUri(otp);
  const parsed = parseOtpUri(uri);
  assert(parsed.type === "hotp" && parsed.issuer === "Example" && parsed.label === "alice", "OTP URI retains profile metadata");
  assert(hotp(secret, 0n) === "755224", "RFC 4226 HOTP counter zero vector");
  assert(hotp(secret, 1n) === "287082", "RFC 4226 HOTP counter one vector");
  assert(verifyHotp("287082", secret, 1n), "verifyHotp accepts RFC 4226 vector");
  assert(!verifyHotp("000000", secret, 1n), "verifyHotp rejects wrong code");
  assert(verifyTotp("287082", secret, 59_000), "verifyTotp accepts RFC 6238 vector at 59s");
  return 7;
}
