import {
  certificateChainFromRfc6187Wire,
  certificateChainToRfc6187Wire,
  certificateFromAuthorizedKey,
  certificateFromLegacySshWire,
  certificateToAuthorizedKey,
  certificateToLegacySshWire,
} from "./ssh_wire.ts";
import { certificateToDer } from "./mod.ts";

function equal<T>(actual: T, expected: T): void {
  if (actual !== expected) throw new Error(`Expected ${String(expected)}, got ${String(actual)}`);
}

function bytesEqual(actual: Uint8Array, expected: Uint8Array): void {
  if (actual.length !== expected.length || actual.some((byte, index) => byte !== expected[index])) {
    throw new Error("Byte arrays differ");
  }
}

function throws(action: () => unknown): void {
  try {
    action();
  } catch {
    return;
  }
  throw new Error("Expected action to throw");
}

const pem = `-----BEGIN CERTIFICATE-----
MIIDKDCCAhCgAwIBAgIUeQ3ERu3J15e1+Ufg4bvdBkXvmJwwDQYJKoZIhvcNAQEL
BQAwNDEaMBgGA1UEAwwRc3ludGhldGljLmV4YW1wbGUxFjAUBgNVBAoMDU5lb3Rh
bGVzIFRlc3QwHhcNMjYxMjEyMDcwMTUyWhcNMjYxMjE0MDcwMTUyWjA0MRowGAYD
VQQDDBFzeW50aGV0aWMuZXhhbXBsZTEWMBQGA1UECgwNTmVvdGFsZXMgVGVzdDCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKaE7ODCYFLbGgTdl7vYd6Jm
v00ajws71Yxjii4j3T5dCjaKWlOYQfa0cyOhxlhOEbeSJyGBaMUeYTtYSxsaL4sQ
4TnaJbVA3CDVxo7c+zPVohoCCsLXYzSB5waKgwTiUByH72seNZNrIBQxl6H6JcGg
P/jKPMURx+vs/MlMWmXSlvQufgFZ/omPKbtue5S7c4oxWDcmJGzl+IGIrrS9mBTN
Z1Zf0D/2a8pGZff1CrG4zSctVvVx9ZAVUZZlcoDl2ZYWDXi8UOtzzPfchb9UhD6g
ZjfZZ4A+MMzF+I39Cq8ex4U47hRmqcsUAtudNzXGF6+VwKG8UpipBT47CEGKRhEC
AwEAAaMyMDAwHQYDVR0OBBYEFJcR1/hFuaX+ZC3gqG2aKq+L+FE/MA8GA1UdEwEB
/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAAZgynCu3+sIZTG5LVMZKrEotCb8
RBPaddeTeHmkCJMepPbQLaUaYK2LlGk3aPCKf35ajzuyO5y2iCPRH6CUs/LqWY8F
RhFriX4Y2RSWXoe7dYqCwbxJRYz7sADoEBG8dbeLo2t46/gTy0sHUDjpLoLja2U2
f7Y4v7G09QfiZp3jXHjGLU4YQav97eOPVPgEqLPzZh30sdH0ldtZpJqVyyRxeF6t
zZBpe0iukDCShbZWFCsgVBDt8S81I5bFKguaMpaz5IIgumX8xXOHx/T/hqbLx4Zp
ITOA7jVBeLT7EbAW3eOALsXrf7RnZsaEpEYDBlgeB7M7Ot3Ch2KlItYQekU=
-----END CERTIFICATE-----`;
const certificate = certificateToDer(pem);
const rsaType = new TextEncoder().encode("x509v3-ssh-rsa");

function sshString(bytes: Uint8Array): Uint8Array {
  const prefix = new Uint8Array(4);
  new DataView(prefix.buffer).setUint32(0, bytes.length);
  return Uint8Array.from([...prefix, ...bytes]);
}

function hex(input: Uint8Array): string {
  return Array.from(input, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

Deno.test("legacy conversion matches the pinned two-string Rust framing exactly", () => {
  const wire = certificateToLegacySshWire(certificate);
  bytesEqual(wire.slice(0, 4 + rsaType.length), sshString(rsaType));
  bytesEqual(wire.slice(4 + rsaType.length, 8 + rsaType.length), new Uint8Array([
    certificate.length >>> 24, certificate.length >>> 16 & 255,
    certificate.length >>> 8 & 255, certificate.length & 255,
  ]));
  bytesEqual(certificateFromLegacySshWire(wire), certificate);
  if (!/^x509v3-ssh-rsa [A-Za-z0-9+/]+=*$/.test(certificateToAuthorizedKey(certificate))) {
    throw new Error("Authorized-key text has unexpected shape");
  }
  bytesEqual(certificateFromAuthorizedKey(certificateToAuthorizedKey(certificate)), certificate);
  throws(() => certificateFromLegacySshWire(Uint8Array.from([...wire, 0])));
});

Deno.test("RFC 6187 chain and OCSP representation has the distinct standard field order", () => {
  const response = Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x00);
  const wire = certificateChainToRfc6187Wire({
    keyType: "x509v3-ssh-rsa",
    certificates: [certificate],
    ocspResponses: [response],
  });
  const expected = Uint8Array.from([
    ...sshString(rsaType), 0, 0, 0, 1,
    ...sshString(certificate), 0, 0, 0, 1, ...sshString(response),
  ]);
  bytesEqual(wire, expected);
  const parsed = certificateChainFromRfc6187Wire(wire);
  equal(parsed.keyType, "x509v3-ssh-rsa");
  bytesEqual(parsed.certificates[0], certificate);
  bytesEqual(parsed.ocspResponses[0], response);
  if (hex(wire) === hex(certificateToLegacySshWire(certificate))) {
    throw new Error("RFC 6187 and legacy wire framing must differ");
  }
  throws(() => certificateChainFromRfc6187Wire(certificateToLegacySshWire(certificate)));
});

Deno.test("RFC 6187 rejects invalid collection counts, truncation, and trailing bytes", () => {
  const wire = certificateChainToRfc6187Wire({
    keyType: "x509v3-ssh-rsa",
    certificates: [certificate],
    ocspResponses: [],
  });
  throws(() => certificateChainFromRfc6187Wire(Uint8Array.from([...wire, 0])));
  throws(() => certificateChainToRfc6187Wire({
    keyType: "x509v3-ssh-rsa",
    certificates: [certificate],
    ocspResponses: [new Uint8Array([1]), new Uint8Array([2])],
  }));
  if (hex(wire) === hex(certificateToLegacySshWire(certificate))) {
    throw new Error("RFC 6187 and legacy wire framing must differ");
  }
});
