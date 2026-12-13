import { decodePem, encodePem, validateDer } from "./pem.ts";
import { OIDS } from "./oids.ts";

function equal<T>(actual: T, expected: T): void {
  if (actual !== expected) throw new Error(`Expected ${String(expected)}, got ${String(actual)}`);
}

function bytesEqual(actual: Uint8Array, expected: Uint8Array): void {
  if (actual.length !== expected.length || actual.some((byte, index) => byte !== expected[index])) {
    throw new Error("Byte arrays differ");
  }
}

function throws(action: () => unknown, expectedName?: string): void {
  try {
    action();
  } catch (error) {
    if (expectedName && (!(error instanceof Error) || error.name !== expectedName)) {
      throw new Error("Unexpected error type");
    }
    return;
  }
  throw new Error("Expected action to throw");
}

const der = Uint8Array.from([0x30, 0x03, 0x02, 0x01, 0x01]);
const pem = "-----BEGIN PUBLIC DATA-----\n" + btoa(String.fromCharCode(...der)) + "\n-----END PUBLIC DATA-----";

Deno.test("decodePem: returns label, DER and source offsets for one block", () => {
  const block = decodePem(pem);
  equal(block.label, "PUBLIC DATA");
  bytesEqual(block.der, der);
  equal(pem.slice(block.labelStart, block.labelStart + block.label.length), block.label);
  equal(pem.slice(block.payloadStart, block.payloadEnd).trim(), "MAMCAQE=");
  const crlf = pem.replaceAll("\n", "\r\n");
  const crlfBlock = decodePem(crlf);
  equal(crlf.slice(crlfBlock.labelStart, crlfBlock.labelStart + crlfBlock.label.length), crlfBlock.label);
  equal(crlf.slice(crlfBlock.payloadStart, crlfBlock.payloadEnd), "MAMCAQE=");
});

Deno.test("encodePem: round-trips a complete public-data PEM block", () => {
  const encoded = encodePem("PUBLIC DATA", der);
  equal(encoded, pem);
  bytesEqual(decodePem(encoded).der, der);
  throws(() => encodePem("public data", der));
});

Deno.test("decodePem: rejects mismatched labels, malformed padding, and trailing blocks", () => {
  throws(() => decodePem(pem.replace("END PUBLIC DATA", "END CERTIFICATE")));
  throws(() => decodePem(pem.replace("MAMCAQE=", "MAMCAQ=")));
  throws(() => decodePem(`${pem}\n${pem}`));
  throws(() => decodePem(pem.replace("\nMAMCAQE=", " MAMCAQE=")));
  for (const payload of ["MAMCAQF=", "MAMCAQ==", "MAMCAQ=A", "MAMCAQ-_"]) {
    throws(() => decodePem(pem.replace("MAMCAQE=", payload)), "TypeError");
  }
});

Deno.test("decodePem: accepts every padding length and encodePem handles views", () => {
  for (const value of [
    Uint8Array.from([0x05, 0x00]),
    Uint8Array.from([0x02, 0x01, 0x01]),
    Uint8Array.from([0x30, 0x03, 0x02, 0x01, 0x01]),
  ]) {
    const encoded = encodePem("PUBLIC DATA", value);
    bytesEqual(decodePem(encoded).der, value);
    const wrapped = new Uint8Array(value.length + 2);
    wrapped.set(value, 1);
    bytesEqual(decodePem(encodePem("PUBLIC DATA", wrapped.subarray(1, -1))).der, value);
  }
});

Deno.test("decodePem: enforces decoded byte bound including exact boundary", () => {
  bytesEqual(decodePem(pem, { maxBytes: der.length }).der, der);
  throws(() => decodePem(pem, { maxBytes: der.length - 1 }), "RangeError");
});

Deno.test("validateDer: rejects malformed length/value framing and returns a copy", () => {
  bytesEqual(validateDer(der), der);
  for (const invalid of [
    Uint8Array.from([...der, 0]),
    Uint8Array.from([0x30, 0x81, 0x03, 0x02, 0x01, 0x01]),
    Uint8Array.from([0x02, 0x02, 0x00, 0x01]),
    Uint8Array.from([0x30, 0x03, 0x02, 0x02, 0x01]),
  ]) throws(() => validateDer(invalid));
  if (validateDer(der) === der) throw new Error("Expected independent copy");
});

Deno.test("validateDer: bounds nesting and copies Buffer-like input", () => {
  let nested = Uint8Array.from([0x05, 0x00]);
  for (let depth = 0; depth < 66; depth++) {
    const length = nested.length;
    const header = length < 128 ? [length] : length <= 0xff ? [0x81, length] : [0x82, length >> 8, length & 0xff];
    nested = Uint8Array.from([0x30, ...header, ...nested]);
  }
  let nestingRejected = false;
  try {
    validateDer(nested);
  } catch (error) {
    nestingRejected = error instanceof Error && error.message.includes("nesting");
  }
  if (!nestingRejected) throw new Error("Expected nesting limit rejection");
  const globals = globalThis as unknown as { Buffer?: { from(bytes: Uint8Array): Uint8Array } };
  if (globals.Buffer) {
    const source = globals.Buffer.from(der);
    const copy = validateDer(source);
    copy[0] = 0;
    equal(source[0], der[0]);
  }
});

Deno.test("oids: exposes stable named public-data identifiers", () => {
  equal(OIDS.ed25519, "1.3.101.112");
  equal(OIDS.subjectAlternativeName, "2.5.29.17");
  equal(OIDS.mlDsa87, "2.16.840.1.101.3.4.3.19");
  equal(OIDS.mlKem1024, "2.16.840.1.101.3.4.4.3");
  equal(OIDS.extendedKeyUsage, "2.5.29.37");
  equal(OIDS.windowsUpdate, "1.3.6.1.4.1.311.76.6.1");
});
