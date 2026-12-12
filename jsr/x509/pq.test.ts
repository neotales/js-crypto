import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { parsePqCertificate, PQ_OIDS, verifyPqCertificateSignature } from "./mod.ts";

const denoRuntime = (globalThis as typeof globalThis & { Deno?: { test: (name: string, run: () => void | Promise<void>) => void } }).Deno;
const test = denoRuntime?.test.bind(denoRuntime) ??
  (await (new Function("return import('node:test')") as () => Promise<{ test: (name: string, run: () => unknown) => void }>)()).test;

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function equalBytes(actual: Uint8Array, expected: Uint8Array, message: string): void {
  assert(actual.length === expected.length && actual.every((value, index) => value === expected[index]), message);
}

function tlv(tag: number, body: Uint8Array): Uint8Array {
  const length = body.length;
  const prefix = length < 128 ? [length] : length < 256 ? [0x81, length] : [0x82, length >>> 8, length & 0xff];
  return Uint8Array.from([tag, ...prefix, ...body]);
}

function oid(text: string): Uint8Array {
  const arcs = text.split(".").map(Number);
  const encoded: number[] = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const parts = [arc & 0x7f];
    let value = Math.floor(arc / 128);
    while (value) {
      parts.unshift((value & 0x7f) | 0x80);
      value = Math.floor(value / 128);
    }
    encoded.push(...parts);
  }
  return tlv(0x06, Uint8Array.from(encoded));
}

function seq(...items: Uint8Array[]): Uint8Array {
  return tlv(0x30, Uint8Array.from(items.flatMap((item) => [...item])));
}

function algorithm(value: string): Uint8Array {
  return seq(oid(value));
}

function tbs(signatureOid: string, keyOid: string, publicKey: Uint8Array): Uint8Array {
  const name = seq();
  const time = tlv(0x17, Uint8Array.from([0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a]));
  const validity = seq(time, time);
  const spki = seq(algorithm(keyOid), tlv(0x03, Uint8Array.from([0, ...publicKey])));
  return seq(tlv(0x02, Uint8Array.from([1])), algorithm(signatureOid), name, validity, name, spki);
}

function certificate(encodedTbs: Uint8Array, signatureOid: string, signature: Uint8Array): Uint8Array {
  return seq(encodedTbs, algorithm(signatureOid), tlv(0x03, Uint8Array.from([0, ...signature])));
}

const primitives = {
  mldsa44: ml_dsa44,
  mldsa65: ml_dsa65,
  mldsa87: ml_dsa87,
};

test("parses RFC 9881 and RFC 9935 identifiers and preserves exact TBS", () => {
  const subjectKey = new Uint8Array(1184).fill(0xaa);
  const signature = new Uint8Array(3309).fill(0xbb);
  const encodedTbs = tbs(PQ_OIDS.mldsa65, PQ_OIDS.mlkem768, subjectKey);
  const input = certificate(encodedTbs, PQ_OIDS.mldsa65, signature);
  const parsed = parsePqCertificate(input);
  assert(parsed.signatureAlgorithm === "mldsa65", "ML-DSA signature OID not identified");
  assert(parsed.subjectPublicKeyAlgorithm === "mlkem768", "ML-KEM key OID not identified");
  equalBytes(parsed.tbsCertificate, encodedTbs, "TBS bytes not exact");
  equalBytes(parsed.signature, signature, "signature BIT STRING not extracted");
  equalBytes(parsed.subjectPublicKey, subjectKey, "public key BIT STRING not extracted");
});

test("rejects trailing bytes, explicit parameters, mismatched identifiers and invalid key sizes", () => {
  const subjectKey = new Uint8Array(1312).fill(1);
  const signature = new Uint8Array(2420).fill(2);
  const encodedTbs = tbs(PQ_OIDS.mldsa44, PQ_OIDS.mldsa44, subjectKey);
  const input = certificate(encodedTbs, PQ_OIDS.mldsa44, signature);
  let rejected = false;
  try {
    parsePqCertificate(Uint8Array.from([...input, 0]));
  } catch {
    rejected = true;
  }
  assert(rejected, "trailing bytes accepted");
  const explicitNull = tlv(0x30, Uint8Array.from([...oid(PQ_OIDS.mldsa44), 0x05, 0x00]));
  const name = seq();
  const time = seq();
  const spki = seq(algorithm(PQ_OIDS.mlkem512), tlv(0x03, Uint8Array.from([0, ...new Uint8Array(800)])));
  const badTbs = seq(tlv(0x02, Uint8Array.of(1)), explicitNull, name, time, name, spki);
  rejected = false;
  try {
    parsePqCertificate(certificate(badTbs, PQ_OIDS.mldsa44, signature));
  } catch {
    rejected = true;
  }
  assert(rejected, "explicit PQ parameters accepted");
  const shortKemTbs = tbs(PQ_OIDS.mldsa44, PQ_OIDS.mlkem512, Uint8Array.of(9));
  rejected = false;
  try {
    parsePqCertificate(certificate(shortKemTbs, PQ_OIDS.mldsa44, signature));
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("subject public key must be 800 bytes");
  }
  assert(rejected, "one-byte ML-KEM subject key was accepted");
  rejected = false;
  try {
    parsePqCertificate(certificate(encodedTbs, PQ_OIDS.mldsa65, new Uint8Array(3309)));
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("AlgorithmIdentifiers do not match");
  }
  assert(rejected, "mismatched inner and outer signature identifiers accepted");
  rejected = false;
  try {
    parsePqCertificate(certificate(encodedTbs, PQ_OIDS.mldsa44, new Uint8Array(1)));
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("signature must be 2420 bytes");
  }
  assert(rejected, "short ML-DSA signature accepted");
});

test("verifies generated ML-DSA 44, 65, and 87 certificate signatures", async () => {
  for (const name of ["mldsa44", "mldsa65", "mldsa87"] as const) {
    const primitive = primitives[name];
    const seed = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
    const keys = primitive.keygen(seed);
    const tbsBytes = tbs(PQ_OIDS[name], PQ_OIDS[name], keys.publicKey);
    const signature = primitive.sign(tbsBytes, keys.secretKey);
    const parsed = parsePqCertificate(certificate(tbsBytes, PQ_OIDS[name], signature));
    assert(await verifyPqCertificateSignature(parsed, name, keys.publicKey), `${name} valid signature rejected`);
    const changed = { ...parsed, tbsCertificate: parsed.tbsCertificate.slice() };
    changed.tbsCertificate[changed.tbsCertificate.length - 1] ^= 1;
    assert(!(await verifyPqCertificateSignature(changed, name, keys.publicKey)), `${name} modified TBS accepted`);
  }
});

test("rejects wrong-sized verification inputs before dispatching to a backend", async () => {
  const keys = ml_dsa87.keygen(new Uint8Array(32).fill(11));
  const tbsBytes = tbs(PQ_OIDS.mldsa87, PQ_OIDS.mldsa87, keys.publicKey);
  const parsed = parsePqCertificate(certificate(tbsBytes, PQ_OIDS.mldsa87, ml_dsa87.sign(tbsBytes, keys.secretKey)));
  let backendCalled = false;
  const verifier = () => {
    backendCalled = true;
    return false;
  };
  let rejected = false;
  try {
    await verifyPqCertificateSignature(parsed, "mldsa87", keys.publicKey.subarray(1), verifier);
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("public key must be 2592 bytes");
  }
  assert(rejected, "wrong-sized public key was not rejected clearly");
  assert(!backendCalled, "backend was called with a wrong-sized public key");
  const shortSignature = { ...parsed, signature: parsed.signature.subarray(1) };
  rejected = false;
  try {
    await verifyPqCertificateSignature(shortSignature, "mldsa87", keys.publicKey, verifier);
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("signature must be 4627 bytes");
  }
  assert(rejected, "wrong-sized signature was not rejected clearly");
  assert(!backendCalled, "backend was called with a wrong-sized signature");
});

test("propagates verifier backend failures and reserves false for invalid signatures", async () => {
  const keys = ml_dsa44.keygen(new Uint8Array(32).fill(12));
  const tbsBytes = tbs(PQ_OIDS.mldsa44, PQ_OIDS.mldsa44, keys.publicKey);
  const signature = ml_dsa44.sign(tbsBytes, keys.secretKey);
  const parsed = parsePqCertificate(certificate(tbsBytes, PQ_OIDS.mldsa44, signature));
  const backendError = new Error("verification backend unavailable");
  let propagated = false;
  try {
    await verifyPqCertificateSignature(parsed, "mldsa44", keys.publicKey, () => {
      throw backendError;
    });
  } catch (error) {
    propagated = error === backendError;
  }
  assert(propagated, "backend failure was swallowed or replaced");
  const invalid = { ...parsed, signature: signature.slice() };
  invalid.signature[0] ^= 1;
  assert(
    !(await verifyPqCertificateSignature(invalid, "mldsa44", keys.publicKey)),
    "valid-sized invalid signature did not return false",
  );
});
