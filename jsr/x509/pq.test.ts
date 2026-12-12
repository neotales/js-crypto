import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePqCertificate, PQ_OIDS, verifyPqCertificateSignature } from "./pq.ts";

function tlv(tag: number, body: Uint8Array): Uint8Array {
  if (body.length >= 128) throw new Error("test DER helper only supports short lengths");
  return Uint8Array.from([tag, body.length, ...body]);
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

function certificate(signatureOid: string, keyOid: string): Uint8Array {
  const algorithm = (value: string) => seq(oid(value));
  const name = seq();
  const validity = seq(tlv(0x17, Uint8Array.from([0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a])));
  const spki = seq(algorithm(keyOid), tlv(0x03, Uint8Array.from([0, 0xaa])));
  const tbs = seq(tlv(0x02, Uint8Array.from([1])), algorithm(signatureOid), name, validity, name, spki);
  return seq(tbs, algorithm(signatureOid), tlv(0x03, Uint8Array.from([0, 0xbb])));
}

test("parses ML-DSA identifiers while preserving the exact encoded TBS view", () => {
  const input = certificate(PQ_OIDS.mldsa65, PQ_OIDS.mlkem768);
  const parsed = parsePqCertificate(input);
  assert.equal(parsed.signatureAlgorithm, "mldsa65");
  assert.equal(parsed.subjectPublicKeyAlgorithm, "mlkem768");
  assert.deepEqual([...parsed.tbsCertificate], [...input.slice(2, 2 + parsed.tbsCertificate.length)]);
  assert.deepEqual([...parsed.subjectPublicKey], [0xaa]);
  assert.deepEqual([...parsed.signature], [0xbb]);
});

test("rejects certificate trailing bytes and explicit PQ AlgorithmIdentifier parameters", () => {
  const input = certificate(PQ_OIDS.mldsa44, PQ_OIDS.mlkem512);
  assert.throws(() => parsePqCertificate(Uint8Array.from([...input, 0])));
  const explicitNull = tlv(0x30, Uint8Array.from([...oid(PQ_OIDS.mldsa44), 0x05, 0x00]));
  const name = seq();
  const validity = seq();
  const spki = seq(seq(oid(PQ_OIDS.mlkem512)), tlv(0x03, Uint8Array.from([0, 1])));
  const tbs = seq(tlv(0x02, Uint8Array.from([1])), explicitNull, name, validity, name, spki);
  assert.throws(() => parsePqCertificate(seq(tbs, seq(oid(PQ_OIDS.mldsa44)), tlv(0x03, Uint8Array.from([0, 1])))));
});

test("verification passes exact TBS bytes and caller-supplied issuer key to the primitive", async () => {
  const parsed = parsePqCertificate(certificate(PQ_OIDS.mldsa87, PQ_OIDS.mlkem1024));
  const key = Uint8Array.of(7, 8);
  let observed = false;
  const valid = await verifyPqCertificateSignature(parsed, "mldsa87", key, (algorithm, signature, message, publicKey) => {
    observed = algorithm === "mldsa87" && signature[0] === 0xbb &&
      message.length === parsed.tbsCertificate.length && publicKey !== key && publicKey[0] === 7;
    return observed;
  });
  assert.equal(valid, true);
  assert.equal(observed, true);
});
