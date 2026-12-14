import { decodePem, encodePem, validateDer } from "@neotales/x509/pem";
import { assert, equalBytes } from "./assert.ts";

export async function run(): Promise<number> {
  const der = new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x01]);
  const pem = encodePem("CERTIFICATE", der);
  const block = decodePem(pem);
  assert(block.label === "CERTIFICATE", "PEM label is retained");
  equalBytes(block.der, der, "PEM preserves DER bytes");
  equalBytes(validateDer(der), der, "DER validator accepts canonical sequence");
  let rejected = false;
  try {
    decodePem(pem.replace("CERTIFICATE", "PRIVATE KEY"));
  } catch {
    rejected = true;
  }
  assert(rejected, "PEM decoder rejects mismatched framing labels");
  let invalidDer = false;
  try {
    validateDer(new Uint8Array([...der, 0]));
  } catch {
    invalidDer = true;
  }
  assert(invalidDer, "DER validator rejects trailing bytes");
  return 4;
}
