import { decodeArmor, encodeArmor } from "@neotales/age";
import { assert, equalBytes } from "./assert.ts";

export async function run(): Promise<number> {
  const binary = new Uint8Array([0, 1, 2, 0xfe, 0xff]);
  const armored = encodeArmor(binary);
  assert(armored.startsWith("-----BEGIN AGE ENCRYPTED FILE-----"), "armor has age file boundary");
  assert(armored.endsWith("-----END AGE ENCRYPTED FILE-----\n"), "armor has terminating boundary");
  equalBytes(decodeArmor(armored), binary, "age armor preserves binary payload");
  let rejected = false;
  try {
    decodeArmor(armored.replace("-----BEGIN AGE ENCRYPTED FILE-----", "-----BEGIN OTHER-----"));
  } catch {
    rejected = true;
  }
  assert(rejected, "armor decoder rejects an unrelated format boundary");
  return 4;
}
