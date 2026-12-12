import {
  decryptWithIdentity,
  encryptForRecipient,
  generateX25519KeyPair,
} from "./mod.ts";

const pair = await generateX25519KeyPair();
const plaintext = new Uint8Array([0, 1, 255, 10, 0, 42]);
const directory = await Deno.makeTempDir();

try {
  const inputPath = `${directory}/input.bin`;
  const encryptedPath = `${directory}/age-encrypted.bin`;
  const outputPath = `${directory}/output.bin`;
  const identityPath = `${directory}/identity.txt`;

  await Deno.writeFile(inputPath, plaintext);
  await Deno.writeTextFile(identityPath, `${pair.identity}\n`);

  const cliEncrypted = await new Deno.Command("age", {
    args: ["-r", pair.recipient, "-o", encryptedPath, inputPath],
    stdout: "piped",
    stderr: "piped",
  }).output();
  if (!cliEncrypted.success) throw new Error("age CLI encryption failed");

  const cliCiphertext = await Deno.readFile(encryptedPath);
  const decryptedByLibrary = await decryptWithIdentity(
    cliCiphertext,
    pair.identity,
  );
  if (
    decryptedByLibrary.length !== plaintext.length ||
    decryptedByLibrary.some((byte, index) => byte !== plaintext[index])
  ) {
    throw new Error("age CLI ciphertext did not decrypt to the original bytes");
  }

  const libraryCiphertext = await encryptForRecipient(
    plaintext,
    pair.recipient,
  );
  await Deno.writeFile(encryptedPath, libraryCiphertext);

  const cliDecrypted = await new Deno.Command("age", {
    args: ["-d", "-i", identityPath, "-o", outputPath, encryptedPath],
    stdout: "piped",
    stderr: "piped",
  }).output();
  if (!cliDecrypted.success) throw new Error("age CLI decryption failed");

  const decryptedByCli = await Deno.readFile(outputPath);
  if (
    decryptedByCli.length !== plaintext.length ||
    decryptedByCli.some((byte, index) => byte !== plaintext[index])
  ) {
    throw new Error(
      "age CLI did not decrypt library ciphertext to the original bytes",
    );
  }
} finally {
  await Deno.remove(directory, { recursive: true });
}

console.log("age CLI and library X25519 interoperability passed.");
