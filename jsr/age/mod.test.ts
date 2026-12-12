import {
  decryptWithIdentity,
  decryptWithPassphrase,
  encryptForRecipient,
  encryptWithPassphrase,
  generateX25519KeyPair,
} from "./mod.ts";

function assertBytesEqual(actual: Uint8Array, expected: Uint8Array): void {
  if (
    actual.length !== expected.length ||
    actual.some((byte, index) => byte !== expected[index])
  ) {
    throw new Error("byte arrays differ");
  }
}

async function assertRejects(
  operation: () => Promise<unknown>,
  message: string,
): Promise<void> {
  try {
    await operation();
  } catch {
    return;
  }
  throw new Error(message);
}

Deno.test("age passphrase encryption round-trips arbitrary binary data", async () => {
  const plaintext = new Uint8Array([0, 1, 127, 128, 255, 0]);
  const ciphertext = await encryptWithPassphrase(
    plaintext,
    "synthetic test passphrase",
  );

  assertBytesEqual(
    await decryptWithPassphrase(ciphertext, "synthetic test passphrase"),
    plaintext,
  );
});

Deno.test("age X25519 encryption round-trips arbitrary binary data", async () => {
  const { identity, recipient } = await generateX25519KeyPair();
  const plaintext = new Uint8Array([255, 0, 42, 128, 0]);
  const ciphertext = await encryptForRecipient(plaintext, recipient);

  assertBytesEqual(await decryptWithIdentity(ciphertext, identity), plaintext);
});

Deno.test("age decryption rejects wrong credentials and invalid ciphertext", async () => {
  const plaintext = new Uint8Array([3, 1, 4]);
  const passphraseCiphertext = await encryptWithPassphrase(
    plaintext,
    "correct",
  );
  await assertRejects(
    () => decryptWithPassphrase(passphraseCiphertext, "incorrect"),
    "wrong passphrase unexpectedly decrypted",
  );

  const tampered = passphraseCiphertext.slice();
  tampered[tampered.length - 1] ^= 1;
  await assertRejects(
    () => decryptWithPassphrase(tampered, "correct"),
    "tampered ciphertext unexpectedly decrypted",
  );
  await assertRejects(
    () => decryptWithPassphrase(new Uint8Array([0, 1, 2]), "correct"),
    "malformed ciphertext unexpectedly decrypted",
  );

  const firstPair = await generateX25519KeyPair();
  const secondPair = await generateX25519KeyPair();
  const recipientCiphertext = await encryptForRecipient(
    plaintext,
    firstPair.recipient,
  );
  await assertRejects(
    () => decryptWithIdentity(recipientCiphertext, secondPair.identity),
    "wrong identity unexpectedly decrypted",
  );
});
