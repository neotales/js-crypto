import {
  Decrypter,
  Encrypter,
  generateX25519Identity,
  identityToRecipient,
} from "age-encryption";
import { SshRecipient } from "./ssh_recipient.ts";

/**
 * Generate an age X25519 identity and its corresponding recipient string.
 * Keep the returned identity secret; it is the private decryption key.
 */
export async function generateX25519KeyPair(): Promise<{
  identity: string;
  recipient: string;
}> {
  const identity = await generateX25519Identity();
  return { identity, recipient: await identityToRecipient(identity) };
}

/** Encrypt binary plaintext for a native age X25519 recipient. */
export async function encryptForRecipient(
  plaintext: Uint8Array,
  recipient: string,
): Promise<Uint8Array> {
  const encrypter = new Encrypter();
  encrypter.addRecipient(recipient);
  return await encrypter.encrypt(plaintext);
}

/** Encrypt for an OpenSSH ssh-ed25519 or ssh-rsa public key line.
 * This supports classical age v1 SSH recipients only and cannot be combined
 * with post-quantum/hybrid recipients through this API.
 */
export async function encryptForSshRecipient(
  plaintext: Uint8Array,
  publicKeyLine: string,
): Promise<Uint8Array> {
  const encrypter = new Encrypter();
  encrypter.addRecipient(await SshRecipient.parse(publicKeyLine));
  return await encrypter.encrypt(plaintext);
}

/** Decrypt an age file using a native age X25519 identity. */
export async function decryptWithIdentity(
  ciphertext: Uint8Array,
  identity: string,
): Promise<Uint8Array> {
  const decrypter = new Decrypter();
  decrypter.addIdentity(identity);
  return await decrypter.decrypt(ciphertext);
}

/**
 * Encrypt binary plaintext with age's scrypt-based passphrase recipient.
 * Passphrases need sufficient entropy to resist offline guessing.
 */
export async function encryptWithPassphrase(
  plaintext: Uint8Array,
  passphrase: string,
): Promise<Uint8Array> {
  const encrypter = new Encrypter();
  encrypter.setPassphrase(passphrase);
  return await encrypter.encrypt(plaintext);
}

/** Decrypt an age file using its passphrase. */
export async function decryptWithPassphrase(
  ciphertext: Uint8Array,
  passphrase: string,
): Promise<Uint8Array> {
  const decrypter = new Decrypter();
  decrypter.addPassphrase(passphrase);
  return await decrypter.decrypt(ciphertext);
}
