import {
  Decrypter,
  Encrypter,
  generateX25519Identity,
  generateHybridIdentity,
  identityToRecipient,
  armor,
} from "age-encryption";

/** Stable capability and input errors surfaced by this wrapper. */
export class AgeError extends Error {
  readonly code: "AGE_INVALID_INPUT" | "AGE_UNSUPPORTED_CAPABILITY" | "AGE_ABORTED";

  constructor(
    code: AgeError["code"],
    message: string,
  ) {
    super(message);
    this.name = "AgeError";
    this.code = code;
  }
}

const MAX_BYTES = 64 * 1024 * 1024;
const MAX_CIPHERTEXT_BYTES = MAX_BYTES + 32 * 1024;
const MAX_IDENTITIES = 64;
const MIN_SCRYPT_LOG_N = 10;
const MAX_SCRYPT_LOG_N = 20;

function checkBytes(bytes: Uint8Array, label: string): void {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_BYTES) {
    throw new AgeError("AGE_INVALID_INPUT", `${label} must be Uint8Array ≤ 64 MiB`);
  }
}

function checkCiphertext(bytes: Uint8Array): void {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_CIPHERTEXT_BYTES) {
    throw new AgeError("AGE_INVALID_INPUT", "ciphertext exceeds the 64 MiB plaintext limit");
  }
}

function byteStream(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream({ start(controller) { controller.enqueue(bytes); controller.close(); } });
}

async function checkHeaderWorkFactor(stream: ReadableStream<Uint8Array>): Promise<ReadableStream<Uint8Array>> {
  const [inspection, source] = stream.tee();
  const reader = inspection.getReader();
  const headerBytes: number[] = [];
  const marker = [10, 45, 45, 45, 32];
  try {
    let found = false;
    while (!found) {
      const { done, value } = await reader.read();
      if (done) throw new AgeError("AGE_INVALID_INPUT", "Truncated age header");
      for (const byte of value) {
        headerBytes.push(byte);
        const length = headerBytes.length;
        if (length > 1024 * 1024) throw new AgeError("AGE_INVALID_INPUT", "Age header exceeds 1 MiB");
        if (length >= marker.length && marker.every((part, index) => headerBytes[length - marker.length + index] === part)) {
          found = true;
          break;
        }
      }
    }
    const headerText = new TextDecoder().decode(new Uint8Array(headerBytes));
    const stanza = headerText.split("\n").find((line) => line.startsWith("-> scrypt "));
    if (stanza !== undefined) {
      const args = stanza.split(" ");
      const logN = Number(args[3]);
      if (args.length !== 4 || !Number.isInteger(logN) || logN < 1 || logN > MAX_SCRYPT_LOG_N) {
        throw new AgeError("AGE_INVALID_INPUT", "scrypt header work factor exceeds the supported cap");
      }
    }
  } catch (error) {
    void source.cancel().catch(() => {});
    throw error;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  return source;
}

function checkSignal(signal?: AbortSignal): void {
  if (signal?.aborted) throw new AgeError("AGE_ABORTED", "Age operation was aborted");
}

function checkLogN(logN: number): void {
  if (!Number.isInteger(logN) || logN < MIN_SCRYPT_LOG_N || logN > MAX_SCRYPT_LOG_N) {
    throw new AgeError("AGE_INVALID_INPUT", "scrypt logN must be an integer from 10 through 20");
  }
}

function checkRecipients(recipients: readonly string[]): void {
  if (recipients.length === 0 || recipients.length > MAX_IDENTITIES) {
    throw new AgeError("AGE_INVALID_INPUT", "Provide between 1 and 64 recipients");
  }
  const classes = new Set(recipients.map((recipient) => {
    if (recipient.startsWith("age1pq1") || recipient.startsWith("age1tagpq1")) return "hybrid";
    if (recipient.startsWith("age1") && !recipient.startsWith("age1tag")) return "x25519";
    if (recipient.startsWith("age1tag1")) return "tag";
    throw new AgeError("AGE_UNSUPPORTED_CAPABILITY", "Recipient type is not supported by this API");
  }));
  if (classes.size > 1) throw new AgeError("AGE_INVALID_INPUT", "Mixed recipient security labels are not allowed");
}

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

/** Generate a native ML-KEM-768 + X25519 hybrid age identity (no fallback). */
export async function generateHybridKeyPair(): Promise<{ identity: string; recipient: string }> {
  const identity = await generateHybridIdentity();
  return { identity, recipient: await identityToRecipient(identity) };
}

/** Generate a new hybrid age identity by default. Use generateX25519KeyPair for classical compatibility. */
export async function generateKeyPair(): Promise<{ identity: string; recipient: string }> {
  const identity = await generateHybridIdentity();
  return { identity, recipient: await identityToRecipient(identity) };
}

/** Encrypt binary plaintext for one supported native age recipient. */
export async function encryptForRecipient(
  plaintext: Uint8Array,
  recipient: string,
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  plaintext = plaintext.slice();
  checkRecipients([recipient]);
  const encrypter = new Encrypter();
  encrypter.addRecipient(recipient);
  const ciphertext = await encrypter.encrypt(plaintext);
  checkCiphertext(ciphertext);
  return ciphertext;
}

/** Encrypt for one or more same-label X25519 or hybrid recipients. */
export async function encryptForRecipients(
  plaintext: Uint8Array,
  recipients: readonly string[],
  options: { signal?: AbortSignal } = {},
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  plaintext = plaintext.slice();
  checkSignal(options.signal);
  checkRecipients(recipients);
  const encrypter = new Encrypter();
  for (const recipient of recipients) encrypter.addRecipient(recipient);
  const ciphertext = await encrypter.encrypt(plaintext);
  checkSignal(options.signal);
  checkCiphertext(ciphertext);
  return ciphertext;
}

/** Encrypt only to a native hybrid recipient; no classical fallback is attempted. */
export async function encryptForHybridRecipient(
  plaintext: Uint8Array,
  recipient: string,
  options: { signal?: AbortSignal } = {},
): Promise<Uint8Array> {
  if (!recipient.startsWith("age1pq1")) {
    throw new AgeError("AGE_UNSUPPORTED_CAPABILITY", "A native hybrid recipient is required");
  }
  return await encryptForRecipients(plaintext, [recipient], options);
}

/** Decrypt an age file using a native age X25519 identity. */
export async function decryptWithIdentity(
  ciphertext: Uint8Array,
  identity: string,
): Promise<Uint8Array> {
  checkCiphertext(ciphertext);
  ciphertext = ciphertext.slice();
  const decrypter = new Decrypter();
  decrypter.addIdentity(identity);
  await (await checkHeaderWorkFactor(byteStream(ciphertext))).cancel();
  const plaintext = await decrypter.decrypt(ciphertext);
  checkBytes(plaintext, "plaintext");
  return plaintext;
}

/** Decrypt with multiple identities; the upstream backend tries each identity. */
export async function decryptWithIdentities(
  ciphertext: Uint8Array,
  identities: readonly string[],
  options: { signal?: AbortSignal } = {},
): Promise<Uint8Array> {
  checkCiphertext(ciphertext);
  ciphertext = ciphertext.slice();
  checkSignal(options.signal);
  if (identities.length === 0 || identities.length > MAX_IDENTITIES) {
    throw new AgeError("AGE_INVALID_INPUT", "Provide between 1 and 64 identities");
  }
  const decrypter = new Decrypter();
  for (const identity of identities) decrypter.addIdentity(identity);
  await (await checkHeaderWorkFactor(byteStream(ciphertext))).cancel();
  const plaintext = await decrypter.decrypt(ciphertext);
  checkSignal(options.signal);
  checkBytes(plaintext, "plaintext");
  return plaintext;
}

/**
 * Encrypt binary plaintext with age's scrypt-based passphrase recipient.
 * Passphrases need sufficient entropy to resist offline guessing.
 */
export async function encryptWithPassphrase(
  plaintext: Uint8Array,
  passphrase: string,
  options: { scryptLogN?: number; signal?: AbortSignal } = {},
): Promise<Uint8Array> {
  checkBytes(plaintext, "plaintext");
  plaintext = plaintext.slice();
  checkSignal(options.signal);
  const logN = options.scryptLogN ?? 18;
  checkLogN(logN);
  const encrypter = new Encrypter();
  encrypter.setPassphrase(passphrase);
  encrypter.setScryptWorkFactor(logN);
  const ciphertext = await encrypter.encrypt(plaintext);
  checkSignal(options.signal);
  checkCiphertext(ciphertext);
  return ciphertext;
}

/** Decrypt an age file using its passphrase. */
export async function decryptWithPassphrase(
  ciphertext: Uint8Array,
  passphrase: string,
  options: { signal?: AbortSignal } = {},
): Promise<Uint8Array> {
  checkCiphertext(ciphertext);
  ciphertext = ciphertext.slice();
  checkSignal(options.signal);
  const decrypter = new Decrypter();
  decrypter.addPassphrase(passphrase);
  await (await checkHeaderWorkFactor(byteStream(ciphertext))).cancel();
  const plaintext = await decrypter.decrypt(ciphertext);
  checkSignal(options.signal);
  checkBytes(plaintext, "plaintext");
  return plaintext;
}

/** Encode a binary age file as ASCII armor. */
export function encodeArmor(ciphertext: Uint8Array): string {
  checkCiphertext(ciphertext);
  return armor.encode(ciphertext);
}

/** Decode ASCII armor with an input bound; returns the binary age file. */
export function decodeArmor(encoded: string): Uint8Array {
  if (encoded.length > MAX_BYTES * 2) throw new AgeError("AGE_INVALID_INPUT", "Armored input exceeds limit");
  const binary = armor.decode(encoded);
  checkCiphertext(binary);
  return binary;
}

/** Encrypt at most 64 MiB from a Web Stream with upstream backpressure. */
export async function encryptStream(
  plaintext: ReadableStream<Uint8Array>,
  recipient: string,
  options: { signal?: AbortSignal } = {},
): Promise<ReadableStream<Uint8Array>> {
  checkSignal(options.signal);
  checkRecipients([recipient]);
  const sourceReader = plaintext.getReader();
  let total = 0;
  const cancelSource = () => {
    void sourceReader.cancel(new AgeError("AGE_ABORTED", "Age stream was aborted")).catch(() => {});
  };
  options.signal?.addEventListener("abort", cancelSource, { once: true });
  const bounded = new ReadableStream<Uint8Array>({
    async pull(controller) {
      checkSignal(options.signal);
      const { done, value } = await sourceReader.read();
      checkSignal(options.signal);
      if (done) { controller.close(); return; }
      total += value.byteLength;
      if (total > MAX_BYTES) {
        await sourceReader.cancel();
        controller.error(new AgeError("AGE_INVALID_INPUT", "Plaintext stream exceeds 64 MiB"));
        return;
      }
      controller.enqueue(value.slice());
    },
    cancel(reason) {
      options.signal?.removeEventListener("abort", cancelSource);
      return sourceReader.cancel(reason);
    },
  });
  const encrypter = new Encrypter();
  encrypter.addRecipient(recipient);
  const encrypted = await encrypter.encrypt(bounded);
  const encryptedReader = encrypted.getReader();
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        checkSignal(options.signal);
        const { done, value } = await encryptedReader.read();
        checkSignal(options.signal);
        if (done) {
          options.signal?.removeEventListener("abort", cancelSource);
          controller.close();
        }
        else controller.enqueue(value);
      } catch (error) {
        await encryptedReader.cancel(error).catch(() => {});
        await sourceReader.cancel(error).catch(() => {});
        options.signal?.removeEventListener("abort", cancelSource);
        controller.error(error);
      }
    },
    async cancel(reason) {
      await encryptedReader.cancel(reason).catch(() => {});
      await sourceReader.cancel(reason).catch(() => {});
      options.signal?.removeEventListener("abort", cancelSource);
    },
  });
}

/** Decrypt a bounded age stream; consume to EOF to verify final authentication. */
export async function decryptStream(
  ciphertext: ReadableStream<Uint8Array>,
  identities: readonly string[],
  options: { signal?: AbortSignal } = {},
): Promise<ReadableStream<Uint8Array>> {
  checkSignal(options.signal);
  if (identities.length === 0 || identities.length > MAX_IDENTITIES) {
    throw new AgeError("AGE_INVALID_INPUT", "Provide between 1 and 64 identities");
  }
  const decrypter = new Decrypter();
  for (const identity of identities) decrypter.addIdentity(identity);
  const cipherReader = ciphertext.getReader();
  let inputBytes = 0;
  const cancelCiphertext = () => {
    void cipherReader.cancel(new AgeError("AGE_ABORTED", "Age stream was aborted")).catch(() => {});
  };
  options.signal?.addEventListener("abort", cancelCiphertext, { once: true });
  const boundedCiphertext = new ReadableStream<Uint8Array>({
    async pull(controller) {
      checkSignal(options.signal);
      const { done, value } = await cipherReader.read();
      checkSignal(options.signal);
      if (done) {
        options.signal?.removeEventListener("abort", cancelCiphertext);
        controller.close();
        return;
      }
      inputBytes += value.byteLength;
      if (inputBytes > MAX_CIPHERTEXT_BYTES) {
        await cipherReader.cancel();
        controller.error(new AgeError("AGE_INVALID_INPUT", "Ciphertext stream exceeds limit"));
        return;
      }
      controller.enqueue(value);
    },
    cancel(reason) {
      options.signal?.removeEventListener("abort", cancelCiphertext);
      return cipherReader.cancel(reason);
    },
  });
  const checked = await checkHeaderWorkFactor(boundedCiphertext);
  const plaintext = await decrypter.decrypt(checked);
  let outputBytes = 0;
  return plaintext.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      checkSignal(options.signal);
      outputBytes += chunk.byteLength;
      if (outputBytes > MAX_BYTES) throw new AgeError("AGE_INVALID_INPUT", "Plaintext stream exceeds 64 MiB");
      controller.enqueue(chunk);
    },
  }));
}

/** Decrypt a detached age header key; this does not verify any payload. */
export async function decryptDetachedHeader(header: Uint8Array, identity: string): Promise<Uint8Array> {
  if (!(header instanceof Uint8Array) || header.byteLength > 1024 * 1024) {
    throw new AgeError("AGE_INVALID_INPUT", "Detached header exceeds 1 MiB");
  }
  const decrypter = new Decrypter();
  decrypter.addIdentity(identity);
  return await decrypter.decryptHeader(header.slice());
}

/** Inspect visible header stanza types without authenticating or validating provenance. */
export async function inspectAgeHeader(ciphertext: Uint8Array): Promise<{
  authenticated: false;
  stanzaTypes: string[];
  classification: "hybrid" | "classical" | "passphrase" | "mixed" | "unknown";
  scryptLogN: number | null;
}> {
  checkCiphertext(ciphertext);
  let end = -1;
  for (let index = 0; index <= ciphertext.length - 5; index++) {
    if (ciphertext[index] === 10 && ciphertext[index + 1] === 45 &&
      ciphertext[index + 2] === 45 && ciphertext[index + 3] === 45 &&
      ciphertext[index + 4] === 32) { end = index; break; }
  }
  if (end < 0 || end > 1024 * 1024) throw new AgeError("AGE_INVALID_INPUT", "Invalid or oversized age header");
  const headerText = new TextDecoder().decode(ciphertext.subarray(0, end));
  const types = headerText.split("\n").filter((line) => line.startsWith("-> ")).map((line) => line.slice(3).split(" ")[0]);
  const scrypt = headerText.split("\n").find((line) => line.startsWith("-> scrypt "));
  const classes = new Set(types.map((type) =>
    type === "mlkem768x25519" || type === "mlkem768p256tag" ? "hybrid" :
    type === "X25519" || type === "p256tag" ? "classical" :
    type === "scrypt" ? "passphrase" : "unknown"
  ));
  const classification = classes.size > 1 ? "mixed" : [...classes][0] ?? "unknown";
  const checked = await checkHeaderWorkFactor(byteStream(ciphertext.slice()));
  await checked.cancel();
  return {
    authenticated: false,
    stanzaTypes: types,
    classification,
    scryptLogN: scrypt === undefined ? null : Number(scrypt.split(" ")[3]),
  };
}
