import { Decrypter, Encrypter, generateX25519Identity, generateHybridIdentity, identityToRecipient, armor, } from "age-encryption";
/** Stable capability and input errors surfaced by this wrapper. */
export class AgeError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.name = "AgeError";
        this.code = code;
    }
}
const MAX_BYTES = 64 * 1024 * 1024;
const MAX_IDENTITIES = 64;
const MIN_SCRYPT_LOG_N = 10;
const MAX_SCRYPT_LOG_N = 20;
function checkBytes(bytes, label) {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_BYTES) {
        throw new AgeError("AGE_INVALID_INPUT", `${label} must be Uint8Array ≤ 64 MiB`);
    }
}
function checkSignal(signal) {
    if (signal?.aborted)
        throw new AgeError("AGE_ABORTED", "Age operation was aborted");
}
function checkLogN(logN) {
    if (!Number.isInteger(logN) || logN < MIN_SCRYPT_LOG_N || logN > MAX_SCRYPT_LOG_N) {
        throw new AgeError("AGE_INVALID_INPUT", "scrypt logN must be an integer from 10 through 20");
    }
}
function checkRecipients(recipients) {
    if (recipients.length === 0 || recipients.length > MAX_IDENTITIES) {
        throw new AgeError("AGE_INVALID_INPUT", "Provide between 1 and 64 recipients");
    }
    const classes = new Set(recipients.map((recipient) => {
        if (recipient.startsWith("age1pq1") || recipient.startsWith("age1tagpq1"))
            return "hybrid";
        if (recipient.startsWith("age1") && !recipient.startsWith("age1tag"))
            return "x25519";
        if (recipient.startsWith("age1tag1"))
            return "tag";
        throw new AgeError("AGE_UNSUPPORTED_CAPABILITY", "Recipient type is not supported by this API");
    }));
    if (classes.size > 1)
        throw new AgeError("AGE_INVALID_INPUT", "Mixed recipient security labels are not allowed");
}
/**
 * Generate an age X25519 identity and its corresponding recipient string.
 * Keep the returned identity secret; it is the private decryption key.
 */
export async function generateX25519KeyPair() {
    const identity = await generateX25519Identity();
    return { identity, recipient: await identityToRecipient(identity) };
}
/** Generate a native ML-KEM-768 + X25519 hybrid age identity (no fallback). */
export async function generateHybridKeyPair() {
    const identity = await generateHybridIdentity();
    return { identity, recipient: await identityToRecipient(identity) };
}
/** Encrypt binary plaintext for a native age X25519 recipient. */
export async function encryptForRecipient(plaintext, recipient) {
    checkBytes(plaintext, "plaintext");
    checkRecipients([recipient]);
    const encrypter = new Encrypter();
    encrypter.addRecipient(recipient);
    const ciphertext = await encrypter.encrypt(plaintext);
    checkBytes(ciphertext, "ciphertext");
    return ciphertext;
}
/** Encrypt for one or more same-label X25519 or hybrid recipients. */
export async function encryptForRecipients(plaintext, recipients, options = {}) {
    checkBytes(plaintext, "plaintext");
    checkSignal(options.signal);
    checkRecipients(recipients);
    const encrypter = new Encrypter();
    for (const recipient of recipients)
        encrypter.addRecipient(recipient);
    const ciphertext = await encrypter.encrypt(plaintext);
    checkSignal(options.signal);
    checkBytes(ciphertext, "ciphertext");
    return ciphertext;
}
/** Decrypt an age file using a native age X25519 identity. */
export async function decryptWithIdentity(ciphertext, identity) {
    checkBytes(ciphertext, "ciphertext");
    const decrypter = new Decrypter();
    decrypter.addIdentity(identity);
    const plaintext = await decrypter.decrypt(ciphertext);
    checkBytes(plaintext, "plaintext");
    return plaintext;
}
/** Decrypt with multiple identities; the upstream backend tries each identity. */
export async function decryptWithIdentities(ciphertext, identities, options = {}) {
    checkBytes(ciphertext, "ciphertext");
    checkSignal(options.signal);
    if (identities.length === 0 || identities.length > MAX_IDENTITIES) {
        throw new AgeError("AGE_INVALID_INPUT", "Provide between 1 and 64 identities");
    }
    const decrypter = new Decrypter();
    for (const identity of identities)
        decrypter.addIdentity(identity);
    const plaintext = await decrypter.decrypt(ciphertext);
    checkSignal(options.signal);
    checkBytes(plaintext, "plaintext");
    return plaintext;
}
/**
 * Encrypt binary plaintext with age's scrypt-based passphrase recipient.
 * Passphrases need sufficient entropy to resist offline guessing.
 */
export async function encryptWithPassphrase(plaintext, passphrase, options = {}) {
    checkBytes(plaintext, "plaintext");
    checkSignal(options.signal);
    const logN = options.scryptLogN ?? 18;
    checkLogN(logN);
    const encrypter = new Encrypter();
    encrypter.setPassphrase(passphrase);
    encrypter.setScryptWorkFactor(logN);
    const ciphertext = await encrypter.encrypt(plaintext);
    checkSignal(options.signal);
    checkBytes(ciphertext, "ciphertext");
    return ciphertext;
}
/** Decrypt an age file using its passphrase. */
export async function decryptWithPassphrase(ciphertext, passphrase, options = {}) {
    checkBytes(ciphertext, "ciphertext");
    checkSignal(options.signal);
    const decrypter = new Decrypter();
    decrypter.addPassphrase(passphrase);
    const plaintext = await decrypter.decrypt(ciphertext);
    checkSignal(options.signal);
    checkBytes(plaintext, "plaintext");
    return plaintext;
}
/** Encode a binary age file as ASCII armor. */
export function encodeArmor(ciphertext) {
    checkBytes(ciphertext, "ciphertext");
    return armor.encode(ciphertext);
}
/** Decode ASCII armor with an input bound; returns the binary age file. */
export function decodeArmor(encoded) {
    if (encoded.length > MAX_BYTES * 2)
        throw new AgeError("AGE_INVALID_INPUT", "Armored input exceeds limit");
    return armor.decode(encoded);
}
/** Encrypt a bounded Web ReadableStream; stream completion is the encryption completion. */
export async function encryptStream(plaintext, recipient, options = {}) {
    checkSignal(options.signal);
    checkRecipients([recipient]);
    // Upstream owns stream framing/authentication. Its returned stream completes
    // only after the encrypted input reaches EOF.
    const encrypter = new Encrypter();
    encrypter.addRecipient(recipient);
    return await encrypter.encrypt(plaintext);
}
/** Decrypt an age Web ReadableStream; consume to EOF to verify final authentication. */
export async function decryptStream(ciphertext, identities, options = {}) {
    checkSignal(options.signal);
    if (identities.length === 0 || identities.length > MAX_IDENTITIES) {
        throw new AgeError("AGE_INVALID_INPUT", "Provide between 1 and 64 identities");
    }
    const decrypter = new Decrypter();
    for (const identity of identities)
        decrypter.addIdentity(identity);
    return await decrypter.decrypt(ciphertext);
}
