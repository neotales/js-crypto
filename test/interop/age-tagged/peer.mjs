import { createInterface } from "node:readline";
import { encryptForRecipient, encryptStream } from "../../../npm/age/mod.js";

const input = createInterface({ input: process.stdin, crlfDelay: Infinity });

for await (const line of input) {
  const request = JSON.parse(line);
  let ciphertext;
  if (request.kind === "byte") {
    ciphertext = await encryptForRecipient(new Uint8Array([4, 5]), request.recipient);
  } else if (request.kind === "stream") {
    const encrypted = await encryptStream(
      new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array([6]));
          controller.close();
        },
      }),
      request.recipient,
    );
    const reader = encrypted.getReader();
    const chunks = [];
    let size = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.byteLength;
    }
    ciphertext = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      ciphertext.set(chunk, offset);
      offset += chunk.byteLength;
    }
  } else {
    throw new Error("Unknown interop request kind");
  }
  process.stdout.write(`${JSON.stringify({ ciphertext: Buffer.from(ciphertext).toString("base64") })}\n`);
}
