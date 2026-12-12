import { Encrypter } from "age-encryption";
import { SshRecipient } from "../../../jsr/age/ssh_recipient.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

Deno.test("JS SSH recipients decrypt with pinned Rust for both algorithms", async () => {
  const targetDir = await Deno.makeTempDir({ prefix: "age-ssh-target-" });
  try {
    for (const kind of ["ed25519", "rsa"] as const) {
      await runInterop(kind, targetDir);
    }
  } finally {
    await Deno.remove(targetDir, { recursive: true });
  }
});

async function runInterop(
  kind: "ed25519" | "rsa",
  targetDir: string,
): Promise<void> {
  const child = new Deno.Command("cargo", {
    args: [
      "run",
      "--locked",
      "--quiet",
      "--manifest-path",
      new URL("./Cargo.toml", import.meta.url).pathname,
      "--",
      kind,
    ],
    env: { CARGO_TARGET_DIR: targetDir },
    stdin: "piped",
    stdout: "piped",
    stderr: "piped",
  }).spawn();
  const stderrPromise = new Response(child.stderr).text();
  const reader = child.stdout.getReader();
  let recipientLine: string;
  try {
    recipientLine = await readLine(reader);
  } catch {
    const [status, stderr] = await Promise.all([child.status, stderrPromise]);
    throw new Error(
      `Rust ${kind} probe exited before providing a public key (status ${status.code}): ${stderr}`,
    );
  }
  const expectedType = kind === "ed25519" ? "ssh-ed25519" : "ssh-rsa";
  if (!recipientLine.startsWith(`${expectedType} `)) {
    throw new Error(
      `Rust probe did not provide a ${expectedType} public line.`,
    );
  }

  const encrypter = new Encrypter();
  encrypter.addRecipient(await SshRecipient.parse(recipientLine));
  const plaintext = new Uint8Array([0, 1, 127, 128, 255, 0]);
  const ciphertext = await encrypter.encrypt(plaintext);
  const stdin = child.stdin.getWriter();
  await stdin.write(encoder.encode(`${base64(ciphertext)}\n`));
  await stdin.close();

  const restoredHex = await readLine(reader);
  const status = await child.status;
  const stderr = await stderrPromise;
  if (!status.success) {
    throw new Error(`Pinned Rust ${kind} age probe failed: ${stderr}`);
  }
  if (restoredHex !== hex(plaintext)) {
    throw new Error(
      `Pinned Rust ${kind} implementation restored different plaintext.`,
    );
  }
}

async function readLine(
  reader: ReadableStreamDefaultReader<Uint8Array>,
): Promise<string> {
  let output = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) {
      throw new Error("Rust probe exited before completing the exchange.");
    }
    output += decoder.decode(value, { stream: true });
    const newline = output.indexOf("\n");
    if (newline >= 0) return output.slice(0, newline).replace(/\r$/, "");
  }
}

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}
