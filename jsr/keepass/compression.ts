import { cancelled, KeePassError, malformed, resourceLimit } from "./errors.ts";

function checkpoint(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw cancelled();
  }
}

function streamFailure(): never {
  throw malformed("invalid bounded byte stream");
}

export async function readBoundedStream(
  source: ReadableStream<Uint8Array>,
  maximum: number,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(maximum) || maximum < 0) {
    throw resourceLimit("invalid bounded stream limit");
  }
  checkpoint(signal);
  const reader = source.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      checkpoint(signal);
      const result = await reader.read();
      checkpoint(signal);
      if (result.done) {
        break;
      }
      if (!(result.value instanceof Uint8Array)) {
        streamFailure();
      }
      if (result.value.length > maximum - total) {
        throw resourceLimit("bounded stream exceeds the configured limit");
      }
      total += result.value.length;
      chunks.push(result.value.slice());
    }
  } catch (error) {
    await reader.cancel().catch(() => undefined);
    wipeChunks(chunks);
    if (error instanceof KeePassError || error instanceof TypeError) {
      throw error;
    }
    throw malformed("unable to read bounded byte stream");
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    chunk.fill(0);
    offset += chunk.length;
  }
  checkpoint(signal);
  return output;
}

export function boundedGzipStream(
  source: ReadableStream<Uint8Array>,
  maximum: number,
  signal?: AbortSignal,
): ReadableStream<Uint8Array> {
  if (!Number.isSafeInteger(maximum) || maximum < 0) {
    throw resourceLimit("invalid bounded stream limit");
  }
  const decoder = source.pipeThrough(
    new DecompressionStream("gzip") as unknown as ReadableWritablePair<
      Uint8Array,
      Uint8Array
    >,
  );
  let total = 0;
  return decoder.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        checkpoint(signal);
        if (chunk.length > maximum - total) {
          throw resourceLimit("GZip output exceeds the configured limit");
        }
        total += chunk.length;
        controller.enqueue(chunk);
        checkpoint(signal);
      },
    }),
  );
}

export async function decompressGzipBounded(
  input: Uint8Array,
  maximum: number,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  checkpoint(signal);
  const source = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(input);
      controller.close();
    },
  });
  try {
    return await readBoundedStream(
      boundedGzipStream(source, maximum, signal),
      maximum,
      signal,
    );
  } catch (error) {
    if (error instanceof TypeError) {
      throw malformed("invalid GZip payload");
    }
    throw error;
  }
}

export function byteArrayStream(input: Uint8Array): ReadableStream<Uint8Array> {
  let sent = false;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      checkpoint();
      if (sent) {
        controller.close();
        return;
      }
      sent = true;
      controller.enqueue(input);
    },
  });
}

function wipeChunks(chunks: readonly Uint8Array[]): void {
  for (const chunk of chunks) {
    chunk.fill(0);
  }
}
