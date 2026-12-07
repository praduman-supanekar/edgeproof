export interface DecompressedWasmResult {
  readonly wasmBinary: Uint8Array;
  readonly compressedBytes: number;
  readonly decompressedBytes: number;
}

export async function fetchAndDecompressGzipWasm(
  gzipUrl: string
): Promise<DecompressedWasmResult> {
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('WEB_DECOMPRESSION_STREAM_UNSUPPORTED');
  }

  const response = await fetch(gzipUrl, { cache: 'force-cache' });
  if (!response.ok || !response.body) {
    throw new Error(`WASM_FETCH_FAILED_${response.status}`);
  }

  const compressedBuf = await response.arrayBuffer();
  const compressedBytes = compressedBuf.byteLength;

  const stream = new Blob([compressedBuf])
    .stream()
    .pipeThrough(new DecompressionStream('gzip'));

  const decompressedBuf = await new Response(stream).arrayBuffer();
  const wasmBinary = new Uint8Array(decompressedBuf);

  return {
    wasmBinary,
    compressedBytes,
    decompressedBytes: wasmBinary.byteLength
  };
}
