import { init } from 'z3-solver';
import {
  buildAuditReceipt,
  extractFindings,
  normalizeSolverOutput,
  parseNginxConfig
} from '../core/index.js';
import type { AuditReceipt, VerificationOutcome } from '../core/types.js';
import { fetchAndDecompressGzipWasm } from './wasm-loader.js';

export interface WebVerifyResult {
  readonly receipt: AuditReceipt;
  readonly compressedBytes: number;
  readonly decompressedBytes: number;
  readonly crossOriginIsolated: boolean;
}

export async function runBrowserVerification(
  rawConfig: string,
  gzipWasmPath = './z3-built.wasm.gz'
): Promise<WebVerifyResult> {
  const ir = parseNginxConfig(rawConfig);
  const findings = extractFindings(ir);

  const { wasmBinary, compressedBytes, decompressedBytes } =
    await fetchAndDecompressGzipWasm(gzipWasmPath);

  const initFn = init as unknown as (opts?: {
    wasmBinary?: Uint8Array;
  }) => Promise<{ Context: (name: string) => any }>;

  const { Context } = await initFn({ wasmBinary });
  const z3 = Context('main');
  const outcomes: VerificationOutcome[] = [];

  for (const finding of findings) {
    const solver = new z3.Solver();
    solver.set('timeout', 5000);
    solver.fromString(finding.smtQuery);
    const checkRes = await solver.check();
    let rawOut = String(checkRes);

    if (checkRes === 'sat') {
      const model = solver.model();
      rawOut = `sat\n${model.toString()}`;
    } else if (checkRes === 'unknown') {
      const reason = solver.reasonUnknown();
      rawOut = `unknown\n${reason}`;
    }

    outcomes.push(normalizeSolverOutput(finding, rawOut));
  }

  const receipt = await buildAuditReceipt(rawConfig, ir, outcomes);

  return {
    receipt,
    compressedBytes,
    decompressedBytes,
    crossOriginIsolated: globalThis.crossOriginIsolated === true
  };
}
