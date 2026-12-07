import { readFile, writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { init } from 'z3-solver';
import {
  buildAuditReceipt,
  extractFindings,
  normalizeSolverOutput,
  parseNginxConfig
} from '../core/index.js';
import type { VerificationOutcome } from '../core/types.js';

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    args: process.argv.slice(2),
    options: {
      out: { type: 'string', short: 'o' },
      help: { type: 'boolean', short: 'h', default: false }
    },
    allowPositionals: true
  });

  if (values.help || positionals.length === 0) {
    console.log('Usage: node dist/cli/index.js <nginx.conf> [-o receipt.json]');
    process.exitCode = values.help ? 0 : 1;
    return;
  }

  const inputPath = positionals[0]!;
  const rawConfig = await readFile(inputPath, 'utf8');
  const ir = parseNginxConfig(rawConfig);
  const findings = extractFindings(ir);

  const { Context } = await init();
  const z3 = Context('main');
  const outcomes: VerificationOutcome[] = [];

  try {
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
  } finally {
    // Clean up Emscripten pthread workers so Node exits promptly on Android/ARM64
    const maybeKill = (globalThis as { killThreads?: () => void }).killThreads;
    if (typeof maybeKill === 'function') {
      maybeKill();
    }
  }

  const receipt = await buildAuditReceipt(rawConfig, ir, outcomes);
  const formatted = JSON.stringify(receipt, null, 2);

  if (values.out) {
    await writeFile(values.out, formatted, 'utf8');
  } else {
    console.log(formatted);
  }
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
