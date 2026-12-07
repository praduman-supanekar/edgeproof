import type {
  AuditReceipt,
  CanonicalConfigIR,
  Finding,
  SolverVerdict,
  VerificationOutcome
} from './types.js';

function hasLoneSurrogate(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function jcsCanonicalize(value: unknown): string {
  if (value === null || typeof value === 'boolean') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('JCS_INVALID_NUMBER');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') {
    if (hasLoneSurrogate(value)) {
      throw new Error('JCS_LONE_SURROGATE');
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => jcsCanonicalize(item)).join(',') + ']';
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined);
    for (const k of keys) {
      if (hasLoneSurrogate(k)) {
        throw new Error('JCS_LONE_SURROGATE_KEY');
      }
    }
    keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys.map(
      (k) => `${JSON.stringify(k)}:${jcsCanonicalize(obj[k])}`
    );
    return '{' + entries.join(',') + '}';
  }
  throw new Error('JCS_UNSUPPORTED_TYPE');
}

export async function sha256Hex(utf8Text: string): Promise<string> {
  const bytes = new TextEncoder().encode(utf8Text);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) =>
    b.toString(16).padStart(2, '0')
  ).join('');
}

export function normalizeSolverOutput(
  finding: Finding,
  rawOutput: string
): VerificationOutcome {
  const trimmed = rawOutput.trim();
  if (trimmed.includes('(error ')) {
    return {
      finding,
      verdict: 'ERROR',
      rawSolverOutput: trimmed
    };
  }

  const lines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const firstLine = lines[0] ?? '';

  if (firstLine === 'sat') {
    const modelMatch = trimmed.match(/"([^"]+)"/);
    return {
      finding,
      verdict: 'SAT',
      rawSolverOutput: trimmed,
      ...(modelMatch?.[1] !== undefined ? { counterexample: modelMatch[1] } : {})
    };
  }

  if (firstLine === 'unsat') {
    return {
      finding,
      verdict: 'UNSAT',
      rawSolverOutput: trimmed
    };
  }

  if (firstLine === 'unknown') {
    const reason = lines.slice(1).join(' ');
    return {
      finding,
      verdict: 'UNKNOWN',
      rawSolverOutput: trimmed,
      ...(reason ? { reasonUnknown: reason } : {})
    };
  }

  return {
    finding,
    verdict: 'ERROR',
    rawSolverOutput: trimmed
  };
}

export async function buildAuditReceipt(
  rawConfigText: string,
  canonicalIr: CanonicalConfigIR,
  outcomes: readonly VerificationOutcome[]
): Promise<AuditReceipt> {
  const configSha256 = await sha256Hex(rawConfigText);
  const canonicalIrJson = jcsCanonicalize(canonicalIr);
  const irSha256 = await sha256Hex(canonicalIrJson);

  const unsignedReceipt = {
    schema: 'edgeproof-receipt/v1' as const,
    configSha256,
    irSha256,
    canonicalIr,
    outcomes
  };

  const receiptSha256 = await sha256Hex(jcsCanonicalize(unsignedReceipt));

  return {
    ...unsignedReceipt,
    receiptSha256
  };
}

export function hasAnyVerdict(
  outcomes: readonly VerificationOutcome[],
  target: SolverVerdict
): boolean {
  return outcomes.some((o) => o.verdict === target);
}
