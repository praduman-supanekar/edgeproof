export type LocationKind =
  | 'exact'
  | 'preferential_prefix'
  | 'prefix'
  | 'regex_cs'
  | 'regex_ci';

export interface LocationBlock {
  readonly id: string;
  readonly kind: LocationKind;
  readonly pattern: string;
  readonly headers: readonly HeaderDirective[];
  readonly inheritMode?: InheritMode;
}

export interface HeaderDirective {
  readonly name: string;
  readonly value: string;
  readonly always: boolean;
}

export type InheritMode = 'on' | 'off' | 'merge';

export interface ServerBlock {
  readonly serverName: string;
  readonly headers: readonly HeaderDirective[];
  readonly inheritMode: InheritMode;
  readonly locations: readonly LocationBlock[];
}

export interface CanonicalConfigIR {
  readonly version: 'edgeproof-ir/v1';
  readonly servers: readonly ServerBlock[];
  readonly warnings: readonly string[];
}

export type InvariantId =
  | 'INV-01-CORS-WILDCARD-OR-REFLECT'
  | 'INV-02-MISSING-CSP'
  | 'INV-03-UNSAFE-CSP-SOURCES'
  | 'INV-04-FRAMING-POLICY'
  | 'INV-05-COOKIE-FLAGS'
  | 'INV-06-HEADER-INHERITANCE-DROP';

export interface Finding {
  readonly invariant: InvariantId;
  readonly severity: 'HIGH' | 'MEDIUM' | 'LOW';
  readonly scope: string;
  readonly message: string;
  readonly smtQuery: string;
}

export type SolverVerdict = 'SAT' | 'UNSAT' | 'UNKNOWN' | 'ERROR';

export interface VerificationOutcome {
  readonly finding: Finding;
  readonly verdict: SolverVerdict;
  readonly rawSolverOutput: string;
  readonly counterexample?: string;
  readonly reasonUnknown?: string;
}

export interface AuditReceipt {
  readonly schema: 'edgeproof-receipt/v1';
  readonly configSha256: string;
  readonly irSha256: string;
  readonly canonicalIr: CanonicalConfigIR;
  readonly outcomes: readonly VerificationOutcome[];
  readonly receiptSha256: string;
}
