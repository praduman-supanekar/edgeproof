# Security Policy

## Reporting a Vulnerability
EdgeProof runs locally in the user's environment (CLI or browser) without transmitting configuration files to a backend server. If you discover a security flaw in the parser, SMT-LIB2 encoder, receipt canonicalization, or browser CSP/isolation headers, please report it responsibly via GitHub Issues or direct contact on the repository profile.

## Scope & Limitations
- Static policy analysis reports `SAT`, `UNSAT`, or `UNKNOWN` relative to the modeled Nginx subset and documented assumptions.
- Audit receipts provide content integrity and offline reproducibility digests, not cryptographic signatures or independently checkable formal proof objects.
