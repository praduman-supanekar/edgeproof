import type { CanonicalConfigIR, Finding } from './types.js';
import { isValidFramingPolicy, resolveEffectiveHeadersForContext } from './semantics.js';

function escapeSmtString(s: string): string {
  return s.replace(/\\/g, '\\\\').replace(/"/g, '""');
}

export function buildCorsBypassQuery(allowedOriginPattern: string): string {
  const safePat = escapeSmtString(allowedOriginPattern);
  return [
    '(set-option :timeout 5000)',
    '(declare-const origin String)',
    `(assert (str.in_re origin (re.++ (str.to_re "https://") (re.* re.allchar) (str.to_re "${safePat}"))))`,
    '(assert (not (= origin "https://example.com")))',
    '(assert (not (= origin "https://app.example.com")))',
    '(assert (str.prefixof "https://evil" origin))',
    '(check-sat)',
    '(get-model)'
  ].join('\n');
}

export function extractFindings(ir: CanonicalConfigIR): readonly Finding[] {
  const findings: Finding[] = [];

  for (const server of ir.servers) {
    const scopeBase = `server:${server.serverName}`;
    const rootHeaders = resolveEffectiveHeadersForContext(server, null, 200);

    const corsHeader = rootHeaders.find(
      (h) => h.name.toLowerCase() === 'access-control-allow-origin'
    );
    if (corsHeader) {
      if (corsHeader.value.trim() === '*' || corsHeader.value.includes('$http_origin')) {
        findings.push({
          invariant: 'INV-01-CORS-WILDCARD-OR-REFLECT',
          severity: 'HIGH',
          scope: scopeBase,
          message: `Overly permissive Access-Control-Allow-Origin "${corsHeader.value}".`,
          smtQuery: buildCorsBypassQuery(server.serverName === '_' ? 'example.com' : server.serverName)
        });
      }
    }

    const cspHeader = rootHeaders.find(
      (h) => h.name.toLowerCase() === 'content-security-policy'
    );
    if (!cspHeader) {
      findings.push({
        invariant: 'INV-02-MISSING-CSP',
        severity: 'MEDIUM',
        scope: scopeBase,
        message: 'Missing Content-Security-Policy header on status 200.',
        smtQuery: '(check-sat)'
      });
    } else if (/unsafe-inline|unsafe-eval|\*/i.test(cspHeader.value)) {
      findings.push({
        invariant: 'INV-03-UNSAFE-CSP-SOURCES',
        severity: 'HIGH',
        scope: scopeBase,
        message: `CSP contains potentially unsafe source tokens: "${cspHeader.value}".`,
        smtQuery: '(check-sat)'
      });
    }

    const xfoHeader = rootHeaders.find(
      (h) => h.name.toLowerCase() === 'x-frame-options'
    );
    const frameAncestorsMatch = cspHeader?.value.match(/frame-ancestors\s+([^;]+)/i);
    const cspFrameAncestors = frameAncestorsMatch?.[1]?.trim() ?? null;
    const xFrameOptions = xfoHeader?.value ?? null;
    if (!isValidFramingPolicy(cspFrameAncestors, xFrameOptions)) {
      findings.push({
        invariant: 'INV-04-FRAMING-POLICY',
        severity: 'MEDIUM',
        scope: scopeBase,
        message: 'Clickjacking / framing policy is missing or not fail-closed.',
        smtQuery: '(check-sat)'
      });
    }

    const setCookieHeaders = rootHeaders.filter(
      (h) => h.name.toLowerCase() === 'set-cookie'
    );
    for (const cookie of setCookieHeaders) {
      const lower = cookie.value.toLowerCase();
      if (!lower.includes('httponly') || !lower.includes('samesite')) {
        findings.push({
          invariant: 'INV-05-COOKIE-FLAGS',
          severity: 'MEDIUM',
          scope: scopeBase,
          message: `Cookie missing HttpOnly or SameSite flags: "${cookie.value}".`,
          smtQuery: '(check-sat)'
        });
      }
    }

    for (const loc of server.locations) {
      const locScope = `${scopeBase} > location(${loc.kind} ${loc.pattern})`;
      const locEffective = resolveEffectiveHeadersForContext(server, loc, 200);
      const hadParentSecHeader = rootHeaders.some((h) =>
        ['content-security-policy', 'x-frame-options', 'strict-transport-security'].includes(
          h.name.toLowerCase()
        )
      );
      const hasChildSecHeader = locEffective.some((h) =>
        ['content-security-policy', 'x-frame-options', 'strict-transport-security'].includes(
          h.name.toLowerCase()
        )
      );
      if (hadParentSecHeader && !hasChildSecHeader) {
        findings.push({
          invariant: 'INV-06-HEADER-INHERITANCE-DROP',
          severity: 'HIGH',
          scope: locScope,
          message: 'Child location drops inherited security headers due to Nginx add_header override/off semantics.',
          smtQuery: '(check-sat)'
        });
      }
    }
  }

  return findings;
}
