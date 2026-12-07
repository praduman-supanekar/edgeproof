import type {
  HeaderDirective,
  InheritMode,
  LocationBlock,
  ServerBlock
} from './types.js';

export const DEFAULT_ADD_HEADER_STATUSES = new Set<number>([
  200, 201, 204, 206, 301, 302, 303, 304, 307, 308
]);

export function selectLocation(
  uri: string,
  locations: readonly LocationBlock[]
): LocationBlock | null {
  for (const loc of locations) {
    if (loc.kind === 'exact' && uri === loc.pattern) {
      return loc;
    }
  }

  let longestPrefix: LocationBlock | null = null;
  for (const loc of locations) {
    if (
      (loc.kind === 'prefix' || loc.kind === 'preferential_prefix') &&
      uri.startsWith(loc.pattern)
    ) {
      if (!longestPrefix || loc.pattern.length > longestPrefix.pattern.length) {
        longestPrefix = loc;
      }
    }
  }

  if (longestPrefix?.kind === 'preferential_prefix') {
    return longestPrefix;
  }

  for (const loc of locations) {
    if (loc.kind === 'regex_cs' && new RegExp(loc.pattern).test(uri)) {
      return loc;
    }
    if (loc.kind === 'regex_ci' && new RegExp(loc.pattern, 'i').test(uri)) {
      return loc;
    }
  }

  return longestPrefix;
}

export function effectiveHeaders(
  parentHeaders: readonly HeaderDirective[],
  childHeaders: readonly HeaderDirective[],
  inheritMode: InheritMode,
  statusCode: number
): readonly HeaderDirective[] {
  let active: readonly HeaderDirective[];
  if (inheritMode === 'off') {
    active = childHeaders;
  } else if (inheritMode === 'merge') {
    active = [...parentHeaders, ...childHeaders];
  } else {
    active = childHeaders.length > 0 ? childHeaders : parentHeaders;
  }
  return active.filter(
    (h) => h.always || DEFAULT_ADD_HEADER_STATUSES.has(statusCode)
  );
}

export function isValidFramingPolicy(
  cspFrameAncestors: string | null,
  xFrameOptions: string | null,
  trustedAncestors: readonly string[] = []
): boolean {
  if (cspFrameAncestors !== null) {
    const tokens = cspFrameAncestors.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) return false;
    if (tokens.some((t) => t === '*' || t === 'http:' || t === 'https:')) {
      return false;
    }
    if (tokens.length === 1 && tokens[0] === "'none'") {
      return true;
    }
    return tokens.every(
      (t) => t === "'self'" || trustedAncestors.includes(t)
    );
  }

  if (xFrameOptions !== null) {
    const upper = xFrameOptions.trim().toUpperCase();
    return upper === 'DENY' || upper === 'SAMEORIGIN';
  }

  return false;
}

export function resolveEffectiveHeadersForContext(
  server: ServerBlock,
  location: LocationBlock | null,
  statusCode: number
): readonly HeaderDirective[] {
  const mode: InheritMode = location?.inheritMode ?? server.inheritMode;
  return effectiveHeaders(
    server.headers,
    location?.headers ?? [],
    mode,
    statusCode
  );
}
