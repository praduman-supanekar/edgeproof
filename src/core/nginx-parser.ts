import type {
  CanonicalConfigIR,
  HeaderDirective,
  InheritMode,
  LocationBlock,
  LocationKind,
  ServerBlock
} from './types.js';

function stripComments(input: string): string {
  const lines = input.split(/\r?\n/);
  return lines
    .map((line) => {
      let inSingle = false;
      let inDouble = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i] ?? '';
        const prev = i > 0 ? line[i - 1] ?? '' : '';
        if (ch === "'" && !inDouble && prev !== '\\') inSingle = !inSingle;
        else if (ch === '"' && !inSingle && prev !== '\\') inDouble = !inDouble;
        else if (ch === '#' && !inSingle && !inDouble) {
          return line.slice(0, i);
        }
      }
      return line;
    })
    .join('\n');
}

function tokenize(text: string): string[] {
  const tokens: string[] = [];
  let cur = '';
  let quote: "'" | '"' | null = null;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? '';
    const prev = i > 0 ? text[i - 1] ?? '' : '';

    if (quote !== null) {
      if (ch === quote && prev !== '\\') {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }

    if (/\s/.test(ch)) {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = '';
      }
      continue;
    }

    if (ch === '{' || ch === '}' || ch === ';') {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = '';
      }
      tokens.push(ch);
      continue;
    }

    cur += ch;
  }

  if (quote !== null) {
    throw new Error('PARSE_UNTERMINATED_QUOTE');
  }
  if (cur.length > 0) {
    tokens.push(cur);
  }
  return tokens;
}

function parseInheritMode(val: string, warnings: string[]): InheritMode {
  if (val === 'on' || val === 'off' || val === 'merge') return val;
  warnings.push(`Unsupported add_header_inherit value "${val}"; defaulting to "on".`);
  return 'on';
}

function parseHeaderDirective(args: readonly string[], warnings: string[]): HeaderDirective | null {
  if (args.length < 2) {
    warnings.push(`Ignored malformed add_header directive: ${args.join(' ')}`);
    return null;
  }
  const name = args[0] ?? '';
  const last = args[args.length - 1] ?? '';
  const hasAlways = last === 'always';
  const valueParts = hasAlways ? args.slice(1, -1) : args.slice(1);
  const value = valueParts.join(' ');
  if (!name || !value) {
    warnings.push(`Ignored empty add_header name/value: ${args.join(' ')}`);
    return null;
  }
  return { name, value, always: hasAlways };
}

function parseLocationSpec(specTokens: readonly string[]): { kind: LocationKind; pattern: string } {
  if (specTokens.length === 1) {
    return { kind: 'prefix', pattern: specTokens[0] ?? '/' };
  }
  const mod = specTokens[0] ?? '';
  const pat = specTokens.slice(1).join(' ');
  if (mod === '=') return { kind: 'exact', pattern: pat };
  if (mod === '^~') return { kind: 'preferential_prefix', pattern: pat };
  if (mod === '~') return { kind: 'regex_cs', pattern: pat };
  if (mod === '~*') return { kind: 'regex_ci', pattern: pat };
  return { kind: 'prefix', pattern: specTokens.join(' ') };
}

export function parseNginxConfig(rawConfig: string): CanonicalConfigIR {
  const cleaned = stripComments(rawConfig);
  const tokens = tokenize(cleaned);
  const servers: ServerBlock[] = [];
  const warnings: string[] = [];

  let idx = 0;
  let locCounter = 0;

  function readStatement(): string[] {
    const stmt: string[] = [];
    while (idx < tokens.length) {
      const tok = tokens[idx] ?? '';
      idx++;
      if (tok === ';') return stmt;
      if (tok === '{' || tok === '}') {
        throw new Error(`PARSE_UNEXPECTED_TOKEN: unexpected "${tok}" in statement`);
      }
      stmt.push(tok);
    }
    throw new Error('PARSE_MISSING_SEMICOLON');
  }

  function parseLocation(kind: LocationKind, pattern: string): LocationBlock {
    locCounter += 1;
    const id = `loc_${locCounter}`;
    const headers: HeaderDirective[] = [];
    let inheritMode: InheritMode | undefined;

    while (idx < tokens.length) {
      const tok = tokens[idx] ?? '';
      if (tok === '}') {
        idx++;
        return {
          id,
          kind,
          pattern,
          headers,
          ...(inheritMode !== undefined ? { inheritMode } : {})
        };
      }
      const stmt = readStatement();
      const dir = stmt[0] ?? '';
      if (dir === 'add_header') {
        const parsed = parseHeaderDirective(stmt.slice(1), warnings);
        if (parsed) headers.push(parsed);
      } else if (dir === 'add_header_inherit') {
        inheritMode = parseInheritMode(stmt[1] ?? 'on', warnings);
      }
    }
    throw new Error(`PARSE_UNCLOSED_LOCATION: ${pattern}`);
  }

  function parseServer(): ServerBlock {
    let serverName = '_';
    const headers: HeaderDirective[] = [];
    let inheritMode: InheritMode = 'on';
    const locations: LocationBlock[] = [];

    while (idx < tokens.length) {
      const tok = tokens[idx] ?? '';
      if (tok === '}') {
        idx++;
        return { serverName, headers, inheritMode, locations };
      }
      if (tok === 'location') {
        idx++;
        const specTokens: string[] = [];
        let foundBrace = false;
        while (idx < tokens.length) {
          const cur = tokens[idx] ?? '';
          idx++;
          if (cur === '{') {
            foundBrace = true;
            break;
          }
          if (cur === ';') {
            throw new Error('PARSE_UNEXPECTED_SEMICOLON_IN_LOCATION');
          }
          specTokens.push(cur);
        }
        if (!foundBrace || specTokens.length === 0) {
          throw new Error('PARSE_INVALID_LOCATION_HEADER');
        }
        const spec = parseLocationSpec(specTokens);
        locations.push(parseLocation(spec.kind, spec.pattern));
        continue;
      }

      const stmt = readStatement();
      const dir = stmt[0] ?? '';
      if (dir === 'server_name') {
        serverName = stmt.slice(1).join(' ') || '_';
      } else if (dir === 'add_header') {
        const parsed = parseHeaderDirective(stmt.slice(1), warnings);
        if (parsed) headers.push(parsed);
      } else if (dir === 'add_header_inherit') {
        inheritMode = parseInheritMode(stmt[1] ?? 'on', warnings);
      }
    }
    throw new Error('PARSE_UNCLOSED_SERVER');
  }

  while (idx < tokens.length) {
    const tok = tokens[idx] ?? '';
    if (tok === 'server') {
      idx++;
      const openBrace = tokens[idx] ?? '';
      if (openBrace !== '{') {
        throw new Error('PARSE_EXPECTED_SERVER_BRACE');
      }
      idx++;
      servers.push(parseServer());
    } else if (tok === 'events' || tok === 'http') {
      idx++;
      const openBrace = tokens[idx] ?? '';
      if (openBrace !== '{') {
        throw new Error(`PARSE_EXPECTED_BRACE_AFTER_${tok.toUpperCase()}`);
      }
      idx++;
      let depth = 1;
      while (idx < tokens.length && depth > 0) {
        const cur = tokens[idx] ?? '';
        idx++;
        if (cur === '{') depth++;
        else if (cur === '}') depth--;
      }
      if (depth !== 0) {
        throw new Error(`PARSE_UNCLOSED_BLOCK_${tok.toUpperCase()}`);
      }
    } else {
      readStatement();
    }
  }

  return {
    version: 'edgeproof-ir/v1',
    servers,
    warnings
  };
}
