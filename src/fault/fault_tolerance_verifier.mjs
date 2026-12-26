// Role: Quarkus & Helidon MicroProfile Fault Tolerance Timeout & Thread Bulkhead Leak Verifier
// Flow: Inspect Java/Kotlin AST and Fault Tolerance annotations -> detect missing fallbacks and raw exception leakage, unbounded bulkhead queues, retry amplification on auth failures and infinite retries, and telemetry cardinality injection -> generate findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering MicroProfile Fault Tolerance 4.x/5.x, SmallRye, Quarkus, and Oracle Helidon

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const FAULT_TOLERANCE_RULES = {
  MISSING_FALLBACK: {
    ruleId: 'FAULT-SEC-001',
    cwe: 'CWE-755',
    name: 'Missing Fallback Method or Raw Exception Leakage in Fault Tolerance',
    severity: 'HIGH',
    description: 'Detects @Fallback annotations lacking a valid fallback method or FallbackHandler class, or fallback methods and Helidon .fallback(...) handlers leaking raw exception messages, stack traces, or re-throwing unhandled internal exceptions.'
  },
  BULKHEAD_QUEUE_EXHAUSTION: {
    ruleId: 'FAULT-SEC-002',
    cwe: 'CWE-400',
    name: 'Thread Pool Bulkhead Queue Exhaustion Without Rejection Handler',
    severity: 'HIGH',
    description: 'Detects @Bulkhead configured with excessively large waiting task queue capacities (> 1000), @Asynchronous + @Bulkhead omitting bounded waitingTaskQueue, or Helidon Bulkhead.builder().queueLength(> 1000) without a rejection fallback, risking thread starvation and OOM.'
  },
  RETRY_AMPLIFICATION: {
    ruleId: 'FAULT-SEC-003',
    cwe: 'CWE-390',
    name: 'Infinite or Unbounded Retry Loops on Security Authorization Failures',
    severity: 'HIGH',
    description: 'Detects @Retry annotations configured on security-sensitive methods without abortOn, or infinite/excessive retry loops (maxRetries = -1 or > 100) in annotations, Helidon Retry.builder(), or MicroProfile configuration.'
  },
  METRICS_CARDINALITY_INJECTION: {
    ruleId: 'FAULT-SEC-004',
    cwe: 'CWE-117',
    name: 'Unbounded Circuit Breaker Metrics Tag & Telemetry Cardinality Injection',
    severity: 'MEDIUM',
    description: 'Detects dynamic user input or untrusted client request data interpolated into @CircuitBreaker / @CircuitBreakerName names or SmallRye/Helidon/Micrometer telemetry .tag() / .withTag() calls, causing metric cardinality explosion.'
  }
};

const SECURITY_METHOD_RE = /(?:authenticate|login|validateToken|authorize|checkPermission|verifySignature)/i;
const REQUEST_CALL_RE = /\b(?:getHeader|getHeaders|getParameter|getParameterMap|getParameterValues|getQueryString|getRequestURI|getRequestURL|getPathInfo|getRemoteAddr|getRemoteHost|getCookies|getCookie|queryParam|pathParam|headerParam|firstHeader)\s*\(/i;
const REQUEST_OBJECT_RE = /\b(?:request|req|httpRequest|httpServletRequest|serverRequest|routingContext|httpHeaders|queryParams|pathParams)\b/i;
const UNTRUSTED_IDENT_RE = /^(?:request|req|httpRequest|httpServletRequest|serverRequest|routingContext|ctx|exchange|headers|params|query|userId|tenantId|clientId|sessionId|userInput|remoteAddr|requestUri|uri|path|headerValue|paramValue)$/i;
const SECURITY_RETHROW_EXCEPTION_RE = /\b(?:AccessDeniedException|AuthenticationException|SecurityException|AuthorizationException|ForbiddenException|UnauthorizedException)\b/;
const RAW_THROW_EXCEPTION_NAMES = new Set([
  'RuntimeException',
  'Exception',
  'Throwable',
  'IllegalStateException',
  'IllegalArgumentException',
  'CompletionException',
  'UncheckedIOException'
]);
const EXCEPTION_PARAM_TYPE_RE = /(?:Throwable|Exception|Error)/i;
const EXCEPTION_PARAM_NAME_RE = /^(?:e|ex|err|exc|throwable|exception|failure|cause)$/i;
const EXEC_CONTEXT_TYPE_RE = /ExecutionContext/i;
const EXEC_CONTEXT_NAME_RE = /^(?:ctx|context|executionContext)$/i;

/**
 * Strip comments and produce a companion string-masked buffer while preserving line numbers.
 */
function stripCommentsAndStrings(source) {
  if (!source) return { cleanCode: '', codeWithoutStrings: '' };

  const len = source.length;
  const cleanChars = new Array(len);
  const maskedChars = new Array(len);
  let i = 0;

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : '';

    // Line comment
    if (ch === '/' && next === '/') {
      while (i < len && source[i] !== '\n') {
        cleanChars[i] = source[i] === '\r' ? '\r' : ' ';
        maskedChars[i] = cleanChars[i];
        i++;
      }
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      cleanChars[i] = ' ';
      maskedChars[i] = ' ';
      i++;
      cleanChars[i] = ' ';
      maskedChars[i] = ' ';
      i++;
      while (i < len) {
        if (source[i] === '*' && i + 1 < len && source[i + 1] === '/') {
          cleanChars[i] = ' ';
          maskedChars[i] = ' ';
          i++;
          cleanChars[i] = ' ';
          maskedChars[i] = ' ';
          i++;
          break;
        }
        const c = source[i] === '\n' || source[i] === '\r' ? source[i] : ' ';
        cleanChars[i] = c;
        maskedChars[i] = c;
        i++;
      }
      continue;
    }

    // Triple-quoted string (Java text block / Kotlin raw string)
    if (ch === '"' && next === '"' && i + 2 < len && source[i + 2] === '"') {
      for (let k = 0; k < 3; k++) {
        cleanChars[i] = '"';
        maskedChars[i] = '"';
        i++;
      }
      while (i < len) {
        if (source[i] === '"' && i + 2 < len && source[i + 1] === '"' && source[i + 2] === '"') {
          for (let k = 0; k < 3; k++) {
            cleanChars[i] = '"';
            maskedChars[i] = '"';
            i++;
          }
          break;
        }
        cleanChars[i] = source[i];
        maskedChars[i] = source[i] === '\n' || source[i] === '\r' ? source[i] : ' ';
        i++;
      }
      continue;
    }

    // Double-quoted string
    if (ch === '"') {
      cleanChars[i] = '"';
      maskedChars[i] = '"';
      i++;
      while (i < len) {
        const sc = source[i];
        cleanChars[i] = sc;
        maskedChars[i] = sc === '\n' || sc === '\r' ? sc : (sc === '"' ? '"' : ' ');
        i++;
        if (sc === '\\' && i < len) {
          cleanChars[i] = source[i];
          maskedChars[i] = source[i] === '\n' || source[i] === '\r' ? source[i] : ' ';
          i++;
          continue;
        }
        if (sc === '"') break;
      }
      continue;
    }

    // Single-quoted char literal
    if (ch === '\'') {
      cleanChars[i] = '\'';
      maskedChars[i] = '\'';
      i++;
      while (i < len) {
        const sc = source[i];
        cleanChars[i] = sc;
        maskedChars[i] = sc === '\n' || sc === '\r' ? sc : (sc === '\'' ? '\'' : ' ');
        i++;
        if (sc === '\\' && i < len) {
          cleanChars[i] = source[i];
          maskedChars[i] = source[i] === '\n' || source[i] === '\r' ? source[i] : ' ';
          i++;
          continue;
        }
        if (sc === '\'') break;
      }
      continue;
    }

    cleanChars[i] = ch;
    maskedChars[i] = ch;
    i++;
  }

  return {
    cleanCode: cleanChars.join(''),
    codeWithoutStrings: maskedChars.join('')
  };
}

/**
 * Convert 0-based string index to 1-based line and column.
 */
function indexToLineCol(text, index) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === '\n') {
      line++;
      lastNl = i;
    }
  }
  return { line, col: index - lastNl };
}

/**
 * Convert 1-based line number to starting 0-based character index in text.
 */
function lineToStartIndex(text, targetLine) {
  if (targetLine <= 1) return 0;
  let line = 1;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '\n') {
      line++;
      if (line === targetLine) return i + 1;
    }
  }
  return text.length;
}

/**
 * Extract balanced delimiter span (e.g. (...) or {...}) starting at openIdx, skipping quoted strings.
 */
function extractBalancedSpan(text, openIdx, openCh = '(', closeCh = ')') {
  if (openIdx < 0 || openIdx >= text.length || text[openIdx] !== openCh) return null;
  let depth = 0;
  let i = openIdx;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"' || ch === '\'') {
      const q = ch;
      i++;
      while (i < text.length) {
        if (text[i] === '\\') {
          i += 2;
          continue;
        }
        if (text[i] === q) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === openCh) depth++;
    else if (ch === closeCh) {
      depth--;
      if (depth === 0) {
        return {
          content: text.slice(openIdx + 1, i),
          full: text.slice(openIdx, i + 1),
          startIdx: openIdx,
          endIdx: i
        };
      }
    }
    i++;
  }
  return null;
}

/**
 * Split top-level comma-separated arguments respecting nested delimiters and strings.
 */
function splitTopLevelArgs(argStr) {
  const parts = [];
  let cur = '';
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let i = 0;

  while (i < argStr.length) {
    const ch = argStr[i];
    if (ch === '"' || ch === '\'') {
      const q = ch;
      cur += ch;
      i++;
      while (i < argStr.length) {
        const sc = argStr[i];
        cur += sc;
        i++;
        if (sc === '\\' && i < argStr.length) {
          cur += argStr[i];
          i++;
          continue;
        }
        if (sc === q) break;
      }
      continue;
    }
    if (ch === '(') depthParen++;
    else if (ch === ')') depthParen = Math.max(0, depthParen - 1);
    else if (ch === '{') depthBrace++;
    else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
    else if (ch === '[') depthBracket++;
    else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);

    if (ch === ',' && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
      if (cur.trim()) parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
    i++;
  }

  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

/**
 * Serialize JavaParser / KotlinParser AST nodes back into normalized expression text.
 */
function astToText(node) {
  if (node === null || node === undefined) return '';
  if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean') return String(node);
  if (typeof node !== 'object') return '';
  if (node.value !== undefined && !node.type) return String(node.value);

  switch (node.type) {
    case 'Literal':
      return node.raw !== undefined ? String(node.raw) : String(node.value);
    case 'Identifier':
      return node.name || '';
    case 'UnaryExpression':
      return node.prefix === false
        ? `${astToText(node.argument)}${node.operator}`
        : `${node.operator}${astToText(node.argument)}`;
    case 'BinaryExpression':
    case 'AssignmentExpression':
      return `${astToText(node.left)} ${node.operator} ${astToText(node.right)}`;
    case 'MemberSelect':
      return `${astToText(node.object)}.${node.property}`;
    case 'MethodInvocation': {
      const recv = node.object ? `${astToText(node.object)}.` : '';
      const args = (node.arguments || []).map(astToText).join(', ');
      return `${recv}${node.methodName || ''}(${args})`;
    }
    case 'MethodReference':
      return `${astToText(node.target)}::${node.methodName || ''}`;
    case 'NewClass':
      return `new ${node.className || ''}(${(node.arguments || []).map(astToText).join(', ')})`;
    case 'NewArray':
      return `{${(node.elements || []).map(astToText).join(', ')}}`;
    case 'CastExpression':
      return `(${node.castType || ''}) ${astToText(node.expression)}`;
    case 'Lambda': {
      const params = (node.parameters || []).map(p => p.name || '').join(', ');
      return `(${params}) -> ${astToText(node.body)}`;
    }
    case 'ReturnStatement':
      return `return ${astToText(node.argument || node.expression)}`;
    case 'ThrowStatement':
      return `throw ${astToText(node.argument)}`;
    case 'ExpressionStatement':
      return astToText(node.expression);
    case 'BlockStatement':
      return `{ ${(node.statements || []).map(astToText).join('; ')} }`;
    default:
      if (node.value !== undefined) return String(node.value);
      if (node.name !== undefined) return String(node.name);
      return '';
  }
}

/**
 * Parse annotation arguments from AST node and/or clean source span into named & positional entries.
 */
function parseAnnotationArgs(ann, cleanCode) {
  const named = new Map();
  const positional = [];
  let rawText = '';

  const astArgs = Array.isArray(ann?.arguments) ? ann.arguments : [];
  if (astArgs.length > 0) {
    rawText = astArgs.map(astToText).join(', ');
  }

  // Also extract exact source span if available to capture multiline or Kotlin quirks accurately
  if (cleanCode && ann?.line) {
    const startIdx = lineToStartIndex(cleanCode, ann.line);
    const shortName = (ann.name || '').split('.').pop();
    if (shortName) {
      const slice = cleanCode.slice(startIdx, startIdx + 2000);
      const annoMatch = slice.match(new RegExp(`@(?:[\\w.]+:)?(?:[\\w.]+\\.)?${shortName}\\b`));
      if (annoMatch) {
        let afterIdx = startIdx + annoMatch.index + annoMatch[0].length;
        while (afterIdx < cleanCode.length && /\s/.test(cleanCode[afterIdx])) afterIdx++;
        if (cleanCode[afterIdx] === '(') {
          const span = extractBalancedSpan(cleanCode, afterIdx, '(', ')');
          if (span) {
            rawText = span.content;
          }
        }
      }
    }
  }

  if (rawText.trim()) {
    const parts = splitTopLevelArgs(rawText);
    for (let idx = 0; idx < parts.length; idx++) {
      const part = parts[idx];
      const eqIdx = findTopLevelEquals(part);
      const astNode = astArgs[idx] || null;
      if (eqIdx > 0) {
        const key = part.slice(0, eqIdx).trim();
        const val = part.slice(eqIdx + 1).trim();
        named.set(key, { raw: val, node: astNode });
      } else {
        positional.push({ raw: part, node: astNode });
      }
    }
  }

  return { named, positional, rawText };
}

function findTopLevelEquals(str) {
  let depth = 0;
  let inQuote = null;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (inQuote) {
      if (ch === '\\') { i++; continue; }
      if (ch === inQuote) inQuote = null;
      continue;
    }
    if (ch === '"' || ch === '\'') { inQuote = ch; continue; }
    if ('({['.includes(ch)) depth++;
    else if (')}]'.includes(ch)) depth = Math.max(0, depth - 1);
    else if (ch === '=' && depth === 0 && str[i + 1] !== '=' && str[i - 1] !== '!' && str[i - 1] !== '<' && str[i - 1] !== '>') {
      return i;
    }
  }
  return -1;
}

/**
 * Evaluate integer literals (including negative unary expressions, underscores, MAX_VALUE).
 */
function evaluateNumericValue(rawText, node = null) {
  if (node) {
    if (node.type === 'AssignmentExpression' && node.right) {
      return evaluateNumericValue(astToText(node.right), node.right);
    }
    if (node.type === 'UnaryExpression' && node.operator === '-' && node.argument) {
      const inner = evaluateNumericValue(astToText(node.argument), node.argument);
      return inner !== null ? -inner : null;
    }
    if (node.type === 'Literal' && (typeof node.value === 'number' || /^-?[\d_]+[lL]?$/.test(String(node.value)))) {
      const cleaned = String(node.value).replace(/[_lL]/g, '');
      const parsed = Number.parseInt(cleaned, 10);
      return Number.isNaN(parsed) ? null : parsed;
    }
    if (node.type === 'Identifier' && /^-?[\d_]+[lL]?$/.test(node.name || '')) {
      const parsed = Number.parseInt(node.name.replace(/[_lL]/g, ''), 10);
      return Number.isNaN(parsed) ? null : parsed;
    }
  }

  if (typeof rawText !== 'string') return null;
  const trimmed = rawText.trim();
  if (/^(?:Integer|Int|Long)\.MAX_VALUE$/.test(trimmed)) return Infinity;
  const cleaned = trimmed.replace(/\s+/g, '').replace(/[_lL]/g, '');
  if (/^-?\d+$/.test(cleaned)) {
    const parsed = Number.parseInt(cleaned, 10);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

function unquoteStringLiteral(raw) {
  if (!raw) return '';
  const trimmed = raw.trim();
  if (trimmed.startsWith('"""') && trimmed.endsWith('"""') && trimmed.length >= 6) {
    return trimmed.slice(3, -3);
  }
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith('\'') && trimmed.endsWith('\''))) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isSimpleStaticStringLiteral(raw, node = null) {
  const txt = (raw || astToText(node)).trim();
  if (!txt) return false;
  if (txt.includes('+') && node?.type === 'BinaryExpression') {
    return isSimpleStaticStringLiteral('', node.left) && isSimpleStaticStringLiteral('', node.right);
  }
  if (/^"(?:[^"\\$]|\\.)*"$/.test(txt)) return true;
  if (/^'(?:[^'\\$]|\\.)*'$/.test(txt)) return true;
  if (/^"""[\s\S]*"""$/.test(txt) && !/\$\{?[a-zA-Z_]/.test(txt)) return true;
  return false;
}

function walkAst(node, visitor, parent = null) {
  if (!node || typeof node !== 'object') return;
  if (visitor(node, parent) === false) return;
  for (const key of Object.keys(node)) {
    const val = node[key];
    if (Array.isArray(val)) {
      for (const item of val) {
        if (item && typeof item === 'object') walkAst(item, visitor, node);
      }
    } else if (val && typeof val === 'object') {
      walkAst(val, visitor, node);
    }
  }
}

export class FaultToleranceVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST and semantic verification for MicroProfile Fault Tolerance in Quarkus & Helidon
   */
  auditAst(ast, filename = 'FaultToleranceService.java', source = '') {
    const findings = [];
    if (!ast && !source) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const { cleanCode, codeWithoutStrings } = stripCommentsAndStrings(source);
    const cleanLines = cleanCode ? cleanCode.split(/\r?\n/) : [];
    const seenKeys = new Set();

    const reportFinding = (rule, line = 1, col = 1, snippet = '', message = '', remediation = '') => {
      const safeLine = Math.max(1, line || 1);
      const dedupKey = `${rule.ruleId}:${safeLine}`;
      if (seenKeys.has(dedupKey)) return;
      seenKeys.add(dedupKey);
      findings.push({
        ruleId: rule.ruleId,
        cwe: rule.cwe,
        name: rule.name,
        severity: rule.severity,
        filename,
        line: safeLine,
        col: col || 1,
        snippet: (snippet || lines[safeLine - 1]?.trim() || '').trim(),
        message,
        remediation
      });
    };

    const dynamicParams = new Set();
    const dynamicVars = new Set();
    const referencedFallbackNames = new Set();
    const fallbackHandlerClasses = new Set();
    const methodsByName = new Map();

    const hasUntrustedExpr = (node, exprText = '') => {
      const txt = exprText || astToText(node);
      if (!txt) return false;
      if (REQUEST_CALL_RE.test(txt)) return true;
      if (REQUEST_OBJECT_RE.test(txt)) return true;
      if (/\$\{?([a-zA-Z_][\w.]*)/.test(txt)) {
        const matches = [...txt.matchAll(/\$\{?([a-zA-Z_]\w*)/g)];
        for (const m of matches) {
          const ident = m[1];
          if (dynamicParams.has(ident) || dynamicVars.has(ident) || UNTRUSTED_IDENT_RE.test(ident) || REQUEST_OBJECT_RE.test(ident)) {
            return true;
          }
        }
        // Any Kotlin template inside telemetry tag or circuit breaker name with method call/property
        if (/\$\{[^}]+\}/.test(txt)) return true;
      }

      let found = false;
      if (node && typeof node === 'object') {
        walkAst(node, (n) => {
          if (found) return false;
          if (n.type === 'Identifier' && n.name) {
            if (dynamicParams.has(n.name) || dynamicVars.has(n.name) || UNTRUSTED_IDENT_RE.test(n.name) || REQUEST_OBJECT_RE.test(n.name)) {
              found = true;
              return false;
            }
          }
          if (n.type === 'MethodInvocation') {
            const mName = n.methodName || n.name || '';
            const objTxt = astToText(n.object);
            if (/^(?:getHeader|getHeaders|getParameter|getParameterMap|getQueryString|getRequestURI|getRequestURL|getPathInfo|getRemoteAddr|queryParam|pathParam|headerParam|firstHeader)$/i.test(mName)) {
              found = true;
              return false;
            }
            if (REQUEST_OBJECT_RE.test(objTxt)) {
              found = true;
              return false;
            }
          }
        });
      } else {
        for (const id of [...dynamicParams, ...dynamicVars]) {
          if (new RegExp(`\\b${id}\\b`).test(txt)) return true;
        }
      }
      return found;
    };

    const isDynamicCircuitBreakerName = (rawVal, argNode) => {
      const txt = (rawVal || astToText(argNode)).trim();
      if (!txt) return false;
      if (isSimpleStaticStringLiteral(txt, argNode)) return false;

      // Dynamic template interpolation in Kotlin strings: "cb-$tenantId" or "cb-${req.header}"
      if (/^["']/.test(txt) && /\$\{?[a-zA-Z_]/.test(txt)) return true;

      // Concatenation with non-literal expression or untrusted source
      if (txt.includes('+') || argNode?.type === 'BinaryExpression') {
        if (!isSimpleStaticStringLiteral(txt, argNode)) return true;
      }

      if (hasUntrustedExpr(argNode, txt)) return true;

      // Non-literal identifier (unless UPPER_SNAKE_CASE constant)
      if (/^[a-zA-Z_][\w.]*$/.test(txt) && !/^[A-Z][A-Z0-9_]*$/.test(txt)) {
        return true;
      }

      // Method invocation used as breaker name
      if (/[a-zA-Z_]\w*\s*\(/.test(txt)) return true;

      return false;
    };

    // Pass 1: Index parameters, tainted vars, fallback method references, and FallbackHandler classes
    if (ast) {
      walkAst(ast, (node) => {
        if (node.type === 'TypeDeclaration') {
          const impls = Array.isArray(node.implements) ? node.implements.map(String) : [];
          const superCls = node.superClass ? String(node.superClass) : '';
          const typeLine = cleanLines[(node.line || 1) - 1] || '';
          if (impls.some(i => /FallbackHandler/i.test(i)) || /FallbackHandler/i.test(superCls) || /FallbackHandler/i.test(typeLine)) {
            if (node.name) fallbackHandlerClasses.add(node.name);
          }
        }

        if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
          if (node.name) methodsByName.set(node.name, node);
          for (const p of (node.parameters || [])) {
            const pName = typeof p === 'string' ? p : (p.name || '');
            const pType = typeof p === 'string' ? '' : (p.paramType || p.type || '');
            const pAnns = (p.annotations || []).map(a => a.name || a).join(' ');
            if (
              UNTRUSTED_IDENT_RE.test(pName) ||
              REQUEST_OBJECT_RE.test(pType) ||
              /HttpServletRequest|ServerRequest|HttpServerRequest|RoutingContext|HttpHeaders|UriInfo/i.test(pType) ||
              /HeaderParam|QueryParam|PathParam|CookieParam|RequestParam|RequestHeader|PathVariable/i.test(pAnns)
            ) {
              if (pName) dynamicParams.add(pName);
            }
          }
          for (const ann of (node.annotations || [])) {
            const annName = typeof ann === 'string' ? ann : (ann.name || ann.typeName || '');
            if (annName === 'Fallback' || annName.endsWith('.Fallback')) {
              const parsed = parseAnnotationArgs(ann, cleanCode);
              const fbEntry = parsed.named.get('fallbackMethod');
              if (fbEntry) {
                const fbName = unquoteStringLiteral(fbEntry.raw);
                if (fbName) referencedFallbackNames.add(fbName);
              }
            }
          }
        }

        if (node.type === 'VariableDeclaration' || node.type === 'LocalVariableDeclaration') {
          const vName = node.name || node.declarator?.name;
          const init = node.initializer || node.declarator?.initializer;
          if (vName && init) {
            const initTxt = astToText(init);
            if (REQUEST_CALL_RE.test(initTxt) || REQUEST_OBJECT_RE.test(initTxt) || UNTRUSTED_IDENT_RE.test(initTxt)) {
              dynamicVars.add(vName);
            }
          }
        }
      });
    }

    // Also harvest @Fallback(fallbackMethod = "...") from cleanCode in case KotlinParser skipped multi-modifier fun
    if (cleanCode) {
      const fbRefRe = /@(?:\w+\.)*Fallback\s*\(([^)]*)\)/g;
      let m;
      while ((m = fbRefRe.exec(cleanCode)) !== null) {
        const inner = m[1];
        const mm = inner.match(/fallbackMethod\s*=\s*["']([^"']+)["']/);
        if (mm && mm[1]) referencedFallbackNames.add(mm[1]);
      }
    }

    /**
     * Inspect a fallback method or Helidon .fallback(...) handler body for raw exception / stack trace leakage.
     */
    const inspectFallbackBody = (bodyNode, excNames, bodyStartLine, bodyEndLine, contextLabel, options = {}) => {
      const { isLambda = false, execContextNames = [] } = options;
      const localExcNames = new Set(excNames);
      const localCtxNames = new Set(execContextNames);
      const leakedVars = new Set();

      const matchesExcTarget = (objTxt) => {
        if (!objTxt) return false;
        const root = objTxt.split('.')[0].trim();
        if (localExcNames.has(root)) return true;
        if (EXCEPTION_PARAM_NAME_RE.test(root)) return true;
        if (/getFailure\s*\(\s*\)|getCause\s*\(\s*\)|\.failure\b/.test(objTxt)) return true;
        return false;
      };

      const exprLeaksRawException = (node, rawExprText = '') => {
        const txt = rawExprText || astToText(node);
        if (!txt) return false;

        let leaked = false;
        if (node && typeof node === 'object') {
          walkAst(node, (n) => {
            if (leaked) return false;
            if (n.type === 'MethodInvocation') {
              const mName = n.methodName || n.name || '';
              const objTxt = astToText(n.object);
              if (/^(?:getMessage|getLocalizedMessage|toString|getStackTrace|stackTraceToString|printStackTrace)$/i.test(mName)) {
                if (matchesExcTarget(objTxt) || mName === 'getStackTrace' || mName === 'stackTraceToString' || mName === 'printStackTrace') {
                  leaked = true;
                  return false;
                }
              }
              if (mName === 'valueOf' && /^String$/i.test(objTxt)) {
                const argsTxt = (n.arguments || []).map(astToText).join(', ');
                if (matchesExcTarget(argsTxt)) {
                  leaked = true;
                  return false;
                }
              }
            }
            if (n.type === 'MemberSelect') {
              const prop = n.property || '';
              const objTxt = astToText(n.object);
              if (/^(?:message|localizedMessage|stackTrace|failure)$/i.test(prop) && (matchesExcTarget(objTxt) || localCtxNames.has(objTxt.split('.')[0].trim()))) {
                leaked = true;
                return false;
              }
            }
            if (n.type === 'Identifier' && n.name) {
              if (leakedVars.has(n.name) || localExcNames.has(n.name)) {
                leaked = true;
                return false;
              }
              if (/\.?(?:message|localizedMessage|stackTraceToString|getMessage|toString|getStackTrace)\b/.test(n.name)) {
                const root = n.name.split('.')[0];
                if (localExcNames.has(root) || EXCEPTION_PARAM_NAME_RE.test(root)) {
                  leaked = true;
                  return false;
                }
              }
            }
          });
        }

        if (leaked) return true;

        if (/\b(?:getMessage|getLocalizedMessage|getStackTrace|stackTraceToString|printStackTrace)\s*\(/.test(txt)) {
          return true;
        }
        if (/\$\{?\s*(?:[a-zA-Z_]\w*\.failure)(?:\.[a-zA-Z_]\w*)?\s*\}?/.test(txt)) {
          return true;
        }
        if (/\$\{?([a-zA-Z_]\w*)(?:\.(?:message|localizedMessage|toString|stackTraceToString|getMessage|getStackTrace))?\}?/.test(txt)) {
          const matches = [...txt.matchAll(/\$\{?([a-zA-Z_]\w*)/g)];
          for (const m of matches) {
            if (localExcNames.has(m[1]) || EXCEPTION_PARAM_NAME_RE.test(m[1]) || leakedVars.has(m[1])) {
              return true;
            }
          }
        }
        return false;
      };

      const isSecurityBoundaryRethrow = (throwNode, throwLine) => {
        const argTxt = astToText(throwNode?.argument);
        if (SECURITY_RETHROW_EXCEPTION_RE.test(argTxt)) return true;
        const ctxWindow = cleanLines.slice(Math.max(0, throwLine - 3), throwLine + 1).join(' ');
        if (SECURITY_RETHROW_EXCEPTION_RE.test(ctxWindow)) return true;
        return false;
      };

      if (bodyNode && typeof bodyNode === 'object') {
        // First collect local variables derived from exception info
        walkAst(bodyNode, (n) => {
          if (n.type === 'VariableDeclaration' || n.type === 'LocalVariableDeclaration') {
            const vName = n.name || n.declarator?.name;
            const init = n.initializer || n.declarator?.initializer;
            if (vName && init) {
              const initTxt = astToText(init);
              if (/getFailure\s*\(\s*\)|getCause\s*\(\s*\)|\.failure\b/.test(initTxt)) {
                localExcNames.add(vName);
              } else if (exprLeaksRawException(init, initTxt)) {
                leakedVars.add(vName);
              }
            }
          }
        });

        // Walk statements & invocations inside fallback body
        walkAst(bodyNode, (n, parent) => {
          const line = n.line || parent?.line || bodyStartLine || 1;
          const lineTxt = cleanLines[line - 1] || '';

          if (n.type === 'MethodInvocation') {
            const mName = n.methodName || n.name || '';

            if (mName === 'printStackTrace') {
              reportFinding(
                FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
                line,
                1,
                lines[line - 1]?.trim() || lineTxt.trim(),
                `${contextLabel} invokes printStackTrace(), leaking raw internal stack trace details.`,
                'Remove printStackTrace() from fallback handlers; log sanitized error codes via structured logger and return a safe fallback response.'
              );
              return;
            }

            if (mName === 'getStackTrace' || mName === 'stackTraceToString') {
              reportFinding(
                FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
                line,
                1,
                lines[line - 1]?.trim() || lineTxt.trim(),
                `${contextLabel} extracts raw stack trace via ${mName}().`,
                'Do not expose internal stack traces from fallback handlers; return a generic domain status.'
              );
              return;
            }

            if (mName === 'entity' || mName === 'body' || mName === 'send') {
              const argsTxt = (n.arguments || []).map(astToText).join(', ');
              if ((n.arguments || []).some(a => exprLeaksRawException(a)) || exprLeaksRawException(null, argsTxt)) {
                reportFinding(
                  FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
                  line,
                  1,
                  lines[line - 1]?.trim() || lineTxt.trim(),
                  `${contextLabel} exposes raw exception details inside response payload (${mName}(...)).`,
                  'Return a generic client-safe fallback payload or error code without internal exception messages.'
                );
                return;
              }
            }
          }

          if (n.type === 'ThrowStatement') {
            if (!isSecurityBoundaryRethrow(n, line)) {
              const arg = n.argument;
              const argTxt = astToText(arg);
              const isNewRaw = arg?.type === 'NewClass' && RAW_THROW_EXCEPTION_NAMES.has((arg.className || '').split('.').pop());
              const isBareExc = arg?.type === 'Identifier' && localExcNames.has(arg.name);
              const isWrappedCast = arg?.type === 'CastExpression' && RAW_THROW_EXCEPTION_NAMES.has((arg.castType || '').split('.').pop());
              const referencesExc = [...localExcNames].some(en => new RegExp(`\\b${en}\\b`).test(argTxt)) || /getMessage|toString|getStackTrace/i.test(argTxt);

              if (isNewRaw || isBareExc || isWrappedCast || referencesExc) {
                reportFinding(
                  FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
                  line,
                  1,
                  lines[line - 1]?.trim() || lineTxt.trim(),
                  `${contextLabel} re-throws raw internal exception (${argTxt}), breaking fault isolation boundaries.`,
                  'Return a graceful degraded value or wrap into a sanitized domain/business exception without leaking internal causes.'
                );
                return;
              }
            }
          }

          if (n.type === 'ReturnStatement') {
            const retExpr = n.argument || n.expression;
            const retLineTxt = cleanLines[line - 1] || '';
            if (exprLeaksRawException(retExpr, retLineTxt)) {
              reportFinding(
                FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
                line,
                1,
                lines[line - 1]?.trim() || retLineTxt.trim(),
                `${contextLabel} returns raw exception message or string representation to callers.`,
                'Return a safe static/degraded value (e.g. "PENDING" or cached data) instead of ex.getMessage() or e.toString().'
              );
              return;
            }
          }
        });

        if (bodyNode.type !== 'BlockStatement' && bodyNode.type !== 'ReturnStatement') {
          const exprLine = bodyNode.line || bodyStartLine || 1;
          const exprLineTxt = cleanLines[exprLine - 1] || '';
          if (exprLeaksRawException(bodyNode, exprLineTxt)) {
            reportFinding(
              FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
              exprLine,
              1,
              lines[exprLine - 1]?.trim() || exprLineTxt.trim(),
              `${contextLabel} returns raw exception details directly.`,
              'Return a safe static/degraded response instead of leaking exception messages or stack traces.'
            );
          }
        }
      }

      // Line-level cleanCode verification within body range (covers Kotlin trailing lambdas, single-expr funs, throw, string templates)
      if (bodyStartLine && bodyEndLine && cleanLines.length > 0) {
        const startIdx = Math.max(0, bodyStartLine - 1);
        const endIdx = Math.min(cleanLines.length - 1, bodyEndLine - 1);
        const excAlternation = [...localExcNames].filter(Boolean).join('|');
        const excPattern = excAlternation ? `(?:${excAlternation})` : '(?:e|ex|err|exc|throwable|exception|cause)';

        for (let idx = startIdx; idx <= endIdx; idx++) {
          const ln = cleanLines[idx];
          const lineNum = idx + 1;

          if (/\.printStackTrace\s*\(\s*\)/.test(ln)) {
            reportFinding(
              FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
              lineNum,
              1,
              lines[idx]?.trim(),
              `${contextLabel} invokes printStackTrace(), leaking raw stack traces.`,
              'Remove printStackTrace() and return a safe degraded response.'
            );
          } else if (/\.(?:getStackTrace\s*\(\s*\)|stackTraceToString\s*\(\s*\))/.test(ln)) {
            reportFinding(
              FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
              lineNum,
              1,
              lines[idx]?.trim(),
              `${contextLabel} accesses raw stack trace via getStackTrace/stackTraceToString.`,
              'Do not expose internal stack traces in fallback handlers.'
            );
          } else if (
            new RegExp(`\\bthrow\\s+(?:(?:new\\s+)?(?:RuntimeException|Exception|Throwable|IllegalStateException|CompletionException)\\b|\\(\\s*RuntimeException\\s*\\)\\s*${excPattern}|${excPattern}\\s*(?:;|$))`).test(ln) &&
            !SECURITY_RETHROW_EXCEPTION_RE.test(ln)
          ) {
            const ctxWindow = cleanLines.slice(Math.max(0, idx - 2), idx + 1).join(' ');
            if (!SECURITY_RETHROW_EXCEPTION_RE.test(ctxWindow)) {
              reportFinding(
                FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
                lineNum,
                1,
                lines[idx]?.trim(),
                `${contextLabel} re-throws raw internal exception instead of handling degradation safely.`,
                'Return a sanitized fallback value or domain error without propagating raw internal exceptions.'
              );
            }
          } else {
            const isLoggerCall = /\b(?:log|logger|LOG|LOGGER)\s*\.\s*(?:trace|debug|info|warn|error)\b/.test(ln);
            const isReturnOrExprLine = /\breturn\b/.test(ln) || isLambda || /->/.test(ln) || (idx === startIdx && /\bfun\s+[^{=]+=/.test(ln));
            if (
              !isLoggerCall &&
              isReturnOrExprLine &&
              (
                new RegExp(`\\b${excPattern}\\.(?:getMessage|getLocalizedMessage|toString)\\s*\\(`).test(ln) ||
                new RegExp(`\\b${excPattern}\\.(?:message|localizedMessage)\\b`).test(ln) ||
                /\b(?:getFailure\s*\(\s*\)|\.failure)\.(?:getMessage|toString|message|localizedMessage)\b/.test(ln) ||
                new RegExp(`\\$\\{?${excPattern}(?:\\.(?:message|localizedMessage|toString|stackTraceToString|getMessage))?\\}?`).test(ln) ||
                /\$\{?\s*(?:[a-zA-Z_]\w*\.failure)(?:\.[a-zA-Z_]\w*)?\s*\}?/.test(ln) ||
                new RegExp(`(?:\\breturn|\\+|->)\\s*${excPattern}\\b(?!\\s*\\.)`).test(ln)
              )
            ) {
              reportFinding(
                FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
                lineNum,
                1,
                lines[idx]?.trim(),
                `${contextLabel} exposes raw exception message or string representation.`,
                'Return a generic fallback value instead of exposing raw exception data.'
              );
            }
          }
        }
      }
    };

    /**
     * Find closing line of a method or brace block starting around startLine.
     */
    const findBlockEndLine = (startLine) => {
      if (!cleanLines.length || !startLine) return startLine || 1;
      const startIdx = lineToStartIndex(cleanCode, startLine);
      const braceIdx = cleanCode.indexOf('{', startIdx);
      if (braceIdx === -1) return startLine;
      const span = extractBalancedSpan(cleanCode, braceIdx, '{', '}');
      if (!span) return Math.min(cleanLines.length, startLine + 25);
      return indexToLineCol(cleanCode, span.endIdx).line;
    };

    /**
     * Extract the enclosing statement slice around lineNum (ignoring nested {} lambdas / ; inside strings).
     */
    const getEnclosingStatement = (lineNum) => {
      if (!cleanCode || !lineNum) return '';
      const anchor = lineToStartIndex(cleanCode, lineNum);
      let depth = 0;
      let start = anchor;
      while (start > 0) {
        const ch = cleanCode[start - 1];
        if (ch === ')' || ch === '}' || ch === ']') depth++;
        else if (ch === '(' || ch === '{' || ch === '[') {
          if (depth === 0) break;
          depth--;
        } else if (ch === ';' && depth === 0) {
          break;
        }
        start--;
      }
      depth = 0;
      let end = anchor;
      while (end < cleanCode.length) {
        const ch = cleanCode[end];
        if (ch === '(' || ch === '{' || ch === '[') depth++;
        else if (ch === ')' || ch === '}' || ch === ']') {
          if (depth === 0) break;
          depth--;
        } else if ((ch === ';' || (ch === '\n' && depth === 0 && !/^\s*\./.test(cleanCode.slice(end + 1, end + 40)))) && depth === 0) {
          // For Kotlin without semicolons, break on newline unless next line continues fluent '.' chain
          if (ch === ';') break;
          if (/^\s*(?:val|var|fun|return|if|class|@)\b/.test(cleanCode.slice(end + 1, end + 30))) break;
        }
        end++;
      }
      return cleanCode.slice(start, end);
    };

    /**
     * Check whether a Helidon Bulkhead builder call has an enclosing rejection fallback.
     */
    const hasRejectionFallbackInContext = (lineNum, chainText = '') => {
      if (/\.(?:addFallback|fallback|rejectionHandler)\s*\(/i.test(chainText)) return true;
      if (!cleanCode) return false;

      const stmt = getEnclosingStatement(lineNum);
      if (/\.(?:addFallback|fallback|rejectionHandler)\s*\(/i.test(stmt)) return true;
      if (/FaultTolerance\.builder\s*\([\s\S]*\.(?:addFallback|fallback)\s*\(/.test(stmt)) return true;

      // Check if assigned to a variable later passed to FaultTolerance.builder().addBulkhead(var)...addFallback(...)
      const assignMatch = stmt.match(/(?:Bulkhead|val|var)\s+([a-zA-Z_]\w*)\s*=/);
      if (assignMatch) {
        const varName = assignMatch[1];
        const blockTail = cleanCode.slice(lineToStartIndex(cleanCode, lineNum), lineToStartIndex(cleanCode, Math.min(cleanLines.length, lineNum + 20)));
        if (new RegExp(`FaultTolerance\\.builder\\s*\\([\\s\\S]*?\\.addBulkhead\\s*\\(\\s*${varName}\\s*\\)[\\s\\S]*?\\.addFallback\\s*\\(`).test(blockTail)) {
          return true;
        }
      }

      // Check enclosing try/catch for BulkheadFullException
      const tryWindow = cleanLines.slice(Math.max(0, lineNum - 4), Math.min(cleanLines.length, lineNum + 12)).join('\n');
      if (/catch\s*\([^)]*BulkheadFullException/.test(tryWindow)) return true;

      return false;
    };

    // Pass 2: Main AST Walk
    if (ast) {
      walkAst(ast, (node, parent) => {
        // Class-level annotations (e.g. @Asynchronous on class with @Bulkhead on methods)
        if (node.type === 'TypeDeclaration') {
          const typeAnnotations = node.annotations || [];
          const typeHasAsync = typeAnnotations.some(a => {
            const n = typeof a === 'string' ? a : (a.name || a.typeName || '');
            return n === 'Asynchronous' || n.endsWith('.Asynchronous');
          });
          const typeRetryAnn = typeAnnotations.find(a => {
            const n = typeof a === 'string' ? a : (a.name || a.typeName || '');
            return n === 'Retry' || n.endsWith('.Retry');
          });

          for (const member of (node.methods || [])) {
            member._enclosingTypeHasAsync = typeHasAsync;
            member._enclosingTypeRetry = typeRetryAnn;
            member._enclosingTypeImplementsFallbackHandler = fallbackHandlerClasses.has(node.name);
          }
        }

        // Method / Function declarations
        if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
          const methodLine = node.line || 1;
          const methodName = node.name || '';
          const annotations = node.annotations || [];
          const hasAsyncOnMethod = annotations.some(a => {
            const n = typeof a === 'string' ? a : (a.name || a.typeName || '');
            return n === 'Asynchronous' || n.endsWith('.Asynchronous');
          });
          const isAsynchronous = hasAsyncOnMethod || Boolean(node._enclosingTypeHasAsync);

          for (const ann of annotations) {
            const annName = typeof ann === 'string' ? ann : (ann.name || ann.typeName || '');
            const annLine = ann.line || methodLine;
            const annSnippet = lines[annLine - 1]?.trim() || '';
            const parsedArgs = parseAnnotationArgs(ann, cleanCode);

            // FAULT-SEC-001: @Fallback missing fallbackMethod or FallbackHandler
            if (annName === 'Fallback' || annName.endsWith('.Fallback')) {
              const fbMethodEntry = parsedArgs.named.get('fallbackMethod');
              const hasFallbackMethod = fbMethodEntry && unquoteStringLiteral(fbMethodEntry.raw).trim().length > 0;
              const valueEntry = parsedArgs.named.get('value');
              const hasValueClass = valueEntry && valueEntry.raw.trim().length > 0 && !/^(?:DEFAULT\.class|DEFAULT::class|""|''|null)$/.test(valueEntry.raw.trim());
              const hasPositionalClass = parsedArgs.positional.some(p =>
                /(?:\.class|::class|FallbackHandler)/.test(p.raw) && !/^DEFAULT(?:\.class|::class)$/.test(p.raw.trim())
              );

              if (!hasFallbackMethod && !hasValueClass && !hasPositionalClass) {
                reportFinding(
                  FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
                  annLine,
                  1,
                  annSnippet,
                  `@Fallback annotation on ${methodName} lacks fallbackMethod or FallbackHandler implementation class.`,
                  'Specify a valid fallbackMethod name or FallbackHandler implementation class (e.g. @Fallback(fallbackMethod = "fallbackCall")).'
                );
              }
            }

            // FAULT-SEC-002: @Bulkhead queue bounds & @Asynchronous without waitingTaskQueue
            if (annName === 'Bulkhead' || annName.endsWith('.Bulkhead')) {
              const queueEntry = parsedArgs.named.get('waitingTaskQueue');
              if (queueEntry) {
                const queueSize = evaluateNumericValue(queueEntry.raw, queueEntry.node);
                if (queueSize !== null && queueSize > 1000) {
                  reportFinding(
                    FAULT_TOLERANCE_RULES.BULKHEAD_QUEUE_EXHAUSTION,
                    annLine,
                    1,
                    annSnippet,
                    `@Bulkhead on ${methodName} specifies excessively large waitingTaskQueue (${queueSize === Infinity ? 'MAX_VALUE' : queueSize} > 1000).`,
                    'Bound waitingTaskQueue to a safe limit (e.g. <= 100) and implement graceful backpressure handling.'
                  );
                }
              } else if (isAsynchronous) {
                reportFinding(
                  FAULT_TOLERANCE_RULES.BULKHEAD_QUEUE_EXHAUSTION,
                  annLine,
                  1,
                  annSnippet,
                  `Asynchronous @Bulkhead on ${methodName} lacks bounded waitingTaskQueue configuration.`,
                  'Set explicit waitingTaskQueue capacity (e.g. @Bulkhead(value = 10, waitingTaskQueue = 50)).'
                );
              }
            }

            // FAULT-SEC-003: @Retry security method without abortOn & infinite/excessive maxRetries
            if (annName === 'Retry' || annName.endsWith('.Retry')) {
              const maxRetriesEntry = parsedArgs.named.get('maxRetries');
              const maxRetriesVal = maxRetriesEntry ? evaluateNumericValue(maxRetriesEntry.raw, maxRetriesEntry.node) : null;
              const isInfiniteOrExcessive = maxRetriesVal !== null && (maxRetriesVal < 0 || maxRetriesVal > 100);

              const isSecurityMethod = SECURITY_METHOD_RE.test(methodName);
              const abortOnEntry = parsedArgs.named.get('abortOn');
              const hasAbortOn = abortOnEntry && !/^(?:\{\s*\}|\[\s*\]|null)$/.test(abortOnEntry.raw.trim());
              const missingAbortOn = isSecurityMethod && !hasAbortOn;

              if (isInfiniteOrExcessive || missingAbortOn) {
                const msg = isInfiniteOrExcessive && missingAbortOn
                  ? `@Retry on ${methodName} has infinite or excessive maxRetries (${maxRetriesVal === Infinity ? 'MAX_VALUE' : maxRetriesVal}) and lacks abortOn on security-sensitive method ${methodName}.`
                  : isInfiniteOrExcessive
                    ? `@Retry on ${methodName} specifies infinite or excessive maxRetries (${maxRetriesVal === Infinity ? 'MAX_VALUE' : maxRetriesVal}).`
                    : `@Retry on security-sensitive method ${methodName} lacks abortOn for non-transient security exceptions.`;
                reportFinding(
                  FAULT_TOLERANCE_RULES.RETRY_AMPLIFICATION,
                  annLine,
                  1,
                  annSnippet,
                  msg,
                  'Bound maxRetries to a finite safe threshold (e.g. 3) and configure abortOn = { SecurityException.class, AuthenticationException.class, AccessDeniedException.class }.'
                );
              }
            }

            // FAULT-SEC-004: @CircuitBreaker / @CircuitBreakerName dynamic name
            if (
              annName === 'CircuitBreaker' || annName.endsWith('.CircuitBreaker') ||
              annName === 'CircuitBreakerName' || annName.endsWith('.CircuitBreakerName')
            ) {
              const isShortBreakerName = annName === 'CircuitBreakerName' || annName.endsWith('.CircuitBreakerName');
              const nameEntry = parsedArgs.named.get('name') ||
                (isShortBreakerName ? (parsedArgs.named.get('value') || parsedArgs.positional[0]) : null);

              if (nameEntry && isDynamicCircuitBreakerName(nameEntry.raw, nameEntry.node)) {
                reportFinding(
                  FAULT_TOLERANCE_RULES.METRICS_CARDINALITY_INJECTION,
                  annLine,
                  1,
                  annSnippet,
                  `Dynamic or untrusted input interpolated into @${annName.split('.').pop()} name on ${methodName}.`,
                  'Use static alphanumeric circuit breaker names to prevent Prometheus/Micrometer metric cardinality DoS.'
                );
              }
            }
          }

          // Check class-level @Retry on security methods lacking method-level @Retry
          if (node._enclosingTypeRetry && !annotations.some(a => {
            const n = typeof a === 'string' ? a : (a.name || a.typeName || '');
            return n === 'Retry' || n.endsWith('.Retry');
          })) {
            if (SECURITY_METHOD_RE.test(methodName)) {
              const parsedClassRetry = parseAnnotationArgs(node._enclosingTypeRetry, cleanCode);
              const abortOnEntry = parsedClassRetry.named.get('abortOn');
              const hasAbortOn = abortOnEntry && !/^(?:\{\s*\}|\[\s*\]|null)$/.test(abortOnEntry.raw.trim());
              if (!hasAbortOn) {
                const annLine = node._enclosingTypeRetry.line || methodLine;
                reportFinding(
                  FAULT_TOLERANCE_RULES.RETRY_AMPLIFICATION,
                  annLine,
                  1,
                  lines[annLine - 1]?.trim() || '',
                  `Class-level @Retry applies to security-sensitive method ${methodName} without abortOn.`,
                  'Override @Retry on security-sensitive methods with abortOn = { SecurityException.class, AuthenticationException.class }.'
                );
              }
            }
          }

          // FAULT-SEC-001 Part 2: Inspect fallback method bodies for raw exception / stack trace leakage
          const params = node.parameters || [];
          const excParams = params
            .filter(p => {
              const pName = typeof p === 'string' ? p : (p.name || '');
              const pType = typeof p === 'string' ? '' : (p.paramType || p.type || '');
              return EXCEPTION_PARAM_TYPE_RE.test(String(pType)) || EXCEPTION_PARAM_NAME_RE.test(String(pName));
            })
            .map(p => (typeof p === 'string' ? p : p.name));
          const execContextParams = params
            .filter(p => {
              const pName = typeof p === 'string' ? p : (p.name || '');
              const pType = typeof p === 'string' ? '' : (p.paramType || p.type || '');
              return EXEC_CONTEXT_TYPE_RE.test(String(pType)) || EXEC_CONTEXT_NAME_RE.test(String(pName));
            })
            .map(p => (typeof p === 'string' ? p : p.name));

          const isFallbackMethod =
            referencedFallbackNames.has(methodName) ||
            (node._enclosingTypeImplementsFallbackHandler && methodName === 'handle') ||
            (/fallback/i.test(methodName) && (excParams.length > 0 || execContextParams.length > 0));

          if (isFallbackMethod && node.body) {
            const endLine = findBlockEndLine(methodLine);
            inspectFallbackBody(node.body, excParams, methodLine, endLine, `Fallback method '${methodName}'`, { execContextNames: execContextParams });
          }
        }

        // Method invocations & Helidon programmatic builders
        if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
          const methodName = node.methodName || node.name || '';
          const line = node.line || (parent && parent.line) || 1;
          const snippet = lines[line - 1]?.trim() || '';
          const fullCallText = astToText(node);
          const args = node.arguments || [];

          // FAULT-SEC-001: Helidon Fallback.builder().fallback(...) / Fallback.create(...)
          const isHelidonFallbackCreate = methodName === 'create' && /\bFallback\b/.test(astToText(node.object));
          const isHelidonFallbackBuilder = (methodName === 'fallback' || methodName === 'addFallback') &&
            (/\bFallback\b|\bFaultTolerance\b|\bbuilder\b/.test(fullCallText) || args.some(a => a.type === 'Lambda' || a.type === 'MethodReference'));

          if (isHelidonFallbackCreate || isHelidonFallbackBuilder) {
            for (const arg of args) {
              if (arg?.type === 'Lambda') {
                const lambdaParams = (arg.parameters || []).map(p => p.name).filter(Boolean);
                const excNames = lambdaParams.length > 0 ? lambdaParams : ['e', 'ex', 'err', 'exc', 'throwable'];
                const lambdaLine = arg.line || line;
                const lambdaEnd = arg.body?.type === 'BlockStatement' ? findBlockEndLine(lambdaLine) : lambdaLine;
                inspectFallbackBody(arg.body, excNames, lambdaLine, lambdaEnd, `Helidon .${methodName}() handler`, { isLambda: true });
              } else if (arg?.type === 'MethodReference') {
                const refTxt = astToText(arg);
                if (/(?:Throwable|Exception|RuntimeException|Error)::(?:getMessage|getLocalizedMessage|toString|getStackTrace|printStackTrace)/i.test(refTxt)) {
                  reportFinding(
                    FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
                    arg.line || line,
                    1,
                    snippet,
                    `Helidon .${methodName}() leaks raw exception details via method reference (${refTxt}).`,
                    'Provide a custom handler returning a sanitized fallback value instead of raw exception methods.'
                  );
                } else if (arg.methodName && methodsByName.has(arg.methodName)) {
                  const targetFn = methodsByName.get(arg.methodName);
                  const fnParams = (targetFn.parameters || []).map(p => p.name).filter(Boolean);
                  const fnLine = targetFn.line || line;
                  inspectFallbackBody(targetFn.body, fnParams, fnLine, findBlockEndLine(fnLine), `Helidon fallback target '${arg.methodName}'`);
                }
              }
            }
          }

          // FAULT-SEC-002: Helidon Bulkhead.builder().queueLength(> 1000) without rejection fallback
          if (methodName === 'queueLength' && /\bBulkhead\b/i.test(fullCallText)) {
            const firstArg = args[0];
            const qVal = evaluateNumericValue(astToText(firstArg), firstArg);
            if (qVal !== null && qVal > 1000 && !hasRejectionFallbackInContext(line, fullCallText)) {
              reportFinding(
                FAULT_TOLERANCE_RULES.BULKHEAD_QUEUE_EXHAUSTION,
                line,
                1,
                snippet,
                `Helidon Bulkhead.builder().queueLength(${qVal === Infinity ? 'MAX_VALUE' : qVal}) exceeds 1000 without a rejection fallback.`,
                'Bound queueLength to <= 1000 (e.g. 50-100) or attach an explicit .addFallback() / BulkheadFullException rejection handler.'
              );
            }
          }

          // FAULT-SEC-003: Helidon Retry.builder().maxRetries(-1 or > 100) / RetryPolicy.calls(...)
          if (
            (methodName === 'maxRetries' && /\b(?:Retry|RetryPolicy|JitterRetryPolicy)\b/i.test(fullCallText)) ||
            (methodName === 'calls' && /\b(?:Retry|RetryPolicy|JitterRetryPolicy)\b/i.test(fullCallText))
          ) {
            const firstArg = args[0];
            const retryVal = evaluateNumericValue(astToText(firstArg), firstArg);
            if (retryVal !== null && (retryVal < 0 || retryVal > 100)) {
              reportFinding(
                FAULT_TOLERANCE_RULES.RETRY_AMPLIFICATION,
                line,
                1,
                snippet,
                `Helidon Retry builder configures infinite or excessive ${methodName}(${retryVal === Infinity ? 'MAX_VALUE' : retryVal}).`,
                'Set finite bounded retry attempts (e.g. maxRetries(3)) with exponential backoff and jitter.'
              );
            }
          }

          // FAULT-SEC-004: Telemetry .tag() / .withTag() / .tags() with untrusted request data
          if (methodName === 'tag' || methodName === 'withTag' || methodName === 'tags') {
            const hasUntrustedArg = args.some(a => hasUntrustedExpr(a));
            if (hasUntrustedArg) {
              reportFinding(
                FAULT_TOLERANCE_RULES.METRICS_CARDINALITY_INJECTION,
                line,
                1,
                snippet,
                `Untrusted request data passed into telemetry metric .${methodName}() tag.`,
                'Sanitize and bound telemetry metric tags to fixed low-cardinality enums instead of raw request inputs.'
              );
            }
          }

          // FAULT-SEC-004: Dynamic CircuitBreaker / FaultTolerance builder .name(...)
          if (methodName === 'name' && /\b(?:CircuitBreaker|FaultTolerance)\b/i.test(astToText(node.object))) {
            const firstArg = args[0];
            if (firstArg && isDynamicCircuitBreakerName(astToText(firstArg), firstArg)) {
              reportFinding(
                FAULT_TOLERANCE_RULES.METRICS_CARDINALITY_INJECTION,
                line,
                1,
                snippet,
                'Dynamic or untrusted input passed to CircuitBreaker/FaultTolerance builder .name().',
                'Use static alphanumeric circuit breaker names to prevent metric cardinality explosion.'
              );
            }
          }
        }
      });
    }

    // Pass 3: Comment- & string-aware source fallback scanner (catches Kotlin trailing lambdas, multi-modifier funs, or unparsed snippets)
    if (cleanCode) {
      // 3a. @Fallback annotation missing fallbackMethod / value / class
      const fbAnnoRe = /@(?:\w+\.)*Fallback\b/g;
      let match;
      while ((match = fbAnnoRe.exec(codeWithoutStrings)) !== null) {
        if (codeWithoutStrings.slice(match.index, match.index + 16).startsWith('@FallbackHandler')) continue;
        const { line } = indexToLineCol(cleanCode, match.index);
        let afterIdx = match.index + match[0].length;
        while (afterIdx < cleanCode.length && /\s/.test(cleanCode[afterIdx])) afterIdx++;

        let inner = '';
        if (cleanCode[afterIdx] === '(') {
          const span = extractBalancedSpan(cleanCode, afterIdx, '(', ')');
          if (span) inner = span.content;
        }
        const hasFallbackMethod = /fallbackMethod\s*=\s*["'][^"']+["']/.test(inner);
        const hasValueClass = /value\s*=\s*(?!DEFAULT\b)(?!["']\s*["'])[^,)]+/.test(inner);
        const hasPositionalClass = !inner.includes('=') && /(?:\.class|::class|FallbackHandler)/.test(inner) && !/^\s*DEFAULT(?:\.class|::class)\s*$/.test(inner);

        if (!hasFallbackMethod && !hasValueClass && !hasPositionalClass) {
          reportFinding(
            FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
            line,
            1,
            lines[line - 1]?.trim(),
            '@Fallback annotation lacks fallbackMethod or FallbackHandler implementation class.',
            'Specify a valid fallbackMethod name or FallbackHandler implementation class.'
          );
        }
      }

      // 3b. Helidon Kotlin trailing-lambda & Java lambda fallback handlers: Fallback.builder()...fallback { ... } or Fallback.create { ... }
      const helidonFbRe = /(?:Fallback(?:\s*\.\s*(?:<[^>]+>\s*)?builder\s*\(\s*\))?[\s\S]{0,200}?\bfallback|Fallback\s*\.\s*(?:<[^>]+>\s*)?create|\.addFallback)\s*([({])/g;
      while ((match = helidonFbRe.exec(codeWithoutStrings)) !== null) {
        const delim = match[1];
        const openIdx = match.index + match[0].length - 1;
        const span = extractBalancedSpan(cleanCode, openIdx, delim, delim === '{' ? '}' : ')');
        if (!span) continue;

        const { line: startLine } = indexToLineCol(cleanCode, openIdx);
        const { line: endLine } = indexToLineCol(cleanCode, span.endIdx);
        const bodyTxt = span.content;
        const paramMatch = bodyTxt.match(/^\s*(?:\(\s*([^)]*)\)|([a-zA-Z_]\w*))\s*->/);
        const excNames = ['e', 'ex', 'err', 'exc', 'throwable'];
        if (paramMatch) {
          const rawParams = (paramMatch[1] || paramMatch[2] || '').split(',').map(s => s.trim().split(/[\s:]+/).pop()).filter(Boolean);
          excNames.unshift(...rawParams);
        } else if (delim === '{') {
          excNames.push('it');
        }

        // Only inspect when it's a lambda/closure (either `{ ... }` or contains `->` or `Throwable::`)
        if (delim === '{' || bodyTxt.includes('->')) {
          inspectFallbackBody(null, excNames, startLine, endLine, 'Helidon fallback handler', { isLambda: true });
        } else if (/(?:Throwable|Exception|RuntimeException|Error)::(?:getMessage|getLocalizedMessage|toString|getStackTrace|printStackTrace)/i.test(bodyTxt)) {
          reportFinding(
            FAULT_TOLERANCE_RULES.MISSING_FALLBACK,
            startLine,
            1,
            lines[startLine - 1]?.trim(),
            `Helidon fallback leaks raw exception details via method reference (${bodyTxt.trim()}).`,
            'Provide a custom handler returning a sanitized fallback value.'
          );
        }
      }

      // 3c. Fallback methods missed by parser (e.g. Kotlin `private suspend fun fallback...`)
      const ktFallbackFnRe = /\bfun\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)[^{]*\{/g;
      while ((match = ktFallbackFnRe.exec(codeWithoutStrings)) !== null) {
        const fnName = match[1];
        const paramsRaw = match[2];
        const openBraceIdx = match.index + match[0].length - 1;
        const span = extractBalancedSpan(cleanCode, openBraceIdx, '{', '}');
        if (!span) continue;

        const excParams = paramsRaw.split(',').map(p => p.trim()).filter(p => EXCEPTION_PARAM_TYPE_RE.test(p) || EXCEPTION_PARAM_NAME_RE.test(p.split(':')[0]?.trim() || '')).map(p => p.split(':')[0].trim());
        if (referencedFallbackNames.has(fnName) || (/fallback/i.test(fnName) && excParams.length > 0)) {
          const startLine = indexToLineCol(cleanCode, match.index).line;
          const endLine = indexToLineCol(cleanCode, span.endIdx).line;
          inspectFallbackBody(null, excParams, startLine, endLine, `Fallback method '${fnName}'`);
        }
      }

      // 3d. @Bulkhead waitingTaskQueue > 1000 or @Asynchronous + @Bulkhead omitting waitingTaskQueue
      const bhAnnoRe = /@(?:\w+\.)*Bulkhead\b/g;
      while ((match = bhAnnoRe.exec(codeWithoutStrings)) !== null) {
        const { line } = indexToLineCol(cleanCode, match.index);
        let afterIdx = match.index + match[0].length;
        while (afterIdx < cleanCode.length && /\s/.test(cleanCode[afterIdx])) afterIdx++;
        let inner = '';
        if (cleanCode[afterIdx] === '(') {
          const span = extractBalancedSpan(cleanCode, afterIdx, '(', ')');
          if (span) inner = span.content;
        }
        const qMatch = inner.match(/waitingTaskQueue\s*=\s*([^,)]+)/);
        if (qMatch) {
          const qVal = evaluateNumericValue(qMatch[1]);
          if (qVal !== null && qVal > 1000) {
            reportFinding(
              FAULT_TOLERANCE_RULES.BULKHEAD_QUEUE_EXHAUSTION,
              line,
              1,
              lines[line - 1]?.trim(),
              `@Bulkhead specifies excessively large waitingTaskQueue (${qVal === Infinity ? 'MAX_VALUE' : qVal} > 1000).`,
              'Bound waitingTaskQueue to a safe limit (e.g. <= 100).'
            );
          }
        } else {
          const lookbackStart = Math.max(0, line - 6);
          const lookaheadEnd = Math.min(cleanLines.length, line + 4);
          const nearby = cleanLines.slice(lookbackStart, lookaheadEnd).join('\n');
          if (/@(?:\w+\.)*Asynchronous\b/.test(nearby)) {
            reportFinding(
              FAULT_TOLERANCE_RULES.BULKHEAD_QUEUE_EXHAUSTION,
              line,
              1,
              lines[line - 1]?.trim(),
              'Asynchronous @Bulkhead lacks bounded waitingTaskQueue configuration.',
              'Set explicit waitingTaskQueue capacity (e.g. @Bulkhead(value = 10, waitingTaskQueue = 50)).'
            );
          }
        }
      }

      // 3e. Helidon Bulkhead.builder()...queueLength(>1000) fallback scan
      const helidonBhRe = /Bulkhead\.builder\s*\(\s*\)[\s\S]{0,300}?\.queueLength\s*\(([^)]+)\)/g;
      while ((match = helidonBhRe.exec(codeWithoutStrings)) !== null) {
        const qIdx = match.index + match[0].indexOf('.queueLength');
        const { line } = indexToLineCol(cleanCode, qIdx);
        const spanStart = match.index + match[0].lastIndexOf('(');
        const span = extractBalancedSpan(cleanCode, spanStart, '(', ')');
        const argVal = evaluateNumericValue(span ? span.content : match[1]);
        if (argVal !== null && argVal > 1000 && !hasRejectionFallbackInContext(line, cleanCode.slice(match.index, span ? span.endIdx + 60 : match.index + match[0].length + 60))) {
          reportFinding(
            FAULT_TOLERANCE_RULES.BULKHEAD_QUEUE_EXHAUSTION,
            line,
            1,
            lines[line - 1]?.trim(),
            `Helidon Bulkhead.builder().queueLength(${argVal === Infinity ? 'MAX_VALUE' : argVal}) exceeds 1000 without a rejection fallback.`,
            'Bound queueLength to <= 1000 or attach an explicit rejection fallback.'
          );
        }
      }

      // 3f. @Retry infinite / excessive maxRetries or security method without abortOn fallback scan
      const retryAnnoRe = /@(?:\w+\.)*Retry\b/g;
      while ((match = retryAnnoRe.exec(codeWithoutStrings)) !== null) {
        const { line } = indexToLineCol(cleanCode, match.index);
        let afterIdx = match.index + match[0].length;
        while (afterIdx < cleanCode.length && /\s/.test(cleanCode[afterIdx])) afterIdx++;
        let inner = '';
        let afterSpanIdx = afterIdx;
        if (cleanCode[afterIdx] === '(') {
          const span = extractBalancedSpan(cleanCode, afterIdx, '(', ')');
          if (span) {
            inner = span.content;
            afterSpanIdx = span.endIdx + 1;
          }
        }

        const mrMatch = inner.match(/maxRetries\s*=\s*([^,)]+)/);
        const mrVal = mrMatch ? evaluateNumericValue(mrMatch[1]) : null;
        const isInfiniteOrExcessive = mrVal !== null && (mrVal < 0 || mrVal > 100);
        const hasAbortOn = /abortOn\s*=\s*(?!\{\s*\})(?!\[\s*\])(?!null\b)/.test(inner);

        const nextWindow = cleanCode.slice(afterSpanIdx, afterSpanIdx + 300).replace(/@[\w.:]+(?:\s*\([^)]*\))?/g, ' ');
        const sigMatch = nextWindow.match(/(?:public|private|protected|internal|override|suspend|fun|\w[\w<>,\s[\]]*)\s+([a-zA-Z_]\w*)\s*\(/);
        const nextMethodName = sigMatch ? sigMatch[1] : '';
        const isSecurityMethod = SECURITY_METHOD_RE.test(nextMethodName);

        if (isInfiniteOrExcessive || (isSecurityMethod && !hasAbortOn)) {
          reportFinding(
            FAULT_TOLERANCE_RULES.RETRY_AMPLIFICATION,
            line,
            1,
            lines[line - 1]?.trim(),
            isInfiniteOrExcessive
              ? `@Retry specifies infinite or excessive maxRetries (${mrVal === Infinity ? 'MAX_VALUE' : mrVal}).`
              : `@Retry on security-sensitive method ${nextMethodName} lacks abortOn for non-transient security exceptions.`,
            'Bound maxRetries (e.g. 3) and configure abortOn = { SecurityException.class, AuthenticationException.class } on @Retry.'
          );
        }
      }

      // 3g. Helidon Retry.builder()...maxRetries(-1 or >100) fallback scan
      const helidonRetryRe = /Retry(?:Policy|JitterRetryPolicy)?\.builder\s*\(\s*\)[\s\S]{0,300}?\.(?:maxRetries|calls)\s*\(([^)]+)\)/g;
      while ((match = helidonRetryRe.exec(codeWithoutStrings)) !== null) {
        const callIdx = match.index + match[0].search(/\.(?:maxRetries|calls)\s*\(/);
        const { line } = indexToLineCol(cleanCode, callIdx);
        const openIdx = match.index + match[0].lastIndexOf('(');
        const span = extractBalancedSpan(cleanCode, openIdx, '(', ')');
        const val = evaluateNumericValue(span ? span.content : match[1]);
        if (val !== null && (val < 0 || val > 100)) {
          reportFinding(
            FAULT_TOLERANCE_RULES.RETRY_AMPLIFICATION,
            line,
            1,
            lines[line - 1]?.trim(),
            `Helidon Retry builder configures infinite or excessive retries (${val === Infinity ? 'MAX_VALUE' : val}).`,
            'Set bounded finite retries (e.g. maxRetries(3)) with jittered backoff.'
          );
        }
      }

      // 3h. @CircuitBreaker / @CircuitBreakerName dynamic name fallback scan
      const cbAnnoRe = /@(?:\w+\.)*(CircuitBreakerName|CircuitBreaker)\b/g;
      while ((match = cbAnnoRe.exec(codeWithoutStrings)) !== null) {
        const annoType = match[1];
        const { line } = indexToLineCol(cleanCode, match.index);
        let afterIdx = match.index + match[0].length;
        while (afterIdx < cleanCode.length && /\s/.test(cleanCode[afterIdx])) afterIdx++;
        if (cleanCode[afterIdx] !== '(') continue;
        const span = extractBalancedSpan(cleanCode, afterIdx, '(', ')');
        if (!span) continue;

        const parts = splitTopLevelArgs(span.content);
        let nameExpr = null;
        for (const p of parts) {
          const eqIdx = findTopLevelEquals(p);
          if (eqIdx > 0) {
            const k = p.slice(0, eqIdx).trim();
            const v = p.slice(eqIdx + 1).trim();
            if (k === 'name' || (annoType === 'CircuitBreakerName' && k === 'value')) {
              nameExpr = v;
              break;
            }
          } else if (annoType === 'CircuitBreakerName' && !nameExpr) {
            nameExpr = p;
          }
        }
        if (nameExpr && isDynamicCircuitBreakerName(nameExpr, null)) {
          reportFinding(
            FAULT_TOLERANCE_RULES.METRICS_CARDINALITY_INJECTION,
            line,
            1,
            lines[line - 1]?.trim(),
            `Dynamic or untrusted input interpolated into @${annoType} name.`,
            'Use static alphanumeric circuit breaker names to prevent Prometheus metric cardinality DoS.'
          );
        }
      }

      // 3i. Telemetry .tag(...) / .withTag(...) / .tags(...) fallback scan
      const tagRe = /\.(withTag|tags|tag)\s*\(/g;
      while ((match = tagRe.exec(codeWithoutStrings)) !== null) {
        const openIdx = match.index + match[0].length - 1;
        const span = extractBalancedSpan(cleanCode, openIdx, '(', ')');
        if (!span) continue;
        if (hasUntrustedExpr(null, span.content)) {
          const { line } = indexToLineCol(cleanCode, match.index);
          reportFinding(
            FAULT_TOLERANCE_RULES.METRICS_CARDINALITY_INJECTION,
            line,
            1,
            lines[line - 1]?.trim(),
            `Untrusted request data registered as telemetry metric tag via .${match[1]}().`,
            'Sanitize and bound telemetry metric tags using strict enums instead of raw user inputs.'
          );
        }
      }
    }

    return findings;
  }

  /**
   * Direct source audit for Java and Kotlin
   */
  auditSource(source, filename = 'FaultToleranceService.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit configuration files (application.properties, microprofile-config.properties, application.yaml)
   */
  auditConfigFile(filePath) {
    const findings = [];
    if (!fs.existsSync(filePath)) return findings;

    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const relPath = path.basename(filePath);
    const yamlStack = [];

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

      const indent = line.search(/\S/);
      const yamlSectionMatch = trimmed.match(/^([a-zA-Z0-9_.-]+)\s*:\s*$/);
      if (yamlSectionMatch) {
        while (yamlStack.length > 0 && yamlStack[yamlStack.length - 1].indent >= indent) {
          yamlStack.pop();
        }
        yamlStack.push({ indent, key: yamlSectionMatch[1].toLowerCase() });
        continue;
      }

      // Pop deeper YAML contexts when returning to a shallower indentation
      while (yamlStack.length > 0 && yamlStack[yamlStack.length - 1].indent >= indent) {
        yamlStack.pop();
      }
      const yamlContext = yamlStack.map(s => s.key).join('.');

      // FAULT-SEC-002: MP Config / SmallRye / Helidon bulkhead queue size
      const bulkheadFlatMatch = trimmed.match(/bulkhead[/.](?:waitingTaskQueue|max-queue-size|queue-length|queueLength)\s*[:=]\s*(\d+)/i);
      const bulkheadYamlMatch = yamlContext.includes('bulkhead') && trimmed.match(/^(?:waitingTaskQueue|max-queue-size|queue-length|queueLength)\s*:\s*(\d+)/i);
      const bulkheadMatch = bulkheadFlatMatch || bulkheadYamlMatch;
      if (bulkheadMatch) {
        const size = parseInt(bulkheadMatch[1], 10);
        if (size > 1000) {
          findings.push({
            ruleId: FAULT_TOLERANCE_RULES.BULKHEAD_QUEUE_EXHAUSTION.ruleId,
            cwe: FAULT_TOLERANCE_RULES.BULKHEAD_QUEUE_EXHAUSTION.cwe,
            name: FAULT_TOLERANCE_RULES.BULKHEAD_QUEUE_EXHAUSTION.name,
            severity: FAULT_TOLERANCE_RULES.BULKHEAD_QUEUE_EXHAUSTION.severity,
            filename: relPath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `MicroProfile Fault Tolerance bulkhead queue size configured excessively high (${size} > 1000).`,
            remediation: 'Reduce bulkhead queue capacity (<= 1000) and configure rejection policy to avoid thread starvation.'
          });
        }
      }

      // FAULT-SEC-003: Retry maxRetries unlimited (-1) or excessively high (>= 1000)
      const retryFlatMatch = trimmed.match(/retry[/.]maxRetries\s*[:=]\s*(-?\d+)/i);
      const retryYamlMatch = yamlContext.includes('retry') && trimmed.match(/^maxRetries\s*:\s*(-?\d+)/i);
      const retryMatch = retryFlatMatch || retryYamlMatch;
      if (retryMatch) {
        const maxRetries = parseInt(retryMatch[1], 10);
        if (maxRetries < 0 || maxRetries >= 1000) {
          findings.push({
            ruleId: FAULT_TOLERANCE_RULES.RETRY_AMPLIFICATION.ruleId,
            cwe: FAULT_TOLERANCE_RULES.RETRY_AMPLIFICATION.cwe,
            name: FAULT_TOLERANCE_RULES.RETRY_AMPLIFICATION.name,
            severity: FAULT_TOLERANCE_RULES.RETRY_AMPLIFICATION.severity,
            filename: relPath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Fault tolerance retry policy configured with unlimited or excessively high maxRetries (${maxRetries}).`,
            remediation: 'Set maxRetries to a small finite number (e.g. 3) and supply exponential backoff with jitter.'
          });
        }
      }
    }

    return findings;
  }

  /**
   * Audit an individual file from disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.java' || ext === '.kt' || ext === '.kts') {
      const src = fs.readFileSync(filePath, 'utf8');
      return this.auditSource(src, path.basename(filePath));
    }
    if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.conf') {
      return this.auditConfigFile(filePath);
    }
    return [];
  }

  /**
   * Export structured JSON and Markdown reports
   */
  exportFaultReport(findings, outputPath, format = 'json') {
    const safeFindings = Array.isArray(findings) ? findings : [];
    const summary = {
      totalFindings: safeFindings.length,
      critical: safeFindings.filter(f => f.severity === 'CRITICAL').length,
      high: safeFindings.filter(f => f.severity === 'HIGH').length,
      medium: safeFindings.filter(f => f.severity === 'MEDIUM').length,
      low: safeFindings.filter(f => f.severity === 'LOW').length
    };

    const report = {
      subsystem: 'fault-tolerance-verifier',
      version: '3.10.0',
      timestamp: new Date().toISOString(),
      totalFindings: summary.totalFindings,
      critical: summary.critical,
      high: summary.high,
      medium: summary.medium,
      low: summary.low,
      summary,
      findings: safeFindings
    };

    const normalizedPath = typeof outputPath === 'string' ? outputPath.trim() : '';
    const normalizedFormat = typeof format === 'string' ? format.trim().toLowerCase() : 'json';
    const isMarkdown =
      normalizedFormat === 'markdown' ||
      normalizedFormat === 'md' ||
      (normalizedFormat === 'json' && /\.(md|markdown)$/i.test(normalizedPath));

    const writeOutput = (content) => {
      if (!normalizedPath) return;
      const dir = path.dirname(normalizedPath);
      if (dir) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(normalizedPath, content, 'utf8');
    };

    if (!isMarkdown) {
      const jsonContent = JSON.stringify(report, null, 2);
      writeOutput(jsonContent);
      return jsonContent;
    }

    // Markdown format
    let md = `# MicroProfile Fault Tolerance Security Audit Report\n\n`;
    md += `- **Subsystem**: ${report.subsystem} (v${report.version})\n`;
    md += `- **Generated**: ${report.timestamp}\n\n`;
    md += `## Executive Summary\n\n`;
    md += `- **Total Findings**: ${summary.totalFindings}\n`;
    md += `- **Critical**: ${summary.critical}\n`;
    md += `- **High**: ${summary.high}\n`;
    md += `- **Medium**: ${summary.medium}\n`;
    md += `- **Low**: ${summary.low}\n\n`;

    md += `## Detailed Findings\n\n`;
    if (safeFindings.length === 0) {
      md += `*No fault tolerance vulnerabilities detected.*\n`;
    } else {
      for (const f of safeFindings) {
        const lang = typeof f.filename === 'string' && (f.filename.endsWith('.kt') || f.filename.endsWith('.kts'))
          ? 'kotlin'
          : 'java';
        md += `### [${f.severity}] ${f.ruleId}: ${f.name}\n\n`;
        md += `- **File**: \`${f.filename}:${f.line}\`\n`;
        md += `- **CWE**: ${f.cwe}\n`;
        md += `- **Message**: ${f.message}\n`;
        if (f.snippet) {
          md += `- **Code Snippet**:\n\`\`\`${lang}\n${f.snippet}\n\`\`\`\n`;
        }
        md += `- **Remediation**: ${f.remediation}\n\n`;
      }
    }

    writeOutput(md);
    return md;
  }
}
