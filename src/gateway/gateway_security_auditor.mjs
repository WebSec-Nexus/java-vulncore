// Role: Envoy & Spring Cloud Gateway Route Filter Injection & Header Smuggling Auditor
// Flow: Inspect Java/Kotlin AST and gateway configurations -> detect dynamic route injection, hop-by-hop header smuggling, missing rate limiters, and insecure CORS -> generate structured findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Spring Cloud Gateway 3.x/4.x and Envoy control plane

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const GATEWAY_SECURITY_RULES = {
  DYNAMIC_ROUTE_INJECTION: {
    ruleId: 'GATEWAY-SEC-001',
    cwe: 'CWE-94',
    name: 'Dynamic Gateway Route Definition Injection',
    severity: 'CRITICAL',
    description: 'Detects dynamic gateway route destinations where destination URIs, predicates, or Envoy route rewrites are constructed from untrusted user inputs without validation, allowing arbitrary protocol/host redirection, SSRF, and backend network pivoting.'
  },
  HEADER_SMUGGLING: {
    ruleId: 'GATEWAY-SEC-002',
    cwe: 'CWE-444',
    name: 'HTTP Hop-by-Hop Header Smuggling & Insecure Proxy Forwarding',
    severity: 'HIGH',
    description: 'Detects gateway filter chains forwarding or preserving hop-by-hop headers (Connection, Transfer-Encoding, Upgrade, TE, Keep-Alive, Proxy-Authorization), PreserveHostHeader, Envoy use_remote_address: false, or permissive forwarding of untrusted X-Forwarded-* headers without trusted proxy validation.'
  },
  MISSING_RATE_LIMITER: {
    ruleId: 'GATEWAY-SEC-003',
    cwe: 'CWE-400',
    name: 'Missing Gateway Route Rate Limiter Filter & Backend Starvation',
    severity: 'HIGH',
    description: 'Detects Spring Cloud Gateway routes configured without a RequestRateLimiter filter or token bucket rate limiting, leaving backend microservice clusters vulnerable to brute-force traffic floods and thread pool exhaustion.'
  },
  INSECURE_CORS: {
    ruleId: 'GATEWAY-SEC-004',
    cwe: 'CWE-942',
    name: 'Insecure Gateway CORS Ingress Configuration & Wildcard Origin Reflection',
    severity: 'HIGH',
    description: 'Detects Spring Cloud Gateway global CORS configurations or route-level CORS filters setting allowedOrigins to wildcard (*) alongside allowCredentials(true) or reflecting untrusted Origin headers, risking cross-origin credential theft.'
  }
};

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'transfer-encoding',
  'upgrade',
  'te',
  'keep-alive',
  'proxy-authorization',
  'proxy-connection',
  'trailer'
]);

const FORWARDED_HEADERS = new Set([
  'x-forwarded-for',
  'x-forwarded-host',
  'x-real-ip'
]);

const ENVOY_REWRITE_METHODS = new Set([
  'setHostRewriteLiteral',
  'hostRewriteLiteral',
  'setHostRewrite',
  'hostRewrite',
  'setHostRewriteHeader',
  'hostRewriteHeader',
  'setPrefixRewrite',
  'prefixRewrite',
  'setHostRedirect',
  'setPathRedirect',
  'setPrefixRedirect'
]);

const CORS_ORIGIN_METHODS = new Set([
  'allowedOrigins',
  'setAllowedOrigins',
  'addAllowedOrigin',
  'allowedOriginPatterns',
  'setAllowedOriginPatterns',
  'addAllowedOriginPattern'
]);

const UNTRUSTED_INPUT_PATTERN = /(?:^|\b)(?:request|req|exchange|param|params|header|headers|query|host|target|uri|url|dest|destination|endpoint|backend|prefix|path|input|user|origin|client|upstream|dynamic|untrusted|incoming)(?:[A-Z0-9_]|$)/i;
const UNTRUSTED_CALL_PATTERN = /^(?:getHeader|getHeaders|getFirst|getParameter|getQueryParams|getOrigin|getHost|getRemoteHost|getPath|getURI|readLine)$/i;
const SAFE_WRAPPER_METHODS = new Set(['create', 'of', 'asList', 'singletonList', 'requireNonNull', 'valueOf']);
const RATE_LIMITER_PATTERN = /requestRateLimiter|RedisRateLimiter|RateLimiter|rate-limiter|redis-rate-limiter/i;
const DYNAMIC_TEMPLATE_PATTERN = /\$\{[^}]+\}|#\{[^}]+\}/;

/**
 * Strip Java/Kotlin comments while preserving string literals and exact line numbers.
 */
function stripCommentsPreserveLines(source) {
  if (!source) return '';
  let out = '';
  let i = 0;
  const len = source.length;

  while (i < len) {
    const ch = source[i];
    const next = source[i + 1];

    // Triple-quoted Kotlin string """..."""
    if (ch === '"' && next === '"' && source[i + 2] === '"') {
      out += '"""';
      i += 3;
      while (i < len) {
        if (source[i] === '"' && source[i + 1] === '"' && source[i + 2] === '"') {
          out += '"""';
          i += 3;
          break;
        }
        out += source[i++];
      }
      continue;
    }

    // String or char literal
    if (ch === '"' || ch === "'") {
      const quote = ch;
      out += ch;
      i++;
      while (i < len) {
        const c = source[i];
        out += c;
        i++;
        if (c === '\\' && i < len) {
          out += source[i++];
          continue;
        }
        if (c === quote) break;
      }
      continue;
    }

    // Single-line comment
    if (ch === '/' && next === '/') {
      while (i < len && source[i] !== '\n') {
        out += source[i] === '\r' ? '\r' : ' ';
        i++;
      }
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < len) {
        if (source[i] === '*' && source[i + 1] === '/') {
          out += '  ';
          i += 2;
          break;
        }
        out += source[i] === '\n' || source[i] === '\r' ? source[i] : ' ';
        i++;
      }
      continue;
    }

    out += ch;
    i++;
  }

  return out;
}

/**
 * Extract full method body from cleanLines using node.endLine when available or accurate brace counting.
 */
function extractMethodBody(cleanLines, startLine, node) {
  const startIdx = Math.max(0, (startLine || 1) - 1);
  if (node && typeof node.endLine === 'number' && node.endLine >= startLine) {
    return {
      bodyText: cleanLines.slice(startIdx, node.endLine).join('\n'),
      endLine: node.endLine
    };
  }

  let foundOpenBrace = false;
  let isExprBody = false;
  let braceDepth = 0;
  let parenDepth = 0;
  let inString = null;

  for (let i = startIdx; i < cleanLines.length; i++) {
    const line = cleanLines[i];
    for (let j = 0; j < line.length; j++) {
      const ch = line[j];
      if (inString) {
        if (ch === '\\') {
          j++;
        } else if (ch === inString) {
          inString = null;
        }
        continue;
      }

      if (ch === '"' || ch === "'") {
        inString = ch;
        continue;
      }

      if (ch === '(') parenDepth++;
      else if (ch === ')' && parenDepth > 0) parenDepth--;
      else if (!foundOpenBrace && parenDepth === 0 && ch === '=' && line[j + 1] !== '=') {
        isExprBody = true;
      } else if (!foundOpenBrace && !isExprBody && parenDepth === 0 && ch === ';') {
        return {
          bodyText: cleanLines.slice(startIdx, i + 1).join('\n'),
          endLine: i + 1
        };
      } else if (ch === '{') {
        foundOpenBrace = true;
        braceDepth++;
      } else if (ch === '}' && foundOpenBrace) {
        braceDepth--;
        if (braceDepth === 0) {
          if (isExprBody) {
            const rest = line.slice(j + 1).trim();
            const nextTrim = (cleanLines[i + 1] || '').trim();
            if (rest.startsWith('.') || nextTrim.startsWith('.')) {
              continue;
            }
          }
          return {
            bodyText: cleanLines.slice(startIdx, i + 1).join('\n'),
            endLine: i + 1
          };
        }
      }
    }

    if (isExprBody && parenDepth === 0 && braceDepth === 0) {
      const trimmed = line.trim();
      const nextTrim = (cleanLines[i + 1] || '').trim();
      const endsWithOp = trimmed.endsWith('=') || trimmed.endsWith('+') || trimmed.endsWith('->');
      if (foundOpenBrace || (trimmed && !endsWithOp && !nextTrim.startsWith('.'))) {
        if (!nextTrim.startsWith('.')) {
          return {
            bodyText: cleanLines.slice(startIdx, i + 1).join('\n'),
            endLine: i + 1
          };
        }
      }
    }
  }

  return {
    bodyText: cleanLines.slice(startIdx).join('\n'),
    endLine: cleanLines.length
  };
}

/**
 * Reconstruct compact expression text from an AST node.
 */
function astNodeToText(node) {
  if (!node || typeof node !== 'object') return '';
  switch (node.type) {
    case 'Literal':
      return node.raw !== undefined ? String(node.raw) : JSON.stringify(node.value);
    case 'Identifier':
      return node.name || '';
    case 'MemberSelect':
      return `${astNodeToText(node.object)}.${node.property}`;
    case 'BinaryExpression':
      return `${astNodeToText(node.left)} ${node.operator} ${astNodeToText(node.right)}`;
    case 'UnaryExpression':
      return node.prefix ? `${node.operator}${astNodeToText(node.argument)}` : `${astNodeToText(node.argument)}${node.operator}`;
    case 'CastExpression':
      return `(${node.castType}) ${astNodeToText(node.expression)}`;
    case 'MethodInvocation':
    case 'CallExpression':
    case 'MethodCall': {
      const prefix = node.object ? `${astNodeToText(node.object)}.` : '';
      const args = (node.arguments || []).map(astNodeToText).join(', ');
      return `${prefix}${node.methodName || node.name || ''}(${args})`;
    }
    case 'NewClass':
      return `new ${node.className}(${(node.arguments || []).map(astNodeToText).join(', ')})`;
    case 'NewArray':
      return `{${(node.elements || []).map(astNodeToText).join(', ')}}`;
    default:
      return node.name || node.callee || '';
  }
}

/**
 * Collect string literal values contained inside an AST node (including List.of / Arrays.asList / arrays).
 */
function extractStringLiterals(node, out = []) {
  if (!node || typeof node !== 'object') return out;
  if (node.type === 'Literal' && typeof node.value === 'string') {
    out.push(node.value);
    return out;
  }
  for (const key of Object.keys(node)) {
    const val = node[key];
    if (Array.isArray(val)) val.forEach(v => extractStringLiterals(v, out));
    else if (val && typeof val === 'object') extractStringLiterals(val, out);
  }
  return out;
}

/**
 * Check whether an AST node evaluates to boolean false.
 */
function isBooleanFalse(node) {
  return Boolean(
    node &&
    ((node.type === 'Literal' && (node.value === false || node.raw === 'false')) ||
     (node.type === 'Identifier' && node.name === 'false'))
  );
}

/**
 * Check if an AST node represents dynamic/untrusted input.
 * When strictDynamic is true, any non-constant concatenation, format call, or dynamic variable in a URI/rewrite sink is flagged.
 */
function isUntrustedExpr(node, ctx, strictDynamic = false) {
  if (!node || typeof node !== 'object') return false;

  if (node.type === 'Literal') {
    if (typeof node.value === 'string' && DYNAMIC_TEMPLATE_PATTERN.test(node.value)) {
      return strictDynamic;
    }
    return false;
  }

  if (node.type === 'Identifier') {
    const name = node.name || '';
    if (ctx.safeLiteralVars.has(name) && !ctx.taintedVars.has(name)) return false;
    if (ctx.taintedVars.has(name) || ctx.taintedParams.has(name)) return true;
    if (UNTRUSTED_INPUT_PATTERN.test(name)) return true;
    return strictDynamic && !ctx.safeLiteralVars.has(name);
  }

  if (node.type === 'MemberSelect') {
    if (UNTRUSTED_INPUT_PATTERN.test(node.property || '')) return true;
    return isUntrustedExpr(node.object, ctx, strictDynamic);
  }

  if (node.type === 'BinaryExpression') {
    const leftDyn = isUntrustedExpr(node.left, ctx, strictDynamic || node.operator === '+');
    const rightDyn = isUntrustedExpr(node.right, ctx, strictDynamic || node.operator === '+');
    return leftDyn || rightDyn;
  }

  if (node.type === 'CastExpression') {
    return isUntrustedExpr(node.expression, ctx, strictDynamic);
  }

  if (node.type === 'NewClass') {
    return (node.arguments || []).some(arg => isUntrustedExpr(arg, ctx, strictDynamic));
  }

  if (node.type === 'NewArray') {
    return (node.elements || []).some(el => isUntrustedExpr(el, ctx, strictDynamic));
  }

  if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
    const mName = node.methodName || node.name || '';
    const args = node.arguments || [];
    const objText = astNodeToText(node.object);

    if (UNTRUSTED_CALL_PATTERN.test(mName)) return true;
    if (/getRemoteAddress|getHostAddress|getHostString/i.test(mName)) return false;
    if (objText === 'System' && mName === 'getenv') return false;

    if (mName === 'format' || mName === 'formatted') {
      const checkArgs = mName === 'format' && objText === 'String' ? args.slice(1) : args;
      return checkArgs.some(a => isUntrustedExpr(a, ctx, true));
    }

    if (mName === 'concat') {
      return isUntrustedExpr(node.object, ctx, true) || args.some(a => isUntrustedExpr(a, ctx, true));
    }

    if (SAFE_WRAPPER_METHODS.has(mName)) {
      return args.some(a => isUntrustedExpr(a, ctx, strictDynamic));
    }

    if (/fromHttpUrl|fromUriString/i.test(mName)) {
      return args.some(a => isUntrustedExpr(a, ctx, true));
    }

    if (mName === 'toUri' || mName === 'toUriString' || mName === 'build') {
      return isUntrustedExpr(node.object, ctx, strictDynamic);
    }

    if (UNTRUSTED_INPUT_PATTERN.test(objText) || UNTRUSTED_INPUT_PATTERN.test(mName)) {
      return true;
    }

    return args.some(a => isUntrustedExpr(a, ctx, strictDynamic)) || isUntrustedExpr(node.object, ctx, strictDynamic);
  }

  return false;
}

/**
 * Check if an AST expression reflects an incoming HTTP Origin header.
 */
function isOriginReflectionExpr(node, ctx) {
  if (!node || typeof node !== 'object') return false;
  const text = astNodeToText(node);
  if (/getHeader\s*\(\s*["']Origin["']\s*\)/i.test(text)) return true;
  if (/getOrigin\s*\(\s*\)/i.test(text)) return true;
  if (/getFirst\s*\(\s*["']Origin["']\s*\)/i.test(text)) return true;
  if (/getHeaders\s*\(\s*\).*origin/i.test(text)) return true;
  if (node.type === 'Identifier' && ctx.originVars.has(node.name)) return true;
  return (node.arguments || []).some(a => isOriginReflectionExpr(a, ctx));
}

/**
 * Split raw argument list string by top-level commas, respecting quotes and nested brackets.
 */
function splitRawArgs(argStr) {
  const args = [];
  let cur = '';
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let inString = null;
  let interpDepth = 0;

  for (let i = 0; i < argStr.length; i++) {
    const ch = argStr[i];
    if (inString) {
      cur += ch;
      if (ch === '\\' && i + 1 < argStr.length) {
        cur += argStr[++i];
        continue;
      }
      if (inString === '"' && ch === '$' && argStr[i + 1] === '{') {
        interpDepth++;
        cur += argStr[++i];
        continue;
      }
      if (interpDepth > 0) {
        if (ch === '{') interpDepth++;
        else if (ch === '}') interpDepth--;
        continue;
      }
      if (ch === inString) inString = null;
      continue;
    }

    if (ch === '"' || ch === "'") {
      inString = ch;
      cur += ch;
      continue;
    }

    if (ch === '(') depthParen++;
    else if (ch === ')' && depthParen > 0) depthParen--;
    else if (ch === '{') depthBrace++;
    else if (ch === '}' && depthBrace > 0) depthBrace--;
    else if (ch === '[') depthBracket++;
    else if (ch === ']' && depthBracket > 0) depthBracket--;
    else if (ch === ',' && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
      if (cur.trim()) args.push(cur.trim());
      cur = '';
      continue;
    }

    cur += ch;
  }

  if (cur.trim()) args.push(cur.trim());
  return args;
}

/**
 * Extract balanced call arguments from cleanCode for methods that KotlinParser collapses inside trailing lambdas.
 */
function scanTargetCallsInSource(cleanCode, targetNames) {
  const calls = [];
  const nameAlternation = targetNames.join('|');
  const callStartRe = new RegExp(`(?:\\.|\\b)(${nameAlternation})\\s*\\(`, 'g');
  let match;

  while ((match = callStartRe.exec(cleanCode)) !== null) {
    const methodName = match[1];
    const openParenIdx = match.index + match[0].length - 1;
    let depth = 1;
    let i = openParenIdx + 1;
    let inString = null;
    let interpDepth = 0;

    while (i < cleanCode.length && depth > 0) {
      const ch = cleanCode[i];
      if (inString) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (inString === '"' && ch === '$' && cleanCode[i + 1] === '{') {
          interpDepth++;
          i += 2;
          continue;
        }
        if (interpDepth > 0) {
          if (ch === '{') interpDepth++;
          else if (ch === '}') interpDepth--;
          i++;
          continue;
        }
        if (ch === inString) inString = null;
        i++;
        continue;
      }

      if (ch === '"' || ch === "'") {
        inString = ch;
      } else if (ch === '(') {
        depth++;
      } else if (ch === ')') {
        depth--;
        if (depth === 0) break;
      }
      i++;
    }

    if (depth === 0) {
      const rawArgs = cleanCode.slice(openParenIdx + 1, i);
      const line = cleanCode.slice(0, match.index).split(/\r?\n/).length;
      calls.push({
        methodName,
        rawArgs,
        args: splitRawArgs(rawArgs),
        line
      });
    }
  }

  return calls;
}

/**
 * Check if a raw argument text represents a pure static string literal (no interpolation or concatenation).
 */
function isPureStringLiteralText(exprText) {
  const t = (exprText || '').trim();
  if (!t) return false;
  const wrapped = /^URI\.create\s*\((.+)\)$/i.exec(t);
  const inner = wrapped ? wrapped[1].trim() : t;
  const strMatch = /^"([^"\\]*(?:\\.[^"\\]*)*)"$/.exec(inner) || /^'([^'\\]*(?:\\.[^'\\]*)*)'$/.exec(inner);
  if (!strMatch) return false;
  return !DYNAMIC_TEMPLATE_PATTERN.test(strMatch[1]) && !/(?<!\\)\$[a-zA-Z_]/.test(strMatch[1]);
}

/**
 * Extract single literal string value from raw argument text, or null if not a plain string literal.
 */
function unwrapStringLiteral(exprText) {
  const t = (exprText || '').trim();
  const m = /^"([^"\\]*(?:\\.[^"\\]*)*)"$/.exec(t) || /^'([^'\\]*(?:\\.[^'\\]*)*)'$/.exec(t);
  return m ? m[1] : null;
}

/**
 * Check if raw expression text involves dynamic/untrusted URI or rewrite construction.
 */
function isRawExprUntrusted(exprText, ctx) {
  const t = (exprText || '').trim();
  if (!t || isPureStringLiteralText(t)) return false;

  if (ctx.safeLiteralVars.has(t) && !ctx.taintedVars.has(t)) return false;
  if (/System\.getenv\s*\(|getRemoteAddress/i.test(t)) return false;

  if (/\$[a-zA-Z_{]/.test(t) || DYNAMIC_TEMPLATE_PATTERN.test(t)) return true;
  if (/\+|concat\s*\(|String\.format\s*\(|\.formatted\s*\(/i.test(t)) return true;
  if (/request\.|req\.|exchange\.|getHeader|getParameter|getQueryParams|getFirst\s*\(/i.test(t)) return true;
  if (ctx.taintedVars.has(t) || ctx.taintedParams.has(t)) return true;
  return UNTRUSTED_INPUT_PATTERN.test(t);
}

export class GatewaySecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Spring Cloud Gateway and Envoy control plane
   */
  auditAst(ast, filename = 'GatewayConfig.java', source = '') {
    const findings = [];
    if (!ast && !source) return findings;

    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = source ? stripCommentsPreserveLines(source) : '';
    const cleanLines = cleanCode ? cleanCode.split(/\r?\n/) : [];

    const seenKeys = new Set();
    const reportFinding = (rule, line = 1, col = 1, snippet = '', message = '', remediation = '') => {
      const key = `${rule.ruleId}:${line}`;
      if (seenKeys.has(key)) return;
      seenKeys.add(key);
      findings.push({
        ruleId: rule.ruleId,
        cwe: rule.cwe,
        name: rule.name,
        severity: rule.severity,
        filename,
        line,
        col,
        snippet: snippet || lines[line - 1]?.trim() || '',
        message,
        remediation
      });
    };

    const ctx = {
      taintedVars: new Set(),
      taintedParams: new Set(),
      safeLiteralVars: new Set(),
      originVars: new Set()
    };

    const hasGatewayContext = /(?:RouteLocator|RouteLocatorBuilder|GatewayFilter|RouteDefinition|routes\s*\(|routes\s*\{|\.route\s*\(|ServerWebExchange|gateway)/i.test(cleanCode);
    const hasEnvoyContext = /(?:Route\.newBuilder|RouteAction|VirtualHost|RedirectAction|HttpConnectionManager|envoyproxy)/i.test(cleanCode);

    // Pass 1: Collect parameters, tainted variables, origin variables, safe literal constants, and method scopes
    const methodScopes = [];
    const indexWalk = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration' || node.type === 'ConstructorDeclaration') {
        const startLine = node.line || 1;
        const { bodyText, endLine } = extractMethodBody(cleanLines, startLine, node);
        methodScopes.push({ node, startLine, endLine, bodyText });

        for (const p of node.parameters || []) {
          const pName = typeof p === 'string' ? p : (p.name || '');
          const hasValueAnno = Array.isArray(p.annotations) && p.annotations.some(a => /Value/i.test(a.name || ''));
          if (pName && !hasValueAnno && !/RouteLocatorBuilder|RateLimiter|Builder|ServerWebExchange|GatewayFilterChain/i.test(p.paramType || '')) {
            if (UNTRUSTED_INPUT_PATTERN.test(pName) || /String|Object|URI/i.test(p.paramType || '')) {
              ctx.taintedParams.add(pName);
            }
          }
        }
      }

      if (node.type === 'FieldDeclaration') {
        const fName = node.name;
        const hasValueAnno = Array.isArray(node.annotations) && node.annotations.some(a => /Value/i.test(a.name || ''));
        if (fName && (hasValueAnno || (node.initializer && node.initializer.type === 'Literal' && typeof node.initializer.value === 'string'))) {
          ctx.safeLiteralVars.add(fName);
        }
      }

      if (node.type === 'VariableDeclaration' || node.type === 'LocalVariableDeclaration') {
        const varName = node.name || (node.declarator && node.declarator.name);
        const init = node.initializer || (node.declarator && node.declarator.initializer);
        if (varName && init) {
          const initText = astNodeToText(init);
          if (init.type === 'Literal' && typeof init.value === 'string' && !DYNAMIC_TEMPLATE_PATTERN.test(init.value)) {
            ctx.safeLiteralVars.add(varName);
          } else if (/getHeader\s*\(\s*["']Origin["']\s*\)|getOrigin\s*\(|getFirst\s*\(\s*["']Origin["']\s*\)/i.test(initText)) {
            ctx.originVars.add(varName);
            ctx.taintedVars.add(varName);
          } else if (init.type === 'BinaryExpression' || /request|req|exchange|getHeader|getParameter|getQueryParams|getFirst|format|concat/i.test(initText)) {
            ctx.taintedVars.add(varName);
          }
        }
      }

      for (const k of Object.keys(node)) {
        const v = node[k];
        if (Array.isArray(v)) v.forEach(indexWalk);
        else if (v && typeof v === 'object') indexWalk(v);
      }
    };
    if (ast) indexWalk(ast);

    const findEnclosingScopeText = (line) => {
      const scope = methodScopes.find(s => line >= s.startLine && line <= s.endLine);
      return scope ? scope.bodyText : cleanCode;
    };

    const inspectHeaderFilterCall = (methodName, args, line, snippet) => {
      if (args.length === 0) return;
      const firstLiteral = extractStringLiterals(args[0])[0];
      const headerLower = (firstLiteral || '').trim().toLowerCase();

      if (methodName === 'preserveHeader' || methodName === 'preserveHeaders') {
        const literals = extractStringLiterals(args[0]);
        for (const h of literals) {
          const hLow = h.trim().toLowerCase();
          if (HOP_BY_HOP_HEADERS.has(hLow) || hLow === 'host') {
            reportFinding(
              GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
              line,
              1,
              snippet,
              `Gateway filter preserves hop-by-hop or sensitive proxy header "${h}": ${snippet}.`,
              'Remove hop-by-hop headers before forwarding requests upstream and avoid preserving untrusted Host/Connection headers.'
            );
            return;
          }
        }
        return;
      }

      if (HOP_BY_HOP_HEADERS.has(headerLower)) {
        reportFinding(
          GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
          line,
          1,
          snippet,
          `HTTP hop-by-hop header "${firstLiteral}" forwarded in gateway filter: ${snippet}.`,
          'Do not forward RFC 7230 hop-by-hop headers (Connection, Transfer-Encoding, Upgrade, TE, Keep-Alive, Proxy-Authorization) across proxy hops.'
        );
        return;
      }

      if (FORWARDED_HEADERS.has(headerLower)) {
        const valArg = args[1];
        const valUntrusted = valArg
          ? isUntrustedExpr(valArg, ctx, false)
          : /request\.getheader|params|incoming|getFirst|getHeaders/i.test(snippet);
        if (valUntrusted) {
          reportFinding(
            GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
            line,
            1,
            snippet,
            `Untrusted client header forwarded into proxy context without sanitization: ${snippet}.`,
            'Strip or recompute X-Forwarded-* headers and configure ForwardedHeaderFilter with trusted proxy CIDRs.'
          );
        }
      }
    };

    // Pass 2: Walk AST for all 4 rules
    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || astNodeToText(node);
        const args = node.arguments || [];
        const objText = astNodeToText(node.object);

        // GATEWAY-SEC-001: Spring Cloud Gateway .uri(...) / setUri(...)
        if (methodName === 'uri' || methodName === 'setUri') {
          const inRouteContext = hasGatewayContext || /route|path|predicate|filter|routeDef/i.test(objText);
          if (inRouteContext && args.length > 0 && isUntrustedExpr(args[0], ctx, true)) {
            reportFinding(
              GATEWAY_SECURITY_RULES.DYNAMIC_ROUTE_INJECTION,
              line,
              1,
              snippet,
              `Dynamic gateway route destination URI constructed from untrusted input: ${snippet}.`,
              'Use static route definitions or validate dynamic destination hosts against a strict URL/domain allowlist.'
            );
          }
        }

        // GATEWAY-SEC-001: ServerWebExchangeUtils.GATEWAY_REQUEST_URL_ATTR mutation
        if (methodName === 'put' && args.length >= 2 && astNodeToText(args[0]).includes('GATEWAY_REQUEST_URL_ATTR')) {
          if (isUntrustedExpr(args[1], ctx, true)) {
            reportFinding(
              GATEWAY_SECURITY_RULES.DYNAMIC_ROUTE_INJECTION,
              line,
              1,
              snippet,
              `Gateway target URL attribute overwritten with dynamic untrusted URI: ${snippet}.`,
              'Validate target URIs against a strict host/scheme allowlist before mutating GATEWAY_REQUEST_URL_ATTR.'
            );
          }
        }

        // GATEWAY-SEC-001: Envoy Java control plane dynamic hostRewrite / prefixRewrite / cluster
        if (hasEnvoyContext && ENVOY_REWRITE_METHODS.has(methodName) && args.length > 0) {
          if (isUntrustedExpr(args[0], ctx, true)) {
            reportFinding(
              GATEWAY_SECURITY_RULES.DYNAMIC_ROUTE_INJECTION,
              line,
              1,
              snippet,
              `Envoy RouteAction dynamic rewrite configured from untrusted input: ${snippet}.`,
              'Use static host_rewrite_literal/prefix_rewrite values or strictly validate against an internal service allowlist.'
            );
          }
        }

        // GATEWAY-SEC-002: Header smuggling via request header filters / mutate().header()
        if (
          methodName === 'addRequestHeader' ||
          methodName === 'setRequestHeader' ||
          methodName === 'preserveHeader' ||
          methodName === 'preserveHeaders' ||
          (methodName === 'header' && (hasGatewayContext || /mutate|request/i.test(objText)))
        ) {
          inspectHeaderFilterCall(methodName, args, line, snippet);
        }

        // GATEWAY-SEC-002: PreserveHostHeader filter
        if (methodName === 'preserveHostHeader' || (methodName === 'apply' && /PreserveHostHeader/i.test(objText))) {
          reportFinding(
            GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
            line,
            1,
            snippet,
            `PreserveHostHeader gateway filter forwards unvalidated client Host header upstream: ${snippet}.`,
            'Avoid PreserveHostHeader unless upstream hosts validate Host headers against strict virtual host allowlists.'
          );
        }

        // GATEWAY-SEC-002: Envoy Java setUseRemoteAddress(false)
        if (hasEnvoyContext && methodName === 'setUseRemoteAddress' && args.length > 0) {
          const argText = astNodeToText(args[0]);
          if (isBooleanFalse(args[0]) || /\bBoolValue\.of\s*\(\s*false\s*\)/i.test(argText)) {
            reportFinding(
              GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
              line,
              1,
              snippet,
              'Envoy HttpConnectionManager sets use_remote_address to false, trusting client-supplied X-Forwarded-For headers.',
              'Set setUseRemoteAddress(BoolValue.of(true)) so Envoy appends the downstream peer IP and sanitizes untrusted forwarding headers.'
            );
          }
        }

        // GATEWAY-SEC-004: CORS wildcard + allowCredentials(true) or Origin reflection
        if (CORS_ORIGIN_METHODS.has(methodName)) {
          const argLiterals = args.flatMap(a => extractStringLiterals(a));
          const hasWildcard = argLiterals.some(v => v.trim() === '*');
          const scopeText = findEnclosingScopeText(line);
          const hasCredsTrue =
            /\b(?:setAllowCredentials|allowCredentials)\s*\(\s*true\s*\)/.test(scopeText) ||
            /\ballowCredentials\s*=\s*true\b/.test(scopeText);

          if (hasWildcard && hasCredsTrue) {
            reportFinding(
              GATEWAY_SECURITY_RULES.INSECURE_CORS,
              line,
              1,
              snippet,
              'Gateway CORS configuration specifies wildcard origin (*) alongside allowCredentials(true).',
              'Specify explicit trusted origin domains or disable allowCredentials when using wildcard origins.'
            );
          } else if (args.some(a => isOriginReflectionExpr(a, ctx))) {
            reportFinding(
              GATEWAY_SECURITY_RULES.INSECURE_CORS,
              line,
              1,
              snippet,
              `Gateway CORS configuration reflects untrusted client Origin header: ${snippet}.`,
              'Validate the Origin header against an explicit allowlist of trusted origins before returning Access-Control-Allow-Origin.'
            );
          }
        }

        // GATEWAY-SEC-004: Direct Access-Control-Allow-Origin reflection via response header APIs
        if (methodName === 'setAccessControlAllowOrigin' && args.length > 0 && isOriginReflectionExpr(args[0], ctx)) {
          reportFinding(
            GATEWAY_SECURITY_RULES.INSECURE_CORS,
            line,
            1,
            snippet,
            `Gateway response reflects untrusted Origin header into Access-Control-Allow-Origin: ${snippet}.`,
            'Compare the Origin header against a static allowlist of permitted origins.'
          );
        }
        if ((methodName === 'addHeader' || methodName === 'setHeader' || methodName === 'set') && args.length >= 2) {
          const headerKey = extractStringLiterals(args[0])[0] || '';
          if (headerKey.toLowerCase() === 'access-control-allow-origin' && isOriginReflectionExpr(args[1], ctx)) {
            reportFinding(
              GATEWAY_SECURITY_RULES.INSECURE_CORS,
              line,
              1,
              snippet,
              `Gateway response reflects untrusted Origin header into Access-Control-Allow-Origin: ${snippet}.`,
              'Compare the Origin header against a static allowlist of permitted origins.'
            );
          }
        }
      }

      // GATEWAY-SEC-002: NewClass PreserveHostHeaderGatewayFilterFactory
      if (node.type === 'NewClass' && /PreserveHostHeaderGatewayFilterFactory/i.test(node.className || '')) {
        const line = node.line || (parent && parent.line) || 1;
        reportFinding(
          GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
          line,
          1,
          lines[line - 1]?.trim() || node.className,
          'PreserveHostHeaderGatewayFilterFactory instantiated, preserving unvalidated client Host header.',
          'Avoid PreserveHostHeader unless upstream hosts enforce strict Host header allowlisting.'
        );
      }

      // GATEWAY-SEC-004: Kotlin property assignment `config.allowedOrigins = listOf("*")`
      if (isKotlin && node.type === 'MethodInvocation' && typeof node.callee === 'string' && /(?:allowedOrigins|allowedOriginPatterns)\s*=/.test(node.callee)) {
        const line = node.line || 1;
        const snippet = lines[line - 1]?.trim() || node.callee;
        const args = node.arguments || [];
        const hasWildcard = args.some(a => extractStringLiterals(a).some(v => v.trim() === '*'));
        const scopeText = findEnclosingScopeText(line);
        const hasCredsTrue =
          /\ballowCredentials\s*=\s*true\b/.test(scopeText) ||
          /\b(?:setAllowCredentials|allowCredentials)\s*\(\s*true\s*\)/.test(scopeText);
        if (hasWildcard && hasCredsTrue) {
          reportFinding(
            GATEWAY_SECURITY_RULES.INSECURE_CORS,
            line,
            1,
            snippet,
            'Kotlin gateway CORS configuration specifies wildcard origin (*) alongside allowCredentials = true.',
            'Specify explicit trusted origin domains or set allowCredentials = false.'
          );
        } else if (args.some(a => isOriginReflectionExpr(a, ctx))) {
          reportFinding(
            GATEWAY_SECURITY_RULES.INSECURE_CORS,
            line,
            1,
            snippet,
            `Kotlin gateway CORS configuration reflects untrusted Origin header: ${snippet}.`,
            'Validate Origin against an explicit domain allowlist.'
          );
        }
      }

      // GATEWAY-SEC-003: Check for RouteLocator route missing RequestRateLimiter using accurate method body extraction
      if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
        const startLine = node.line || 1;
        const { bodyText } = extractMethodBody(cleanLines, startLine, node);
        const hasFluentRoutes = bodyText.includes('routes()') && bodyText.includes('.route(');
        const hasKotlinDslRoutes = /\broutes\s*\{/.test(bodyText) && /\broute\s*\(/.test(bodyText);
        if ((hasFluentRoutes || hasKotlinDslRoutes) && !RATE_LIMITER_PATTERN.test(bodyText)) {
          reportFinding(
            GATEWAY_SECURITY_RULES.MISSING_RATE_LIMITER,
            startLine,
            1,
            lines[startLine - 1]?.trim() || 'routeLocator(...)',
            'Spring Cloud Gateway route definition configured without a RequestRateLimiter filter.',
            'Attach a RequestRateLimiter filter (e.g. f -> f.requestRateLimiter(c -> c.setRateLimiter(redisRateLimiter))) to prevent backend starvation.'
          );
        }
      }

      // Children traversal
      for (const key of Object.keys(node)) {
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            if (item && typeof item === 'object') visit(item, node);
          }
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    if (ast) visit(ast);

    // Pass 3: Balanced call scanner for Kotlin trailing-lambda DSL (where KotlinParser collapses `.route(...) { ... }`)
    // and fallback when AST parsing fails or is partial.
    if ((isKotlin || !ast) && cleanCode) {
      const targetNames = [
        'uri',
        'setUri',
        'addRequestHeader',
        'setRequestHeader',
        'preserveHeader',
        'preserveHostHeader',
        'addAllowedOrigin',
        'allowedOrigins',
        'setAllowedOrigins',
        'setHostRewriteLiteral',
        'setHostRewriteHeader',
        'setPrefixRewrite',
        'setUseRemoteAddress'
      ];
      const scannedCalls = scanTargetCallsInSource(cleanCode, targetNames);
      for (const call of scannedCalls) {
        const snippet = lines[call.line - 1]?.trim() || `${call.methodName}(${call.rawArgs})`;
        if ((call.methodName === 'uri' || call.methodName === 'setUri') && hasGatewayContext && call.args[0]) {
          if (isRawExprUntrusted(call.args[0], ctx)) {
            reportFinding(
              GATEWAY_SECURITY_RULES.DYNAMIC_ROUTE_INJECTION,
              call.line,
              1,
              snippet,
              `Dynamic gateway route destination URI constructed from untrusted input: ${snippet}.`,
              'Use static route definitions or validate dynamic destination hosts against a strict URL/domain allowlist.'
            );
          }
        } else if (hasEnvoyContext && ENVOY_REWRITE_METHODS.has(call.methodName) && call.args[0]) {
          if (isRawExprUntrusted(call.args[0], ctx)) {
            reportFinding(
              GATEWAY_SECURITY_RULES.DYNAMIC_ROUTE_INJECTION,
              call.line,
              1,
              snippet,
              `Envoy RouteAction dynamic rewrite configured from untrusted input: ${snippet}.`,
              'Use static rewrite values or strictly validate against an internal service allowlist.'
            );
          }
        } else if (call.methodName === 'preserveHostHeader') {
          reportFinding(
            GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
            call.line,
            1,
            snippet,
            `PreserveHostHeader gateway filter forwards unvalidated client Host header upstream: ${snippet}.`,
            'Avoid PreserveHostHeader unless upstream hosts validate Host headers against strict allowlists.'
          );
        } else if (call.methodName === 'addRequestHeader' || call.methodName === 'setRequestHeader' || call.methodName === 'preserveHeader') {
          const hName = unwrapStringLiteral(call.args[0]);
          const hLow = (hName || '').trim().toLowerCase();
          if (HOP_BY_HOP_HEADERS.has(hLow) || (call.methodName === 'preserveHeader' && hLow === 'host')) {
            reportFinding(
              GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
              call.line,
              1,
              snippet,
              `HTTP hop-by-hop header "${hName}" forwarded or preserved in gateway filter: ${snippet}.`,
              'Do not forward or preserve hop-by-hop headers (Connection, Transfer-Encoding, Upgrade, TE, Keep-Alive, Proxy-Authorization).'
            );
          } else if (FORWARDED_HEADERS.has(hLow) && call.args[1] && isRawExprUntrusted(call.args[1], ctx)) {
            reportFinding(
              GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
              call.line,
              1,
              snippet,
              `Untrusted client header forwarded into proxy context without sanitization: ${snippet}.`,
              'Strip or recompute X-Forwarded-* headers and configure ForwardedHeaderFilter with trusted proxy CIDRs.'
            );
          }
        } else if (hasEnvoyContext && call.methodName === 'setUseRemoteAddress' && /false/i.test(call.rawArgs)) {
          reportFinding(
            GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
            call.line,
            1,
            snippet,
            'Envoy HttpConnectionManager sets use_remote_address to false.',
            'Set setUseRemoteAddress(BoolValue.of(true)) to sanitize untrusted X-Forwarded-For headers.'
          );
        } else if (CORS_ORIGIN_METHODS.has(call.methodName) && call.args[0]) {
          const arg0Trim = call.args[0].trim();
          const scopeText = findEnclosingScopeText(call.line);
          const hasCredsTrue =
            /\ballowCredentials\s*=\s*true\b/.test(scopeText) ||
            /\b(?:setAllowCredentials|allowCredentials)\s*\(\s*true\s*\)/.test(scopeText);
          const hasWildcard = call.args.some(a => unwrapStringLiteral(a) === '*' || /\(\s*["']\*["']\s*\)/.test(a));
          if (hasWildcard && hasCredsTrue) {
            reportFinding(
              GATEWAY_SECURITY_RULES.INSECURE_CORS,
              call.line,
              1,
              snippet,
              'Gateway CORS configuration specifies wildcard origin (*) alongside allowCredentials(true).',
              'Specify explicit trusted origin domains or disable allowCredentials when using wildcard origins.'
            );
          } else if (
            ctx.originVars.has(arg0Trim) ||
            /getHeader\s*\(\s*["']Origin["']\s*\)|getOrigin\s*\(|getFirst\s*\(\s*["']Origin["']\s*\)/i.test(call.rawArgs)
          ) {
            reportFinding(
              GATEWAY_SECURITY_RULES.INSECURE_CORS,
              call.line,
              1,
              snippet,
              `Gateway CORS configuration reflects untrusted client Origin header: ${snippet}.`,
              'Validate the Origin header against an explicit allowlist of trusted origins.'
            );
          }
        }
      }

      // Kotlin property assignment fallback inside collapsed blocks/lambdas (e.g. .apply { allowedOrigins = listOf("*"); allowCredentials = true })
      const ktAssignRe = /\b(?:allowedOrigins|allowedOriginPatterns)\s*=\s*(?:listOf|mutableListOf|arrayListOf|setOf)\s*\(\s*["']\*["']\s*\)/g;
      let ktMatch;
      while ((ktMatch = ktAssignRe.exec(cleanCode)) !== null) {
        const line = cleanCode.slice(0, ktMatch.index).split(/\r?\n/).length;
        const scopeText = findEnclosingScopeText(line);
        if (/\ballowCredentials\s*=\s*true\b/.test(scopeText)) {
          reportFinding(
            GATEWAY_SECURITY_RULES.INSECURE_CORS,
            line,
            1,
            lines[line - 1]?.trim() || ktMatch[0],
            'Kotlin gateway CORS configuration specifies wildcard origin (*) alongside allowCredentials = true.',
            'Specify explicit trusted origin domains or set allowCredentials = false.'
          );
        }
      }
    }

    return findings;
  }

  /**
   * Direct source audit for Java and Kotlin
   */
  auditSource(source, filename = 'GatewayConfig.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit configuration files (application.yml, application.properties, gateway.yaml, envoy.yaml)
   */
  auditConfigFile(filePath) {
    const findings = [];
    if (!fs.existsSync(filePath)) return findings;

    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const relPath = path.basename(filePath);
    const seenKeys = new Set();

    const addFinding = (rule, line, snippet, message, remediation) => {
      const key = `${rule.ruleId}:${line}`;
      if (seenKeys.has(key)) return;
      seenKeys.add(key);
      findings.push({
        ruleId: rule.ruleId,
        cwe: rule.cwe,
        name: rule.name,
        severity: rule.severity,
        filename: relPath,
        line,
        col: 1,
        snippet,
        message,
        remediation
      });
    };

    const hasTrustedProxies = /trusted-proxies|trustedProxies/i.test(content);

    // Properties-format accumulators
    const propRoutes = new Map(); // index -> { line, snippet, hasRateLimiter }
    const propCors = new Map(); // mappingKey -> { line, snippet, hasWildcard, allowCreds }
    let propDefaultRateLimiter = false;

    // YAML state tracking
    let inGlobalCors = false;
    let corsSectionIndent = -1;
    let corsHasWildcard = false;
    let corsAllowCredentials = false;
    let corsReported = false;
    let inAllowedOriginsList = false;
    let originsListIndent = -1;

    let inForwarded = false;
    let forwardedIndent = -1;

    let inDefaultFilters = false;
    let defaultFiltersIndent = -1;
    let yamlDefaultRateLimiter = false;

    let inEnvoyVirtualHosts = false;
    let envoyVhostIndent = -1;

    let inRoutes = false;
    let routesIndent = -1;
    let currentRouteActive = false;
    let currentRouteHasRateLimiter = false;
    let currentRouteLine = 1;
    let pendingHeaderFilter = false;
    let pendingHeaderFilterIndent = -1;
    let pendingForwardedHeaderName = null;

    const flushCurrentYamlRoute = () => {
      if (currentRouteActive && !currentRouteHasRateLimiter && !yamlDefaultRateLimiter) {
        addFinding(
          GATEWAY_SECURITY_RULES.MISSING_RATE_LIMITER,
          currentRouteLine,
          lines[currentRouteLine - 1]?.trim() || '',
          'Spring Cloud Gateway route configured without RequestRateLimiter filter.',
          'Add a RequestRateLimiter filter to the route filters list to prevent DoS.'
        );
      }
      currentRouteActive = false;
      currentRouteHasRateLimiter = false;
    };

    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i];
      const trimmedRaw = rawLine.trim();
      const lineNum = i + 1;

      if (!trimmedRaw || trimmedRaw.startsWith('#') || trimmedRaw.startsWith(';')) continue;

      // Strip inline comment outside quotes while preserving #{...} SpEL expressions
      const trimmed = trimmedRaw.replace(/\s+#(?!\{).*$/, '').trim();
      if (!trimmed) continue;

      const indent = rawLine.search(/\S/);

      // --- Properties syntax check ---
      if (/^[a-zA-Z0-9_.\-\[\]'/*]+\s*=/.test(trimmed)) {
        const eqIdx = trimmed.indexOf('=');
        const propKey = trimmed.slice(0, eqIdx).trim();
        const propVal = trimmed.slice(eqIdx + 1).trim();

        if (/default-filters/i.test(propKey) && RATE_LIMITER_PATTERN.test(propVal)) {
          propDefaultRateLimiter = true;
        }

        const routePropMatch = /routes\[(\d+)\]\.(.+)$/i.exec(propKey);
        if (routePropMatch) {
          const idx = routePropMatch[1];
          const subKey = routePropMatch[2];
          if (!propRoutes.has(idx)) {
            propRoutes.set(idx, { line: lineNum, snippet: trimmed, hasRateLimiter: false });
          }
          const entry = propRoutes.get(idx);
          if (/^uri$/i.test(subKey) && DYNAMIC_TEMPLATE_PATTERN.test(propVal)) {
            addFinding(
              GATEWAY_SECURITY_RULES.DYNAMIC_ROUTE_INJECTION,
              lineNum,
              trimmed,
              `Dynamic gateway route URI template in properties: ${trimmed}.`,
              'Use static route URIs or validate target hosts against a strict allowlist.'
            );
          }
          if (RATE_LIMITER_PATTERN.test(propVal)) {
            entry.hasRateLimiter = true;
          }
          if (/PreserveHostHeader/i.test(propVal)) {
            addFinding(
              GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
              lineNum,
              trimmed,
              'PreserveHostHeader filter enabled in properties configuration.',
              'Avoid PreserveHostHeader unless upstream hosts enforce strict Host validation.'
            );
          }
          const hdrAssign = /(?:AddRequestHeader|SetRequestHeader)\s*=\s*([^,\s]+)\s*,\s*(.+)$/i.exec(propVal);
          if (hdrAssign) {
            const hLow = hdrAssign[1].trim().toLowerCase();
            if (HOP_BY_HOP_HEADERS.has(hLow)) {
              addFinding(
                GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
                lineNum,
                trimmed,
                `HTTP hop-by-hop header "${hdrAssign[1]}" configured in gateway filter.`,
                'Remove hop-by-hop headers instead of forwarding them.'
              );
            } else if (FORWARDED_HEADERS.has(hLow) && DYNAMIC_TEMPLATE_PATTERN.test(hdrAssign[2])) {
              addFinding(
                GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
                lineNum,
                trimmed,
                `Untrusted ${hdrAssign[1]} header forwarded dynamically.`,
                'Configure trusted proxies instead of forwarding raw client headers.'
              );
            }
          }
          continue;
        }

        const corsPropMatch = /cors-configurations\.(.+)\.(allowed-?origins?|allowed-?origin-?patterns?|allow-?credentials)$/i.exec(propKey);
        if (corsPropMatch) {
          const mapKey = corsPropMatch[1];
          const field = corsPropMatch[2].toLowerCase();
          if (!propCors.has(mapKey)) {
            propCors.set(mapKey, { line: lineNum, snippet: trimmed, hasWildcard: false, allowCreds: false });
          }
          const cEntry = propCors.get(mapKey);
          if (field.startsWith('allowed') && /\*/.test(propVal)) {
            cEntry.hasWildcard = true;
            cEntry.line = lineNum;
            cEntry.snippet = trimmed;
          }
          if (field.includes('credentials') && /^true$/i.test(propVal)) {
            cEntry.allowCreds = true;
            cEntry.line = lineNum;
            cEntry.snippet = trimmed;
          }
          continue;
        }

        if (/forwarded\.enabled$/i.test(propKey) && /^true$/i.test(propVal) && !hasTrustedProxies) {
          addFinding(
            GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
            lineNum,
            trimmed,
            'Gateway proxy forwarding enabled without explicit trusted-proxies CIDR allowlist.',
            'Configure server.forward-headers-strategy=framework with trusted-proxies CIDR ranges.'
          );
        }
        continue;
      }

      // --- YAML / Conf state transitions ---
      if (inGlobalCors && indent <= corsSectionIndent && !trimmed.startsWith('-')) {
        inGlobalCors = false;
        inAllowedOriginsList = false;
      }
      if (inForwarded && indent <= forwardedIndent) {
        inForwarded = false;
      }
      if (inDefaultFilters && indent <= defaultFiltersIndent && !trimmed.startsWith('-')) {
        inDefaultFilters = false;
      }
      if (inEnvoyVirtualHosts && indent <= envoyVhostIndent && !trimmed.startsWith('-')) {
        inEnvoyVirtualHosts = false;
      }
      if (inRoutes && (indent < routesIndent || (indent === routesIndent && !trimmed.startsWith('-')))) {
        flushCurrentYamlRoute();
        inRoutes = false;
      }
      if (pendingHeaderFilter && indent <= pendingHeaderFilterIndent && !trimmed.startsWith('-')) {
        pendingHeaderFilter = false;
        pendingForwardedHeaderName = null;
      }

      // Track Envoy virtual_hosts block so Envoy routes aren't mistaken for Spring Cloud Gateway routes
      if (/^-?\s*virtual_hosts\s*:/i.test(trimmed)) {
        inEnvoyVirtualHosts = true;
        envoyVhostIndent = indent;
      }

      // GATEWAY-SEC-004: YAML globalcors / cors-configurations
      if (/^(?:globalcors|cors-configurations|spring\.cloud\.gateway\.globalcors)\s*:/i.test(trimmed)) {
        inGlobalCors = true;
        corsSectionIndent = indent;
        corsHasWildcard = false;
        corsAllowCredentials = false;
        corsReported = false;
        inAllowedOriginsList = false;
      } else if (inGlobalCors) {
        if (/^['"]?\[?\/[^\s]*\]?['"]?\s*:/i.test(trimmed)) {
          corsHasWildcard = false;
          corsAllowCredentials = false;
          corsReported = false;
          inAllowedOriginsList = false;
        } else {
          const originLineMatch = /^(?:allowed-?origins?|allowed-?origin-?patterns?)\s*:\s*(.*)$/i.exec(trimmed);
          if (originLineMatch) {
            const rhs = originLineMatch[1].trim();
            if (!rhs) {
              inAllowedOriginsList = true;
              originsListIndent = indent;
            } else {
              inAllowedOriginsList = false;
              if (/(?:^|[\s\[,"'])\*(?:$|[\s\],"'])/.test(rhs)) {
                corsHasWildcard = true;
              }
            }
          } else if (inAllowedOriginsList) {
            if (indent > originsListIndent && /^-\s*["']?\*["']?\s*$/.test(trimmed)) {
              corsHasWildcard = true;
            } else if (indent <= originsListIndent && !trimmed.startsWith('-')) {
              inAllowedOriginsList = false;
            }
          }

          if (/^allow-?credentials\s*:\s*true\b/i.test(trimmed)) {
            corsAllowCredentials = true;
          }

          if (corsHasWildcard && corsAllowCredentials && !corsReported) {
            addFinding(
              GATEWAY_SECURITY_RULES.INSECURE_CORS,
              lineNum,
              trimmed,
              'Gateway global CORS allows wildcard origins alongside allowCredentials: true.',
              'Restrict allowedOrigins to trusted domains or set allowCredentials: false.'
            );
            corsReported = true;
          }
        }
      }

      // GATEWAY-SEC-002: Forwarded headers & Envoy use_remote_address
      if (/^forwarded\s*:/i.test(trimmed)) {
        inForwarded = true;
        forwardedIndent = indent;
      } else if (((inForwarded && /^enabled\s*:\s*true\b/i.test(trimmed)) || /forwarded\.enabled\s*:\s*true\b/i.test(trimmed)) && !hasTrustedProxies) {
        addFinding(
          GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
          lineNum,
          trimmed,
          'Gateway proxy forwarding enabled without explicit trusted-proxies CIDR allowlist.',
          'Configure server.forward-headers-strategy=framework with trusted-proxies CIDR ranges.'
        );
      }

      if (/["']?use_remote_address["']?\s*:\s*false\b/i.test(trimmed) || /\buse_remote_address\s*=\s*false\b/i.test(trimmed)) {
        addFinding(
          GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
          lineNum,
          trimmed,
          'Envoy HttpConnectionManager sets use_remote_address: false, trusting client X-Forwarded-For headers.',
          'Set use_remote_address: true in Envoy HttpConnectionManager to sanitize client forwarding headers.'
        );
      }

      // GATEWAY-SEC-001: Envoy YAML dynamic host_rewrite_literal / prefix_rewrite
      if (/^(?:host_rewrite_literal|host_rewrite|prefix_rewrite)\s*:\s*(.+)$/i.test(trimmed) && DYNAMIC_TEMPLATE_PATTERN.test(trimmed)) {
        addFinding(
          GATEWAY_SECURITY_RULES.DYNAMIC_ROUTE_INJECTION,
          lineNum,
          trimmed,
          `Envoy route rewrite configured with dynamic template: ${trimmed}.`,
          'Use static host_rewrite_literal/prefix_rewrite values or strict allowlist validation.'
        );
      }

      // Default filters
      if (/^default-filters\s*:/i.test(trimmed)) {
        inDefaultFilters = true;
        defaultFiltersIndent = indent;
      } else if (inDefaultFilters && RATE_LIMITER_PATTERN.test(trimmed)) {
        yamlDefaultRateLimiter = true;
      }

      // GATEWAY-SEC-002: YAML filter smuggling checks (PreserveHostHeader / AddRequestHeader / SetRequestHeader)
      if (/^-\s*(?:name\s*:\s*)?PreserveHostHeader\b/i.test(trimmed) || /^filters\s*:\s*\[[^\]]*\bPreserveHostHeader\b[^\]]*\]/i.test(trimmed)) {
        addFinding(
          GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
          lineNum,
          trimmed,
          'PreserveHostHeader gateway filter configured in YAML, forwarding unvalidated client Host header.',
          'Remove PreserveHostHeader or enforce strict upstream Host validation.'
        );
      }

      const inlineFilterMatch = /^-\s*(AddRequestHeader|SetRequestHeader)\s*=\s*([^,\s]+)\s*,\s*(.+)$/i.exec(trimmed);
      if (inlineFilterMatch) {
        const hLow = inlineFilterMatch[2].trim().toLowerCase();
        if (HOP_BY_HOP_HEADERS.has(hLow)) {
          addFinding(
            GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
            lineNum,
            trimmed,
            `HTTP hop-by-hop header "${inlineFilterMatch[2]}" forwarded by ${inlineFilterMatch[1]} filter.`,
            'Do not forward hop-by-hop headers (Connection, Transfer-Encoding, Upgrade, TE, Keep-Alive, Proxy-Authorization).'
          );
        } else if (FORWARDED_HEADERS.has(hLow) && DYNAMIC_TEMPLATE_PATTERN.test(inlineFilterMatch[3])) {
          addFinding(
            GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
            lineNum,
            trimmed,
            `Untrusted ${inlineFilterMatch[2]} header forwarded dynamically in YAML filter.`,
            'Strip client forwarding headers and configure trusted-proxies.'
          );
        }
      }

      if (/^-\s*name\s*:\s*(?:AddRequestHeader|SetRequestHeader)\b/i.test(trimmed)) {
        pendingHeaderFilter = true;
        pendingHeaderFilterIndent = indent;
        pendingForwardedHeaderName = null;
      } else if (pendingHeaderFilter) {
        const hdrNameMatch = /^name\s*:\s*["']?([^"'\s]+)["']?/i.exec(trimmed);
        const hdrValMatch = /^value\s*:\s*(.+)$/i.exec(trimmed);
        if (hdrNameMatch) {
          const rawH = hdrNameMatch[1].trim();
          const hLow = rawH.toLowerCase();
          if (HOP_BY_HOP_HEADERS.has(hLow)) {
            addFinding(
              GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
              lineNum,
              trimmed,
              `HTTP hop-by-hop header "${rawH}" configured in gateway filter args.`,
              'Do not forward hop-by-hop headers across proxy boundaries.'
            );
            pendingHeaderFilter = false;
            pendingForwardedHeaderName = null;
          } else if (FORWARDED_HEADERS.has(hLow)) {
            pendingForwardedHeaderName = rawH;
          }
        } else if (hdrValMatch && pendingForwardedHeaderName && (DYNAMIC_TEMPLATE_PATTERN.test(hdrValMatch[1]) || /request|header/i.test(hdrValMatch[1]))) {
          addFinding(
            GATEWAY_SECURITY_RULES.HEADER_SMUGGLING,
            lineNum,
            trimmed,
            `Untrusted ${pendingForwardedHeaderName} header forwarded dynamically in YAML filter.`,
            'Strip client forwarding headers and configure trusted-proxies.'
          );
          pendingHeaderFilter = false;
          pendingForwardedHeaderName = null;
        }
      }

      // GATEWAY-SEC-003 & GATEWAY-SEC-001: Spring Cloud Gateway YAML routes
      if (/^routes\s*:/i.test(trimmed) && !inEnvoyVirtualHosts) {
        inRoutes = true;
        routesIndent = indent;
      }

      if (/^-\s*id\s*:\s*\S+/i.test(trimmed) || (inRoutes && /^-\s*uri\s*:\s*\S+/i.test(trimmed) && !currentRouteActive)) {
        flushCurrentYamlRoute();
        inRoutes = true;
        currentRouteActive = true;
        currentRouteHasRateLimiter = false;
        currentRouteLine = lineNum;
      }

      if (inRoutes || currentRouteActive) {
        if (/^-?\s*uri\s*:\s*(.+)$/i.test(trimmed) && DYNAMIC_TEMPLATE_PATTERN.test(trimmed)) {
          addFinding(
            GATEWAY_SECURITY_RULES.DYNAMIC_ROUTE_INJECTION,
            lineNum,
            trimmed,
            `Dynamic gateway route URI template detected in configuration: ${trimmed}.`,
            'Use static route URIs or validate dynamic destination templates against a strict allowlist.'
          );
        }
        if (RATE_LIMITER_PATTERN.test(trimmed)) {
          currentRouteHasRateLimiter = true;
        }
      }
    }

    flushCurrentYamlRoute();

    // Flush properties accumulators
    for (const [, entry] of propRoutes.entries()) {
      if (!entry.hasRateLimiter && !propDefaultRateLimiter) {
        addFinding(
          GATEWAY_SECURITY_RULES.MISSING_RATE_LIMITER,
          entry.line,
          entry.snippet,
          'Spring Cloud Gateway route configured without RequestRateLimiter filter.',
          'Add a RequestRateLimiter filter to the route filters list to prevent DoS.'
        );
      }
    }

    for (const [, cEntry] of propCors.entries()) {
      if (cEntry.hasWildcard && cEntry.allowCreds) {
        addFinding(
          GATEWAY_SECURITY_RULES.INSECURE_CORS,
          cEntry.line,
          cEntry.snippet,
          'Gateway global CORS allows wildcard origins alongside allowCredentials: true.',
          'Restrict allowedOrigins to trusted domains or set allowCredentials: false.'
        );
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
    if (ext === '.yml' || ext === '.yaml' || ext === '.properties' || ext === '.conf' || ext === '.json') {
      return this.auditConfigFile(filePath);
    }
    return [];
  }

  /**
   * Export structured JSON and Markdown reports
   */
  exportGatewayReport(findings = [], outputPath = null, format = 'json') {
    const normalizedFindings = Array.isArray(findings) ? findings : [];
    const counts = {
      totalFindings: normalizedFindings.length,
      critical: normalizedFindings.filter(f => f.severity === 'CRITICAL').length,
      high: normalizedFindings.filter(f => f.severity === 'HIGH').length,
      medium: normalizedFindings.filter(f => f.severity === 'MEDIUM').length,
      low: normalizedFindings.filter(f => f.severity === 'LOW').length
    };

    const reportData = {
      subsystem: 'gateway-security-auditor',
      version: '3.10.0',
      timestamp: new Date().toISOString(),
      totalFindings: counts.totalFindings,
      critical: counts.critical,
      high: counts.high,
      medium: counts.medium,
      low: counts.low,
      summary: { ...counts },
      findings: normalizedFindings
    };

    if (outputPath) {
      const dir = path.dirname(outputPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    }

    const isMarkdown = format === 'markdown' || format === 'md' || (outputPath && outputPath.endsWith('.md'));

    if (!isMarkdown) {
      const jsonContent = JSON.stringify(reportData, null, 2);
      if (outputPath) fs.writeFileSync(outputPath, jsonContent, 'utf8');
      return jsonContent;
    }

    // Markdown format
    let md = `# Envoy & Spring Cloud Gateway Security Audit Report\n\n`;
    md += `Generated: ${reportData.timestamp}\n`;
    md += `Subsystem: ${reportData.subsystem} v${reportData.version}\n\n`;
    md += `## Executive Summary\n\n`;
    md += `- **Total Findings**: ${counts.totalFindings}\n`;
    md += `- **Critical**: ${counts.critical}\n`;
    md += `- **High**: ${counts.high}\n`;
    md += `- **Medium**: ${counts.medium}\n`;
    md += `- **Low**: ${counts.low}\n\n`;

    md += `## Detailed Findings\n\n`;
    if (normalizedFindings.length === 0) {
      md += `*No gateway security vulnerabilities detected.*\n`;
    } else {
      for (const f of normalizedFindings) {
        md += `### [${f.severity}] ${f.ruleId}: ${f.name}\n\n`;
        md += `- **File**: \`${f.filename}:${f.line}\`\n`;
        md += `- **CWE**: ${f.cwe}\n`;
        md += `- **Message**: ${f.message}\n`;
        md += `- **Code Snippet**:\n\`\`\`java\n${f.snippet}\n\`\`\`\n`;
        md += `- **Remediation**: ${f.remediation}\n\n`;
      }
    }

    if (outputPath) fs.writeFileSync(outputPath, md, 'utf8');
    return md;
  }
}
