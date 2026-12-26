// Role: OpenSearch & Apache Lucene Custom Tokenizer Bytecode Sandboxing & Regex ReDoS Auditor
// Flow: Inspect Java/Kotlin AST and OpenSearch/Lucene config -> detect polynomial ReDoS in regex tokenizers, unconstrained buffer allocations in token filters, custom plugin classloading escapes bypassing JSM, and unauthenticated cluster transport -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering OpenSearch 2.x+, Apache Lucene 9.x/10.x, Elasticsearch 7.x/8.x, and opensearch.yml / plugin-security.policy

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const TOKENIZER_SECURITY_RULES = {
  REGEX_REDOS_TOKENIZER: {
    ruleId: 'SEARCH-SEC-005',
    cwe: 'CWE-1333',
    name: 'Catastrophic Backtracking Polynomial ReDoS in Custom Regex Tokenizers',
    severity: 'HIGH',
    description: 'Detects vulnerable nested quantifier regexes like (a+)+, ([a-zA-Z]+)*, (x|y+)+ in PatternTokenizer, PatternReplaceCharFilter, PatternAnalyzer, leading to catastrophic polynomial/exponential ReDoS backtracking, worker thread starvation, and cluster node unresponsiveness.'
  },
  UNCONSTRAINED_BUFFER_ALLOCATION: {
    ruleId: 'SEARCH-SEC-006',
    cwe: 'CWE-400',
    name: 'Unconstrained Byte Array Allocations in Custom Lucene TokenFilter Buffers',
    severity: 'HIGH',
    description: 'Detects custom TokenFilter or CharTokenizer expanding termAtt.resizeBuffer or allocating byte/char arrays without upper bounds or MAX_TOKEN_LENGTH checks, triggering heap exhaustion, OutOfMemoryError, and cluster node eviction.'
  },
  PLUGIN_CLASSLOADING_ESCAPE: {
    ruleId: 'SEARCH-SEC-007',
    cwe: 'CWE-693',
    name: 'Custom Plugin Classloading Escapes Bypassing OpenSearch Java Security Manager',
    severity: 'CRITICAL',
    description: 'Detects AccessController.doPrivileged with unrestricted permissions or URLClassLoader creating custom classloaders in OpenSearch plugin code or wildcard permissions in plugin-security.policy, bypassing Java Security Manager (JSM) sandboxing and seccomp controls.'
  },
  UNAUTHENTICATED_CLUSTER_TRANSPORT: {
    ruleId: 'SEARCH-SEC-008',
    cwe: 'CWE-306',
    name: 'Unauthenticated OpenSearch Cluster Transport Coordinator Communication',
    severity: 'HIGH',
    description: 'Detects plugins.security.disabled: true or plugins.security.ssl.transport.enabled: false in opensearch.yml or elasticsearch.yml, exposing internal node-to-node transport communication (port 9300) to unauthenticated cluster takeover or MITM interception.'
  }
};

// Aliases for direct lookup by ruleId
TOKENIZER_SECURITY_RULES['SEARCH-SEC-005'] = TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER;
TOKENIZER_SECURITY_RULES['SEARCH-SEC-006'] = TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION;
TOKENIZER_SECURITY_RULES['SEARCH-SEC-007'] = TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE;
TOKENIZER_SECURITY_RULES['SEARCH-SEC-008'] = TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT;

/**
 * Strips block and line comments while preserving line count
 */
export function stripCommentsPreserveLines(source) {
  if (!source) return '';
  return source
    .replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '))
    .replace(/(?<![:/])\/\/[^\n]*/g, '');
}

/**
 * Extracts string literal value from AST node
 */
export function extractStringLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Literal') {
    if (node.literalType === 'string') return String(node.value ?? '');
    if (!node.literalType && typeof node.value === 'string') {
      return node.value;
    }
    return typeof node.value === 'string' ? node.value : null;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = extractStringLiteral(node.left);
    const right = extractStringLiteral(node.right);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

/**
 * Detects catastrophic backtracking polynomial/exponential ReDoS patterns in regular expressions
 * E.g., (a+)+, ([a-zA-Z]+)*, (x|y+)+, (a|b+)*, (.*)*, (\w+)+, ([0-9]+)+, ((a)+)+
 */
export function isCatastrophicBacktrackingRegex(pattern) {
  if (!pattern || typeof pattern !== 'string') return false;

  const clean = pattern.trim();
  if (!clean.includes('(')) return false;

  // Fast check: must have at least 2 repetition quantifiers (+, *, or {n,})
  const quantifiers = clean.match(/[+*]|\{\s*\d+\s*,\s*\d*\s*\}/g);
  if (!quantifiers || quantifiers.length < 2) {
    return false;
  }

  // Known high-risk nested quantifier heuristics:
  const nestedQuantifierRegexes = [
    // (group+)+ or (group+)* or (group*)+ or (group*)*
    /\((?:[^()\\]|\\.)*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\})/,
    // (a|b+)+ or (x+|y)+ or (foo|bar+)*
    /\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\})/,
    // (a+|b+)+
    /\((?:(?:[^()\\]|\\.)*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\})\s*\|\s*(?:[^()\\]|\\.)*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\}))+\)\s*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\})/,
    // ([a-z]+)* or ([0-9]+)+
    /\(\[[^\]\\]*(?:\\.[^\]\\]*)*\]\s*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\})\s*\)\s*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\})/,
    // (.*)+ or (.+)* or (.*)*
    /\(\s*\.\s*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\})\s*\)\s*(?:[+*]|\{\s*\d+\s*,\s*\d*\s*\})/
  ];

  for (const regex of nestedQuantifierRegexes) {
    if (regex.test(clean)) return true;
  }

  // Token-based state machine for arbitrary nested parentheses with quantifiers
  try {
    let inCharClass = false;
    const groupStack = [];

    for (let i = 0; i < clean.length; i++) {
      const c = clean[i];

      if (c === '\\') {
        i++; // skip escaped character
        continue;
      }

      if (inCharClass) {
        if (c === ']') inCharClass = false;
        continue;
      }

      if (c === '[') {
        inCharClass = true;
        continue;
      }

      if (c === '(') {
        groupStack.push({ hasInnerQuantifier: false });
        continue;
      }

      if (c === ')') {
        const grp = groupStack.pop();
        if (!grp) continue;

        let nextIdx = i + 1;
        while (nextIdx < clean.length && clean[nextIdx] === ' ') nextIdx++;

        let isOuterQuantified = false;
        if (nextIdx < clean.length) {
          const nextChar = clean[nextIdx];
          if (nextChar === '+' || nextChar === '*') {
            isOuterQuantified = true;
          } else if (nextChar === '{') {
            const closingBrace = clean.indexOf('}', nextIdx);
            if (closingBrace !== -1) {
              const range = clean.slice(nextIdx + 1, closingBrace);
              if (/^\d+\s*,\s*\d*$/.test(range)) {
                isOuterQuantified = true;
              }
            }
          }
        }

        if (grp.hasInnerQuantifier && isOuterQuantified) {
          return true;
        }

        if (isOuterQuantified && groupStack.length > 0) {
          groupStack[groupStack.length - 1].hasInnerQuantifier = true;
        }
        continue;
      }

      if (c === '+' || c === '*') {
        if (groupStack.length > 0) {
          groupStack[groupStack.length - 1].hasInnerQuantifier = true;
        }
        continue;
      }

      if (c === '{') {
        const closingBrace = clean.indexOf('}', i);
        if (closingBrace !== -1) {
          const range = clean.slice(i + 1, closingBrace);
          if (/^\d+\s*,\s*\d*$/.test(range) && groupStack.length > 0) {
            groupStack[groupStack.length - 1].hasInnerQuantifier = true;
          }
        }
      }
    }
  } catch {
    // fallback
  }

  return false;
}

export class TokenizerSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit Java or Kotlin source code
   */
  auditSource(code, filename = 'CustomTokenizer.java') {
    if (!code || typeof code !== 'string') return [];

    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts') ||
      code.includes('fun ') || code.includes('val ') || code.includes('var ');

    let ast = null;
    try {
      if (isKotlin) {
        ast = KotlinParser.parse(code, filename);
      } else {
        const preprocessed = code.replace(/\.<[A-Za-z0-9_,\s<>]+>/g, '.');
        ast = JavaParser.parse(preprocessed, filename);
      }
    } catch {
      // In case of syntax error, ast remains null and regex fallback operates
    }

    const findings = [];
    if (ast) {
      findings.push(...this.auditAst(ast, filename, code));
    }

    findings.push(...this.auditRegexPatterns(code, filename));

    // Deduplicate findings by ruleId and line
    const seen = new Set();
    const deduped = [];
    for (const f of findings) {
      const key = `${f.ruleId}:${f.filename}:${f.line}`;
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(f);
      }
    }
    return deduped;
  }

  /**
   * Walk AST to detect SEARCH-SEC-005, SEARCH-SEC-006, SEARCH-SEC-007, SEARCH-SEC-008
   */
  auditAst(ast, filename, code) {
    const findings = [];
    if (!ast) return findings;

    const lines = code ? code.split(/\r?\n/) : [];
    const getSnippet = (lineNum) => {
      const idx = Math.max(0, lineNum - 1);
      return lines[idx]?.trim() || '';
    };

    const hasUpperBoundsCheck = (methodCode) => {
      return (
        methodCode.includes('MAX_TOKEN_LENGTH') ||
        methodCode.includes('DEFAULT_MAX_TOKEN_LENGTH') ||
        methodCode.includes('MAX_BUFFER_SIZE') ||
        methodCode.includes('MAX_SIZE') ||
        methodCode.includes('MAX_LENGTH') ||
        methodCode.includes('Math.min(') ||
        /if\s*\([^)]*(?:>|>=|<|<=)\s*(?:[A-Z_0-9]+|\d{2,})\)/.test(methodCode) ||
        /throw\s+new\s+(?:IllegalArgumentException|MaxBytesLengthExceededException)/.test(methodCode)
      );
    };

    let currentClassName = '';
    let currentClassIsFilterOrTokenizer = false;
    let currentClassIsOpenSearchPlugin = false;
    let currentMethodName = '';
    let currentMethodHasUpperBounds = false;

    const traverse = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Track Class / Type declaration
      if (node.type === 'TypeDeclaration' || node.type === 'ClassDeclaration' || node.type === 'Class') {
        currentClassName = node.name || '';
        const superClass = node.superClass || node.extends || '';
        const ifaces = Array.isArray(node.implements) ? node.implements : (Array.isArray(node.interfaces) ? node.interfaces : []);

        const filterOrTokenizerTypes = ['TokenFilter', 'Tokenizer', 'CharTokenizer', 'CharFilter', 'FilteringTokenFilter'];
        const pluginTypes = ['Plugin', 'AnalysisPlugin', 'ActionPlugin', 'SearchPlugin', 'ClusterPlugin', 'IngestPlugin'];

        currentClassIsFilterOrTokenizer = (
          filterOrTokenizerTypes.includes(superClass) ||
          ifaces.some(i => filterOrTokenizerTypes.includes(typeof i === 'string' ? i : (i.name || ''))) ||
          /Tokenizer|TokenFilter|CharFilter/i.test(currentClassName)
        );

        currentClassIsOpenSearchPlugin = (
          pluginTypes.includes(superClass) ||
          ifaces.some(i => pluginTypes.includes(typeof i === 'string' ? i : (i.name || ''))) ||
          /Plugin/i.test(currentClassName) ||
          /opensearch|elasticsearch/i.test(filename) ||
          code.includes('org.opensearch.plugins') ||
          code.includes('org.elasticsearch.plugins')
        );
      }

      // Track Method Declaration
      if (node.type === 'MethodDeclaration' || node.type === 'Method') {
        currentMethodName = node.name || '';
        const methodStr = JSON.stringify(node);
        currentMethodHasUpperBounds = hasUpperBoundsCheck(methodStr) || hasUpperBoundsCheck(code);
      }

      // 1. SEARCH-SEC-005: PatternTokenizer, PatternReplaceCharFilter, PatternAnalyzer instantiation
      if (node.type === 'NewClass') {
        const clsName = node.className || '';
        const lineNum = node.line || 1;

        if (clsName === 'PatternTokenizer' || clsName === 'PatternReplaceCharFilter' || clsName === 'PatternAnalyzer') {
          const args = node.arguments || [];
          for (const arg of args) {
            let patternStr = null;

            if (arg && arg.type === 'MethodInvocation' && (arg.methodName === 'compile' || arg.name === 'compile')) {
              const compArgs = arg.arguments || [];
              if (compArgs.length >= 1) {
                patternStr = extractStringLiteral(compArgs[0]);
              }
            } else if (arg && arg.type === 'Literal') {
              patternStr = extractStringLiteral(arg);
            }

            if (patternStr && isCatastrophicBacktrackingRegex(patternStr)) {
              findings.push({
                ruleId: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.ruleId,
                cwe: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.cwe,
                name: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.name,
                severity: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.severity,
                filename,
                line: lineNum,
                col: node.col || 1,
                snippet: getSnippet(lineNum),
                message: `Catastrophic backtracking ReDoS pattern '${patternStr}' detected in ${clsName} construction.`,
                remediation: 'Eliminate nested quantifiers (e.g. rewrite (a+)+ to a+ or use possessive/atomic quantifiers) and bound input token lengths.'
              });
            }
          }
        }

        // SEARCH-SEC-007: Custom classloader creation in plugin
        if (clsName === 'URLClassLoader' || clsName === 'ClassLoader' || (clsName.endsWith('ClassLoader') && clsName !== 'PluginClassLoader')) {
          if (currentClassIsOpenSearchPlugin || code.includes('AccessController') || code.includes('Plugin')) {
            findings.push({
              ruleId: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.ruleId,
              cwe: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.cwe,
              name: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.name,
              severity: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.severity,
              filename,
              line: lineNum,
              col: node.col || 1,
              snippet: getSnippet(lineNum),
              message: `Custom classloader instantiation (${clsName}) detected in OpenSearch plugin code, bypassing sandbox security controls.`,
              remediation: 'Use OpenSearch modular PluginClassLoader or rely on built-in plugin SPI without creating custom ClassLoaders.'
            });
          }
        }
      }

      // 2. SEARCH-SEC-005: Pattern.compile("(a+)+") in tokenizer/analyzer context
      if (node.type === 'MethodInvocation') {
        const mName = node.methodName || node.name || '';
        const lineNum = node.line || 1;
        const targetObj = node.object || node.target;
        const targetName = targetObj ? (targetObj.name || (targetObj.property ? targetObj.property : '')) : '';

        if (mName === 'compile' && (targetName === 'Pattern' || !targetObj)) {
          const args = node.arguments || [];
          if (args.length >= 1) {
            const pat = extractStringLiteral(args[0]);
            if (pat && isCatastrophicBacktrackingRegex(pat)) {
              findings.push({
                ruleId: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.ruleId,
                cwe: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.cwe,
                name: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.name,
                severity: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.severity,
                filename,
                line: lineNum,
                col: node.col || 1,
                snippet: getSnippet(lineNum),
                message: `Catastrophic backtracking ReDoS pattern '${pat}' detected in Pattern.compile().`,
                remediation: 'Avoid nested quantifiers like (a+)+ or ([a-zA-Z]+)* in custom tokenizer regular expressions.'
              });
            }
          }
        }

        // SEARCH-SEC-006: termAtt.resizeBuffer(newLength) without upper bounds
        if (mName === 'resizeBuffer') {
          if ((currentClassIsFilterOrTokenizer || currentMethodName === 'incrementToken' || code.includes('TokenFilter')) && !currentMethodHasUpperBounds) {
            findings.push({
              ruleId: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.ruleId,
              cwe: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.cwe,
              name: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.name,
              severity: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.severity,
              filename,
              line: lineNum,
              col: node.col || 1,
              snippet: getSnippet(lineNum),
              message: 'Custom Lucene TokenFilter calls resizeBuffer() without upper bounds or MAX_TOKEN_LENGTH checks, risking OutOfMemoryError DoS.',
              remediation: 'Enforce an upper bound check before resizeBuffer: if (newSize > MAX_TOKEN_LENGTH) throw new IllegalArgumentException(...).'
            });
          }
        }

        // SEARCH-SEC-007: AccessController.doPrivileged in OpenSearch plugin code
        if (mName === 'doPrivileged' && (targetName === 'AccessController' || !targetObj || targetName.endsWith('AccessController'))) {
          if (currentClassIsOpenSearchPlugin || code.includes('Plugin') || code.includes('opensearch') || code.includes('elasticsearch')) {
            findings.push({
              ruleId: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.ruleId,
              cwe: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.cwe,
              name: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.name,
              severity: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.severity,
              filename,
              line: lineNum,
              col: node.col || 1,
              snippet: getSnippet(lineNum),
              message: 'AccessController.doPrivileged invocation detected in OpenSearch plugin code without constrained permissions, enabling Java Security Manager sandbox escapes.',
              remediation: 'Restrict privileged operations using a scoped AccessControlContext or utilize OpenSearch SpecialPermission.check() with minimal privileges.'
            });
          }
        }

        // SEARCH-SEC-008: Settings.builder().put("plugins.security.disabled", true)
        if (mName === 'put') {
          const args = node.arguments || [];
          if (args.length >= 2) {
            const key = extractStringLiteral(args[0]);
            const val = extractStringLiteral(args[1]) ?? args[1]?.value;

            if (
              (key === 'plugins.security.disabled' && (val === true || val === 'true')) ||
              (key === 'plugins.security.ssl.transport.enabled' && (val === false || val === 'false')) ||
              (key === 'opendistro_security.disabled' && (val === true || val === 'true')) ||
              (key === 'opendistro_security.ssl.transport.enabled' && (val === false || val === 'false')) ||
              (key === 'xpack.security.enabled' && (val === false || val === 'false')) ||
              (key === 'xpack.security.transport.ssl.enabled' && (val === false || val === 'false'))
            ) {
              findings.push({
                ruleId: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.ruleId,
                cwe: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.cwe,
                name: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.name,
                severity: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.severity,
                filename,
                line: lineNum,
                col: node.col || 1,
                snippet: getSnippet(lineNum),
                message: `OpenSearch cluster security disabled in settings (${key}: ${val}), leaving transport coordinator unauthenticated.`,
                remediation: 'Enforce plugins.security.disabled: false and plugins.security.ssl.transport.enabled: true.'
              });
            }
          }
        }

        // SEARCH-SEC-008: System.setProperty("plugins.security.disabled", "true")
        if (mName === 'setProperty' && (targetName === 'System' || !targetObj)) {
          const args = node.arguments || [];
          if (args.length >= 2) {
            const key = extractStringLiteral(args[0]);
            const val = extractStringLiteral(args[1]);

            if (
              (key === 'plugins.security.disabled' && val === 'true') ||
              (key === 'plugins.security.ssl.transport.enabled' && val === 'false') ||
              (key === 'opendistro_security.disabled' && val === 'true') ||
              (key === 'opendistro_security.ssl.transport.enabled' && val === 'false')
            ) {
              findings.push({
                ruleId: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.ruleId,
                cwe: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.cwe,
                name: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.name,
                severity: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.severity,
                filename,
                line: lineNum,
                col: node.col || 1,
                snippet: getSnippet(lineNum),
                message: `System property disables OpenSearch cluster security (${key}="${val}"), exposing transport layer.`,
                remediation: 'Enable OpenSearch security and transport TLS in production configurations.'
              });
            }
          }
        }
      }

      // SEARCH-SEC-006: Unconstrained array allocation (new char[...], new byte[...])
      if (node.type === 'NewArray') {
        const arrType = node.arrayType || '';
        const lineNum = node.line || 1;

        if ((arrType === 'char' || arrType === 'byte') && currentClassIsFilterOrTokenizer && !currentMethodHasUpperBounds) {
          findings.push({
            ruleId: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.ruleId,
            cwe: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.cwe,
            name: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.name,
            severity: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.severity,
            filename,
            line: lineNum,
            col: node.col || 1,
            snippet: getSnippet(lineNum),
            message: `Unconstrained ${arrType}[] buffer allocation in custom Lucene TokenFilter/CharTokenizer without MAX_TOKEN_LENGTH check.`,
            remediation: 'Validate allocation size against MAX_TOKEN_LENGTH before allocating byte/char buffers.'
          });
        }
      }

      // Recursively traverse child nodes
      for (const key of Object.keys(node)) {
        const val = node[key];
        if (Array.isArray(val)) {
          val.forEach(item => traverse(item, node));
        } else if (val && typeof val === 'object' && val.type) {
          traverse(val, node);
        }
      }
    };

    traverse(ast);
    return findings;
  }

  /**
   * Supplementary regex scanner for resilient pattern recognition
   */
  auditRegexPatterns(code, filename) {
    const findings = [];
    const cleanCode = stripCommentsPreserveLines(code);
    const lines = cleanCode.split(/\r?\n/);

    const isTokenizerContext = /TokenFilter|Tokenizer|CharFilter|PatternAnalyzer/i.test(code) || /tokenizer/i.test(filename);
    const isPluginContext = /Plugin|opensearch|elasticsearch/i.test(code) || /plugin/i.test(filename);
    const hasGlobalUpperBounds = (
      code.includes('MAX_TOKEN_LENGTH') ||
      code.includes('DEFAULT_MAX_TOKEN_LENGTH') ||
      code.includes('MAX_BUFFER_SIZE') ||
      code.includes('MAX_SIZE') ||
      code.includes('Math.min(')
    );

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#')) continue;

      // SEARCH-SEC-005: Pattern.compile("...") or PatternTokenizer / PatternReplaceCharFilter with ReDoS regex
      const patternMatch = trimmed.match(/Pattern\.compile\s*\(\s*(?:StringReader\s*\([^)]*\)\s*,\s*)?["']((?:[^"'\\]|\\.)*)["']/i) ||
                           trimmed.match(/PatternTokenizer\s*\(\s*(?:[^,]+,\s*)?Pattern\.compile\s*\(\s*["']((?:[^"'\\]|\\.)*)["']/i) ||
                           trimmed.match(/PatternTokenizer\s*\(\s*(?:[^,]+,\s*)?["']((?:[^"'\\]|\\.)*)["']/i) ||
                           trimmed.match(/PatternReplaceCharFilter\s*\(\s*(?:Pattern\.compile\s*\(\s*)?["']((?:[^"'\\]|\\.)*)["']/i) ||
                           trimmed.match(/PatternAnalyzer\s*\(\s*(?:Pattern\.compile\s*\(\s*)?["']((?:[^"'\\]|\\.)*)["']/i);

      if (patternMatch && isCatastrophicBacktrackingRegex(patternMatch[1])) {
        findings.push({
          ruleId: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.ruleId,
          cwe: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.cwe,
          name: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.name,
          severity: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `Catastrophic backtracking ReDoS pattern '${patternMatch[1]}' detected in custom tokenizer regex.`,
          remediation: 'Eliminate nested quantifiers (e.g. rewrite (a+)+ to a+ or use atomic/possessive quantifiers) and bound input token lengths.'
        });
      }

      // SEARCH-SEC-006: termAtt.resizeBuffer(...) without upper bounds
      if (/\.\s*resizeBuffer\s*\(/i.test(trimmed)) {
        if (isTokenizerContext && !hasGlobalUpperBounds) {
          findings.push({
            ruleId: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.ruleId,
            cwe: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.cwe,
            name: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.name,
            severity: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Custom Lucene TokenFilter calls resizeBuffer() without upper bounds or MAX_TOKEN_LENGTH checks, risking OutOfMemoryError DoS.',
            remediation: 'Enforce an upper bound check before resizeBuffer: if (newSize > MAX_TOKEN_LENGTH) throw new IllegalArgumentException(...).'
          });
        }
      }

      // SEARCH-SEC-006: new char[...] or new byte[...] in TokenFilter without upper bounds
      if (/new\s+(?:char|byte)\s*\[/i.test(trimmed)) {
        if (isTokenizerContext && !hasGlobalUpperBounds && !trimmed.includes('MAX_TOKEN_LENGTH')) {
          findings.push({
            ruleId: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.ruleId,
            cwe: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.cwe,
            name: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.name,
            severity: TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Unconstrained byte/char buffer allocation in Lucene TokenFilter without MAX_TOKEN_LENGTH check.',
            remediation: 'Validate allocation size against MAX_TOKEN_LENGTH before allocating byte/char buffers.'
          });
        }
      }

      // SEARCH-SEC-007: AccessController.doPrivileged in OpenSearch plugin code
      if (/AccessController\.doPrivileged\s*\(/i.test(trimmed) && isPluginContext) {
        findings.push({
          ruleId: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.ruleId,
          cwe: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.cwe,
          name: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.name,
          severity: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'AccessController.doPrivileged invocation detected in OpenSearch plugin code, enabling Java Security Manager sandbox escapes.',
          remediation: 'Restrict privileged operations using a scoped AccessControlContext or utilize OpenSearch SpecialPermission.check() with minimal privileges.'
        });
      }

      // SEARCH-SEC-007: new URLClassLoader(...)
      if (/new\s+URLClassLoader\s*\(/i.test(trimmed) && (isPluginContext || code.includes('Plugin'))) {
        findings.push({
          ruleId: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.ruleId,
          cwe: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.cwe,
          name: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.name,
          severity: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Custom URLClassLoader instantiated in OpenSearch plugin code, bypassing classloader sandboxing.',
          remediation: 'Use OpenSearch modular PluginClassLoader instead of creating custom URLClassLoader instances.'
        });
      }

      // SEARCH-SEC-008: Settings or System properties disabling security or transport TLS
      if (
        /\.put\s*\(\s*["']plugins\.security\.disabled["']\s*,\s*(?:true|["']true["'])\)/i.test(trimmed) ||
        /\.put\s*\(\s*["']plugins\.security\.ssl\.transport\.enabled["']\s*,\s*(?:false|["']false["'])\)/i.test(trimmed) ||
        /\.put\s*\(\s*["']opendistro_security\.disabled["']\s*,\s*(?:true|["']true["'])\)/i.test(trimmed) ||
        /\.put\s*\(\s*["']opendistro_security\.ssl\.transport\.enabled["']\s*,\s*(?:false|["']false["'])\)/i.test(trimmed) ||
        /System\.setProperty\s*\(\s*["']plugins\.security\.disabled["']\s*,\s*["']true["']\)/i.test(trimmed) ||
        /System\.setProperty\s*\(\s*["']plugins\.security\.ssl\.transport\.enabled["']\s*,\s*["']false["']\)/i.test(trimmed)
      ) {
        findings.push({
          ruleId: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.ruleId,
          cwe: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.cwe,
          name: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.name,
          severity: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'OpenSearch cluster transport security explicitly disabled via programmatic setting.',
          remediation: 'Enable OpenSearch security plugin and transport SSL/TLS encryption.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit configuration and policy files:
   * opensearch.yml, elasticsearch.yml, plugin-security.policy, and JSON/YAML/properties files
   */
  auditConfigFile(filePath) {
    if (!fs.existsSync(filePath)) return [];

    const text = fs.readFileSync(filePath, 'utf8');
    const relPath = path.basename(filePath);
    const findings = [];
    const lines = text.split(/\r?\n/);
    const isPolicyFile = filePath.endsWith('.policy') || relPath === 'plugin-security.policy';

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

      // 1. Inspect plugin-security.policy files (SEARCH-SEC-007)
      if (isPolicyFile) {
        const dangerousPermissions = [
          { pattern: /permission\s+java\.security\.AllPermission/i, name: 'AllPermission' },
          { pattern: /permission\s+java\.lang\.RuntimePermission\s+["']createClassLoader["']/i, name: 'createClassLoader' },
          { pattern: /permission\s+java\.lang\.RuntimePermission\s+["']getClassLoader["']/i, name: 'getClassLoader' },
          { pattern: /permission\s+java\.lang\.RuntimePermission\s+["']setSecurityManager["']/i, name: 'setSecurityManager' },
          { pattern: /permission\s+java\.lang\.reflect\.ReflectPermission\s+["']suppressAccessChecks["']/i, name: 'suppressAccessChecks' },
          { pattern: /permission\s+java\.io\.FilePermission\s+["']<<ALL FILES>>["']/i, name: 'FilePermission <<ALL FILES>>' },
          { pattern: /permission\s+java\.lang\.RuntimePermission\s+["']loadLibrary\.\*["']/i, name: 'loadLibrary.*' }
        ];

        for (const dp of dangerousPermissions) {
          if (dp.pattern.test(trimmed)) {
            findings.push({
              ruleId: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.ruleId,
              cwe: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.cwe,
              name: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.name,
              severity: TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE.severity,
              filename: relPath,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: `Overly permissive permission '${dp.name}' granted in plugin-security.policy, enabling JSM sandbox bypass.`,
              remediation: 'Follow the principle of least privilege; remove AllPermission/suppressAccessChecks/createClassLoader and grant only required specific permissions.'
            });
          }
        }
      }

      // 2. Inspect opensearch.yml / elasticsearch.yml (SEARCH-SEC-008)
      const secDisabledMatch = trimmed.match(/^(?:plugins\.security|opendistro_security)\.disabled\s*[:=]\s*["']?(true)["']?/i);
      if (secDisabledMatch) {
        findings.push({
          ruleId: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.ruleId,
          cwe: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.cwe,
          name: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.name,
          severity: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'OpenSearch cluster security is disabled (plugins.security.disabled: true), leaving cluster transport unauthenticated.',
          remediation: 'Set plugins.security.disabled: false and enforce authentication.'
        });
      }

      const transportSslDisabledMatch = trimmed.match(/^(?:plugins\.security|opendistro_security)\.ssl\.transport\.enabled\s*[:=]\s*["']?(false)["']?/i) ||
                                       trimmed.match(/^(?:xpack\.security(?:\.transport)?\.ssl\.enabled|xpack\.security\.enabled)\s*[:=]\s*["']?(false)["']?/i);
      if (transportSslDisabledMatch) {
        findings.push({
          ruleId: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.ruleId,
          cwe: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.cwe,
          name: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.name,
          severity: TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'OpenSearch cluster transport TLS/SSL encryption is disabled, allowing eavesdropping and unauthenticated coordinator node injection.',
          remediation: 'Set plugins.security.ssl.transport.enabled: true with valid node certificates.'
        });
      }

      // 3. Inspect regex patterns configured in YAML/properties/JSON (SEARCH-SEC-005)
      const configPatternMatch = trimmed.match(/(?:pattern|tokenizer\.pattern)\s*[:=]\s*["']((?:[^"'\\]|\\.)*)["']/i) ||
                                 trimmed.match(/"pattern"\s*:\s*"((?:[^"\\]|\\.)*)"/i);
      if (configPatternMatch) {
        const pat = configPatternMatch[1];
        if (isCatastrophicBacktrackingRegex(pat)) {
          findings.push({
            ruleId: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.ruleId,
            cwe: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.cwe,
            name: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.name,
            severity: TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER.severity,
            filename: relPath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Catastrophic backtracking ReDoS pattern '${pat}' configured in search analyzer/tokenizer configuration.`,
            remediation: 'Refactor regex pattern to eliminate nested quantifiers before deploying to search analyzers.'
          });
        }
      }
    }

    return findings;
  }

  /**
   * Audit an individual file from disk (auto-detects source vs config)
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];

    const ext = path.extname(filePath).toLowerCase();
    const basename = path.basename(filePath);

    if (ext === '.java' || ext === '.kt' || ext === '.kts') {
      const src = fs.readFileSync(filePath, 'utf8');
      return this.auditSource(src, basename);
    }

    if (
      ext === '.yml' ||
      ext === '.yaml' ||
      ext === '.properties' ||
      ext === '.policy' ||
      ext === '.conf' ||
      ext === '.json' ||
      basename === 'plugin-security.policy'
    ) {
      return this.auditConfigFile(filePath);
    }

    return [];
  }

  /**
   * Traverses project files (.java, .kt, .yml, .yaml, .policy, .properties, .json) and audits them
   */
  auditProject(dirPath, options = {}) {
    const findings = [];
    if (!fs.existsSync(dirPath)) return findings;

    const walk = (dir) => {
      let entries = [];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }

      for (const entry of entries) {
        if (
          entry.name.startsWith('.') ||
          entry.name === 'node_modules' ||
          entry.name === 'target' ||
          entry.name === 'build' ||
          entry.name === 'dist'
        ) {
          continue;
        }

        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(fullPath);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          if (ext === '.java' || ext === '.kt' || ext === '.kts') {
            try {
              const content = fs.readFileSync(fullPath, 'utf8');
              const fileFindings = this.auditSource(content, path.relative(dirPath, fullPath));
              findings.push(...fileFindings);
            } catch {}
          } else if (
            ext === '.yml' ||
            ext === '.yaml' ||
            ext === '.properties' ||
            ext === '.policy' ||
            ext === '.conf' ||
            ext === '.json' ||
            entry.name === 'plugin-security.policy'
          ) {
            try {
              const fileFindings = this.auditConfigFile(fullPath);
              findings.push(...fileFindings);
            } catch {}
          }
        }
      }
    };

    walk(dirPath);
    return findings;
  }

  /**
   * Exports structured report in JSON or Markdown format
   */
  exportTokenizerReport(findings, outputPath, format = 'json') {
    const safeFindings = Array.isArray(findings) ? findings : [];
    const counts = {
      totalFindings: safeFindings.length,
      critical: safeFindings.filter(f => f.severity === 'CRITICAL').length,
      high: safeFindings.filter(f => f.severity === 'HIGH').length,
      medium: safeFindings.filter(f => f.severity === 'MEDIUM').length,
      low: safeFindings.filter(f => f.severity === 'LOW').length
    };

    const report = {
      subsystem: 'tokenizer-security-auditor',
      version: '3.11.0',
      timestamp: new Date().toISOString(),
      ...counts,
      summary: { ...counts },
      findings: safeFindings
    };

    const hasOutputPath = typeof outputPath === 'string' && outputPath.trim().length > 0;
    const normalizedFormat = typeof format === 'string' ? format.trim().toLowerCase() : 'json';
    const isJson = hasOutputPath
      ? (outputPath.toLowerCase().endsWith('.json') || (normalizedFormat === 'json' && !outputPath.toLowerCase().endsWith('.md')))
      : normalizedFormat !== 'markdown' && normalizedFormat !== 'md';

    let content;
    if (isJson) {
      content = JSON.stringify(report, null, 2);
    } else {
      let md = `# OpenSearch & Apache Lucene Tokenizer Security Audit Report\n\n`;
      md += `**Subsystem**: ${report.subsystem} v${report.version}\n`;
      md += `**Generated**: ${report.timestamp}\n\n`;
      md += `## Executive Summary\n\n`;
      md += `- **Total Findings**: ${report.summary.totalFindings}\n`;
      md += `- **Critical**: ${report.summary.critical}\n`;
      md += `- **High**: ${report.summary.high}\n`;
      md += `- **Medium**: ${report.summary.medium}\n`;
      md += `- **Low**: ${report.summary.low}\n\n`;

      md += `## Detailed Findings\n\n`;
      if (safeFindings.length === 0) {
        md += `*No OpenSearch or Apache Lucene tokenizer security vulnerabilities detected.*\n`;
      } else {
        for (const f of safeFindings) {
          const lang = f.filename?.endsWith('.kt') || f.filename?.endsWith('.kts')
            ? 'kotlin'
            : (f.filename?.endsWith('.yml') || f.filename?.endsWith('.yaml') ? 'yaml' : (f.filename?.endsWith('.policy') ? 'properties' : 'java'));
          md += `### [${f.severity}] ${f.ruleId}: ${f.name}\n\n`;
          md += `- **File**: \`${f.filename}:${f.line}\`\n`;
          md += `- **CWE**: ${f.cwe}\n`;
          md += `- **Message**: ${f.message}\n`;
          md += `- **Code Snippet**:\n\`\`\`${lang}\n${f.snippet}\n\`\`\`\n`;
          md += `- **Remediation**: ${f.remediation}\n\n`;
        }
      }
      content = md;
    }

    if (hasOutputPath) {
      const dir = path.dirname(outputPath);
      if (dir && !fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(outputPath, content, 'utf8');
    }

    return content;
  }
}
