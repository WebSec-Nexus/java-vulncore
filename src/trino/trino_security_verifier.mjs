// Role: Presto & Trino Distributed Query Engine Session Property Injection & Catalog Escape Verifier
// Flow: Inspect Java/Kotlin AST and Trino configs -> detect unvalidated session property injection, raw SQL query concatenation, unauthenticated coordinator endpoints, and unconstrained memory allocations -> generate findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering TrinoClient, ClientSession, PrestoConnection, StatementClient, and Trino cluster config files

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const TRINO_SECURITY_RULES = {
  SESSION_PROPERTY_INJECTION: {
    ruleId: 'TRINO-SEC-001',
    cwe: 'CWE-285',
    name: 'Unvalidated Session Property Injection in Presto/Trino Client Sessions',
    severity: 'CRITICAL',
    description: 'Detects unvalidated user-controlled session property injection via setSessionProperty() or withExtraCredential() in Presto/Trino ClientSession without allowlist validation, enabling privilege escalation, optimizer rule manipulation, and resource quota bypasses.'
  },
  RAW_SQL_INTERPOLATION: {
    ruleId: 'TRINO-SEC-002',
    cwe: 'CWE-89',
    name: 'Raw SQL Query String Interpolation in Dynamic Catalog/Schema Queries',
    severity: 'HIGH',
    description: 'Detects dynamic SQL string concatenation or template interpolation in TrinoClient, StatementClient, or PrestoConnection execution methods without parameterized bind markers, allowing distributed SQL injection and catalog metadata exfiltration.'
  },
  UNAUTHENTICATED_COORDINATOR: {
    ruleId: 'TRINO-SEC-003',
    cwe: 'CWE-306',
    name: 'Unauthenticated Native Coordinator HTTP Endpoints Missing OAuth2/Kerberos Authentication',
    severity: 'HIGH',
    description: 'Detects Presto/Trino client connections configured over plaintext http:// or using disabled TLS hostname verification / null authentication, exposing distributed queries, cluster topology, and dataset credentials to network eavesdropping.'
  },
  UNCONSTRAINED_QUERY_MEMORY: {
    ruleId: 'TRINO-SEC-004',
    cwe: 'CWE-400',
    name: 'Unconstrained Memory Query Allocations Causing Cluster-Wide Spill-to-Disk OOM',
    severity: 'HIGH',
    description: 'Detects unconstrained or extreme session memory allocations (e.g. query_max_memory set to unbounded limits or Integer.MAX_VALUE) without resource group constraints, risking distributed worker memory exhaustion and cluster-wide spill-to-disk degradation.'
  }
};

// Aliases for direct lookup by ruleId
TRINO_SECURITY_RULES['TRINO-SEC-001'] = TRINO_SECURITY_RULES.SESSION_PROPERTY_INJECTION;
TRINO_SECURITY_RULES['TRINO-SEC-002'] = TRINO_SECURITY_RULES.RAW_SQL_INTERPOLATION;
TRINO_SECURITY_RULES['TRINO-SEC-003'] = TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR;
TRINO_SECURITY_RULES['TRINO-SEC-004'] = TRINO_SECURITY_RULES.UNCONSTRAINED_QUERY_MEMORY;

/**
 * Strips comments while preserving exact line positions
 */
export function stripCommentsPreserveLines(source) {
  if (!source) return '';
  return source
    .replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '))
    .replace(/(?<![:/])\/\/[^\n]*/g, '');
}

function realpathWithUncreated(targetPath) {
  const abs = path.resolve(targetPath);
  const missing = [];
  let curr = abs;
  while (!fs.existsSync(curr)) {
    const parent = path.dirname(curr);
    if (parent === curr) break;
    missing.unshift(path.basename(curr));
    curr = parent;
  }
  const realBase = fs.existsSync(curr) ? fs.realpathSync(curr) : curr;
  return path.join(realBase, ...missing);
}

/**
 * Validates and resolves an export path, preventing path traversal outside CWD or temp dir
 */
function resolveSafeExportPath(outputPath) {
  if (outputPath === undefined || outputPath === null || outputPath === '') return null;
  if (typeof outputPath !== 'string') {
    throw new Error('Invalid outputPath: must be a non-empty string');
  }
  if (outputPath.includes('\0')) {
    throw new Error('Invalid outputPath: null byte is not allowed');
  }
  if (outputPath.trim() === '') {
    throw new Error('Invalid outputPath: path cannot be empty or whitespace');
  }
  const rawSegments = outputPath.split(/[/\\]+/);
  if (rawSegments.includes('..')) {
    throw new Error('Invalid outputPath: path traversal segments ("..") are not allowed');
  }

  const resolved = realpathWithUncreated(outputPath);
  const allowedRoots = [path.resolve(process.cwd()), path.resolve(os.tmpdir())].map(r => realpathWithUncreated(r));
  const isAllowed = allowedRoots.some(root => {
    const rel = path.relative(root, resolved);
    return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
  });

  if (!isAllowed) {
    throw new Error(`Invalid outputPath: path escapes allowed directories (${outputPath})`);
  }
  return resolved;
}

/**
 * Strips Java explicit generic method type witnesses (e.g., obj.<T>call()) in linear time
 */
function stripJavaGenericWitnesses(code) {
  if (!code || !code.includes('.<')) return code;
  let out = '';
  let i = 0;
  while (i < code.length) {
    if (code[i] === '.' && code[i + 1] === '<') {
      let depth = 1;
      let j = i + 2;
      let valid = true;
      while (j < code.length && depth > 0) {
        const ch = code[j];
        if (ch === '<') depth++;
        else if (ch === '>') depth--;
        else if (!/[A-Za-z0-9_,\s.?&]/.test(ch) || ch === '\n' || ch === '\r') {
          valid = false;
          break;
        }
        j++;
      }
      if (valid && depth === 0) {
        out += '.';
        i = j;
        continue;
      }
    }
    out += code[i];
    i++;
  }
  return out;
}

/**
 * Extracts string literal from AST node
 */
export function extractStringLiteral(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 512) return null;
  if (node.type === 'Literal') {
    if (node.literalType === 'string') return String(node.value ?? '');
    if (!node.literalType && typeof node.value === 'string') return node.value;
    return typeof node.value === 'string' ? node.value : null;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = extractStringLiteral(node.left, depth + 1);
    const right = extractStringLiteral(node.right, depth + 1);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

export function hasAllowlistCheck(contextCode) {
  return (
    contextCode.includes('ALLOWED_SESSION_PROPERTIES') ||
    contextCode.includes('ALLOWED_PROPERTIES') ||
    contextCode.includes('isAllowedSessionProperty') ||
    contextCode.includes('isValidProperty') ||
    contextCode.includes('allowlist') ||
    contextCode.includes('.contains(')
  );
}

export function hasParamBinding(contextCode) {
  return (
    contextCode.includes('PreparedStatement') ||
    contextCode.includes('setString(') ||
    contextCode.includes('setInt(') ||
    contextCode.includes('bind(') ||
    contextCode.includes('Parameter')
  );
}

export function hasMemoryBound(contextCode) {
  return (
    contextCode.includes('MAX_ALLOWED_MEMORY') ||
    contextCode.includes('Math.min(') ||
    contextCode.includes('validateMemoryLimit') ||
    contextCode.includes('boundedMemory')
  );
}

export class TrinoSecurityVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit Java or Kotlin source code
   */
  auditSource(code, filename = 'TrinoQueryService.java') {
    if (!code || typeof code !== 'string') return [];

    const targetFile = typeof filename === 'string' && filename.trim() ? filename : 'TrinoQueryService.java';
    const lowerName = targetFile.toLowerCase();
    const isExplicitJava = lowerName.endsWith('.java');
    const isKotlin = !isExplicitJava && (
      lowerName.endsWith('.kt') ||
      lowerName.endsWith('.kts') ||
      code.includes('fun ') ||
      code.includes('val ')
    );

    let ast = null;
    try {
      if (isKotlin) {
        ast = KotlinParser.parse(code, targetFile);
      } else {
        const preprocessed = stripJavaGenericWitnesses(code);
        ast = JavaParser.parse(preprocessed, targetFile);
      }
    } catch {
      // AST parse fallback
    }

    const findings = [];
    if (ast) {
      findings.push(...this.auditAst(ast, targetFile, code));
    }

    findings.push(...this.auditRegexPatterns(code, targetFile));

    // Deduplicate findings by ruleId, file, and line
    const seen = new Set();
    const deduped = [];
    for (const f of findings) {
      const normalizedFile = f.file || f.filename || targetFile;
      if (!f.file) f.file = normalizedFile;
      if (!f.filename) f.filename = normalizedFile;
      const key = `${f.ruleId}:${normalizedFile}:${f.line}`;
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(f);
      }
    }
    return deduped;
  }

  /**
   * Walk AST to detect Trino / Presto security flaws
   */
  auditAst(ast, filename, code) {
    const findings = [];
    if (!ast) return findings;

    const lines = code ? code.split(/\r?\n/) : [];
    const cleanCode = code ? stripCommentsPreserveLines(code) : '';
    const cleanLines = cleanCode ? cleanCode.split(/\r?\n/) : [];
    const getSnippet = (lineNum) => {
      if (lineNum < 1 || lineNum > lines.length) return '';
      return lines[lineNum - 1]?.trim() || '';
    };
    const getCleanSnippet = (lineNum) => {
      if (lineNum < 1 || lineNum > cleanLines.length) return '';
      return cleanLines[lineNum - 1]?.trim() || '';
    };

    const MAX_AST_DEPTH = 512;
    const traverse = (node, parent = null, depth = 0) => {
      if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH) return;

      // Method invocation detection
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression') {
        const methodName = node.methodName || node.name || (node.callee && (node.callee.name || node.callee.property)) || '';
        const line = node.line || (node.loc && node.loc.start && node.loc.start.line) || 1;
        const snippet = getSnippet(line);
        const cleanSnippet = getCleanSnippet(line);

        // TRINO-SEC-001: Session property injection
        if (
          methodName === 'setSessionProperty' ||
          methodName === 'withSessionProperty' ||
          methodName === 'withExtraCredential'
        ) {
          const surroundingContext = cleanLines.slice(Math.max(0, line - 8), Math.min(cleanLines.length, line + 8)).join('\n');
          const args = node.arguments || [];
          const firstArg = args[0];
          const isHardcodedLiteral = firstArg && firstArg.type === 'Literal';

          if (!isHardcodedLiteral && !hasAllowlistCheck(surroundingContext)) {
            findings.push({
              ruleId: 'TRINO-SEC-001',
              cwe: TRINO_SECURITY_RULES.SESSION_PROPERTY_INJECTION.cwe,
              name: TRINO_SECURITY_RULES.SESSION_PROPERTY_INJECTION.name,
              severity: TRINO_SECURITY_RULES.SESSION_PROPERTY_INJECTION.severity,
              file: filename,
              filename,
              line,
              snippet,
              message: `Dynamic session property or credential injection via ClientSession.${methodName}() without allowlist validation.`,
              remediation: 'Validate session property keys and values against a strict allowlist (e.g., Set.of("query_max_run_time")) before setting them on ClientSession.'
            });
          }
        }

        // TRINO-SEC-002: Raw SQL query string concatenation
        if (methodName === 'execute' || methodName === 'executeQuery') {
          const args = node.arguments || [];
          const hasSqlArg = args.length > 0;
          const firstArgStatic = hasSqlArg && args[0]?.type === 'Literal' &&
            typeof args[0].value === 'string' && !args[0].value.includes('${');
          if (hasSqlArg && !firstArgStatic) {
            const surroundingContext = cleanLines.slice(Math.max(0, line - 8), Math.min(cleanLines.length, line + 8)).join('\n');
            if (
              (surroundingContext.includes('TrinoClient') || surroundingContext.includes('StatementClient') || surroundingContext.includes('PrestoConnection') || surroundingContext.includes('QueryRunner') || surroundingContext.includes('conn.createStatement') || surroundingContext.includes('client.execute(')) &&
              (surroundingContext.includes('+') || surroundingContext.includes('${') || cleanSnippet.includes('+') || cleanSnippet.includes('${')) &&
              !hasParamBinding(surroundingContext)
            ) {
              findings.push({
                ruleId: 'TRINO-SEC-002',
                cwe: TRINO_SECURITY_RULES.RAW_SQL_INTERPOLATION.cwe,
                name: TRINO_SECURITY_RULES.RAW_SQL_INTERPOLATION.name,
                severity: TRINO_SECURITY_RULES.RAW_SQL_INTERPOLATION.severity,
                file: filename,
                filename,
                line,
                snippet,
                message: 'Raw SQL query string concatenation passed to Trino/Presto client execution.',
                remediation: 'Use parameterized queries via PreparedStatement or statement parameter placeholders instead of string concatenation.'
              });
            }
          }
        }

        // TRINO-SEC-003: Plaintext coordinator connection
        if (
          (methodName === 'server' || methodName === 'create' || methodName === 'uri') &&
          cleanSnippet.includes('http://')
        ) {
          const surroundingContext = cleanLines.slice(Math.max(0, line - 6), Math.min(cleanLines.length, line + 6)).join('\n');
          if (
            surroundingContext.includes('Trino') ||
            surroundingContext.includes('Presto') ||
            surroundingContext.includes('ClientSession') ||
            surroundingContext.includes('coordinator') ||
            surroundingContext.includes('Coordinator')
          ) {
            findings.push({
              ruleId: 'TRINO-SEC-003',
              cwe: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.cwe,
              name: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.name,
              severity: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.severity,
              file: filename,
              filename,
              line,
              snippet,
              message: 'Trino coordinator endpoint configured with insecure plaintext HTTP protocol.',
              remediation: 'Configure HTTPS (https://) with TLS and client authentication (OAuth2 token or Kerberos) for coordinator communication.'
            });
          }
        }

        // TRINO-SEC-004: Unconstrained memory allocation
        if (
          methodName === 'withMaxMemory' ||
          methodName === 'withTotalMemory' ||
          (cleanSnippet.includes('query_max_memory') && (cleanSnippet.includes('setSessionProperty') || cleanSnippet.includes('setProperty')))
        ) {
          const surroundingContext = cleanLines.slice(Math.max(0, line - 6), Math.min(cleanLines.length, line + 6)).join('\n');
          if (
            (cleanSnippet.includes('Integer.MAX_VALUE') || cleanSnippet.includes('Long.MAX_VALUE') || cleanSnippet.includes('100TB') || cleanSnippet.includes('unlimited')) &&
            !hasMemoryBound(surroundingContext)
          ) {
            findings.push({
              ruleId: 'TRINO-SEC-004',
              cwe: TRINO_SECURITY_RULES.UNCONSTRAINED_QUERY_MEMORY.cwe,
              name: TRINO_SECURITY_RULES.UNCONSTRAINED_QUERY_MEMORY.name,
              severity: TRINO_SECURITY_RULES.UNCONSTRAINED_QUERY_MEMORY.severity,
              file: filename,
              filename,
              line,
              snippet,
              message: 'Session memory allocated with unbounded or extreme limit, risking worker node OutOfMemoryError.',
              remediation: 'Enforce bounded session memory caps conforming to cluster resource group policies.'
            });
          }
        }
      }

      // Traverse children
      for (const key of Object.keys(node)) {
        if (key === 'parent') continue;
        const child = node[key];
        if (Array.isArray(child)) {
          for (const item of child) {
            if (item && typeof item === 'object') traverse(item, node, depth + 1);
          }
        } else if (child && typeof child === 'object') {
          traverse(child, node, depth + 1);
        }
      }
    };

    traverse(ast);
    return findings;
  }

  /**
   * Fallback regex-based audit for patterns and config files
   */
  auditRegexPatterns(code, filename) {
    const findings = [];
    const lines = code.split(/\r?\n/);
    const cleanCode = stripCommentsPreserveLines(code);
    const cleanLines = cleanCode.split(/\r?\n/);

    for (let i = 0; i < cleanLines.length; i++) {
      const line = cleanLines[i];
      const origLine = lines[i]?.trim() || '';
      const lineNum = i + 1;

      // TRINO-SEC-001: Session property regex fallback
      if (
        line.includes('.setSessionProperty(') ||
        line.includes('.withSessionProperty(') ||
        line.includes('.withExtraCredential(')
      ) {
        const surrounding = cleanLines.slice(Math.max(0, i - 6), Math.min(cleanLines.length, i + 6)).join('\n');
        if (
          !surrounding.includes('ALLOWED_') &&
          !surrounding.includes('allowlist') &&
          !surrounding.includes('isValidProperty') &&
          !surrounding.includes('.contains(')
        ) {
          findings.push({
            ruleId: 'TRINO-SEC-001',
            cwe: TRINO_SECURITY_RULES.SESSION_PROPERTY_INJECTION.cwe,
            name: TRINO_SECURITY_RULES.SESSION_PROPERTY_INJECTION.name,
            severity: TRINO_SECURITY_RULES.SESSION_PROPERTY_INJECTION.severity,
            file: filename,
            filename,
            line: lineNum,
            snippet: origLine,
            message: 'Unvalidated session property configured on Trino/Presto ClientSession.',
            remediation: 'Check requested session property keys against an allowlist before applying.'
          });
        }
      }

      // TRINO-SEC-002: Raw SQL query string concatenation fallback
      if (
        (/\.execute(?:Query)?\s*\(\s*[^)\s]/.test(line) || line.includes('StatementClient')) &&
        !line.trim().startsWith('//')
      ) {
        const surrounding = cleanLines.slice(Math.max(0, i - 6), Math.min(cleanLines.length, i + 6)).join('\n');
        if (
          (surrounding.includes('+') || surrounding.includes('${') || line.includes('+') || line.includes('${')) &&
          (surrounding.includes('SELECT') || surrounding.includes('SHOW') || surrounding.includes('USE') || surrounding.includes('FROM') || surrounding.includes('schemas') || surrounding.includes('orders')) &&
          !hasParamBinding(surrounding)
        ) {
          findings.push({
            ruleId: 'TRINO-SEC-002',
            cwe: TRINO_SECURITY_RULES.RAW_SQL_INTERPOLATION.cwe,
            name: TRINO_SECURITY_RULES.RAW_SQL_INTERPOLATION.name,
            severity: TRINO_SECURITY_RULES.RAW_SQL_INTERPOLATION.severity,
            file: filename,
            filename,
            line: lineNum,
            snippet: origLine,
            message: 'Raw SQL query string interpolation detected in Trino client execution.',
            remediation: 'Use parameterized queries with prepared statement bindings.'
          });
        }
      }

      // TRINO-SEC-003: Insecure HTTP coordinator connection fallback
      if (
        (line.includes('server(URI.create("http://') || line.includes('server("http://') || line.includes('"http://trino') || line.includes('"http://presto') || (line.includes('http://') && (line.includes('trino') || line.includes('presto') || line.includes('coordinator')))) &&
        !line.trim().startsWith('//')
      ) {
        findings.push({
          ruleId: 'TRINO-SEC-003',
          cwe: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.cwe,
          name: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.name,
          severity: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: origLine,
          message: 'Trino coordinator URI uses plaintext HTTP instead of secure HTTPS.',
          remediation: 'Enforce HTTPS for Trino client-to-coordinator communication.'
        });
      }

      // TRINO-SEC-004: Excessive memory allocation fallback
      if (
        (line.includes('query_max_memory') || line.includes('withMaxMemory(')) &&
        (line.includes('Integer.MAX_VALUE') || line.includes('Long.MAX_VALUE') || line.includes('100TB'))
      ) {
        findings.push({
          ruleId: 'TRINO-SEC-004',
          cwe: TRINO_SECURITY_RULES.UNCONSTRAINED_QUERY_MEMORY.cwe,
          name: TRINO_SECURITY_RULES.UNCONSTRAINED_QUERY_MEMORY.name,
          severity: TRINO_SECURITY_RULES.UNCONSTRAINED_QUERY_MEMORY.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: origLine,
          message: 'Unbounded memory limit specified in query session properties.',
          remediation: 'Constrain session memory limits to within cluster resource group thresholds.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit Trino / Presto configuration files
   */
  auditConfigFile(filePath, displayPath = null) {
    if (!fs.existsSync(filePath)) return [];
    let content = '';
    try {
      content = fs.readFileSync(filePath, 'utf8');
    } catch {
      return [];
    }
    const filename = displayPath || path.basename(filePath);
    const findings = [];
    const lines = content.split(/\r?\n/);
    const activeContent = lines
      .map(l => l.trim())
      .filter(l => l && !l.startsWith('#') && !l.startsWith('//'))
      .join('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      const lineNum = i + 1;
      if (line.startsWith('#') || line.startsWith('//')) continue;

      // TRINO-SEC-003: Plaintext HTTP coordinator or disabled authentication
      if (
        /http-server\.http\.enabled\s*=\s*true/i.test(line) &&
        /http-server\.https\.enabled\s*=\s*false/i.test(activeContent)
      ) {
        findings.push({
          ruleId: 'TRINO-SEC-003',
          cwe: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.cwe,
          name: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.name,
          severity: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: line,
          message: 'Trino coordinator config exposes plaintext HTTP with HTTPS disabled.',
          remediation: 'Set http-server.https.enabled=true and configure SSL keystore/truststore.'
        });
      }

      if (/http-server\.authentication\.type\s*=\s*none/i.test(line)) {
        findings.push({
          ruleId: 'TRINO-SEC-003',
          cwe: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.cwe,
          name: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.name,
          severity: TRINO_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: line,
          message: 'Trino authentication explicitly set to none, permitting unauthenticated access.',
          remediation: 'Configure OAuth2, Kerberos, or PASSWORD authentication in config.properties.'
        });
      }

      // TRINO-SEC-004: Unbounded query memory in cluster config
      if (/query\.max-memory\s*=\s*(?:100TB|[0-9]{4,}GB)/i.test(line)) {
        findings.push({
          ruleId: 'TRINO-SEC-004',
          cwe: TRINO_SECURITY_RULES.UNCONSTRAINED_QUERY_MEMORY.cwe,
          name: TRINO_SECURITY_RULES.UNCONSTRAINED_QUERY_MEMORY.name,
          severity: TRINO_SECURITY_RULES.UNCONSTRAINED_QUERY_MEMORY.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: line,
          message: 'Trino query.max-memory configured with excessive limit, risking cluster-wide OOM.',
          remediation: 'Configure realistic memory bounds aligned with physical JVM heap sizes.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit an individual file from disk
   */
  auditFile(filePath, displayPath = null) {
    if (!filePath || typeof filePath !== 'string' || !fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    const base = path.basename(filePath).toLowerCase();
    const label = displayPath || path.basename(filePath);

    if (ext === '.java' || ext === '.kt' || ext === '.kts') {
      try {
        const code = fs.readFileSync(filePath, 'utf8');
        return this.auditSource(code, label);
      } catch {
        return [];
      }
    }

    if (
      base.includes('trino') ||
      base.includes('presto') ||
      base.includes('config.properties') ||
      ext === '.properties' ||
      ext === '.yml' ||
      ext === '.yaml'
    ) {
      return this.auditConfigFile(filePath, label);
    }

    return [];
  }

  /**
   * Audit directory recursively
   */
  auditDirectory(dirPath) {
    const findings = [];
    if (!dirPath || typeof dirPath !== 'string' || !fs.existsSync(dirPath)) return findings;

    const MAX_WALK_DEPTH = 64;
    const walk = (currentDir, depth = 0) => {
      if (depth > MAX_WALK_DEPTH) return;
      let entries;
      try {
        entries = fs.readdirSync(currentDir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        const full = path.join(currentDir, entry.name);
        if (entry.isDirectory()) {
          if (!entry.name.startsWith('.') && entry.name !== 'node_modules' && entry.name !== 'target' && entry.name !== 'build' && entry.name !== 'dist') {
            walk(full, depth + 1);
          }
        } else if (entry.isFile()) {
          const rel = path.relative(dirPath, full).replace(/\\/g, '/');
          findings.push(...this.auditFile(full, rel));
        }
      }
    };

    walk(dirPath);
    return findings;
  }

  /**
   * Export structured Trino security audit report in JSON or Markdown format
   */
  exportTrinoReport(findings, outputPath, format = 'json') {
    const safeOutputPath = resolveSafeExportPath(outputPath);
    const safeFindings = Array.isArray(findings) ? findings : [];
    const counts = {
      totalFindings: safeFindings.length,
      critical: safeFindings.filter(f => f.severity === 'CRITICAL').length,
      high: safeFindings.filter(f => f.severity === 'HIGH').length,
      medium: safeFindings.filter(f => f.severity === 'MEDIUM').length,
      low: safeFindings.filter(f => f.severity === 'LOW').length
    };

    const report = {
      subsystem: 'trino-security-verifier',
      version: '3.13.0',
      timestamp: new Date().toISOString(),
      ...counts,
      summary: { ...counts },
      findings: safeFindings
    };

    let content = '';
    const fmt = typeof format === 'string' ? format.toLowerCase() : 'json';
    const isMarkdown = fmt === 'markdown' || (safeOutputPath && safeOutputPath.toLowerCase().endsWith('.md'));

    if (!isMarkdown) {
      content = JSON.stringify(report, null, 2);
    } else {
      let md = `# Presto & Trino Distributed Query Engine Security Audit Report\n\n`;
      md += `**Generated**: ${report.timestamp}\n`;
      md += `**Subsystem**: \`${report.subsystem}\` (v${report.version})\n\n`;

      md += `## Executive Summary\n\n`;
      md += `- **Total Findings**: ${report.summary.totalFindings}\n`;
      md += `- **Critical**: ${report.summary.critical}\n`;
      md += `- **High**: ${report.summary.high}\n`;
      md += `- **Medium**: ${report.summary.medium}\n`;
      md += `- **Low**: ${report.summary.low}\n\n`;

      md += `## Detailed Findings\n\n`;
      if (safeFindings.length === 0) {
        md += `*No Presto or Trino session injection or query escape security vulnerabilities detected.*\n`;
      } else {
        for (const f of safeFindings) {
          const fileLabel = f.filename || f.file || 'unknown';
          const lang = fileLabel.endsWith('.kt') || fileLabel.endsWith('.kts')
            ? 'kotlin'
            : (fileLabel.endsWith('.yml') || fileLabel.endsWith('.yaml') ? 'yaml' : (fileLabel.endsWith('.properties') ? 'properties' : 'java'));
          md += `### [${f.severity}] ${f.ruleId}: ${f.name}\n\n`;
          md += `- **File**: \`${fileLabel}:${f.line}\`\n`;
          md += `- **CWE**: ${f.cwe}\n`;
          md += `- **Message**: ${f.message}\n`;
          md += `- **Code Snippet**:\n\`\`\`${lang}\n${f.snippet}\n\`\`\`\n`;
          md += `- **Remediation**: ${f.remediation}\n\n`;
        }
      }
      content = md;
    }

    if (safeOutputPath) {
      const dir = path.dirname(safeOutputPath);
      if (dir && !fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(safeOutputPath, content, 'utf8');
    }

    return content;
  }
}

/**
 * Functional audit helper
 */
export function auditTrino(targetPath, options = {}) {
  const verifier = new TrinoSecurityVerifier(options);
  if (fs.existsSync(targetPath)) {
    const stat = fs.statSync(targetPath);
    if (stat.isDirectory()) {
      return verifier.auditDirectory(targetPath);
    }
    return verifier.auditFile(targetPath);
  }
  return [];
}

/**
 * Functional report exporter helper
 */
export function exportTrinoReport(findings, outputPath, format = 'json') {
  const verifier = new TrinoSecurityVerifier();
  return verifier.exportTrinoReport(findings, outputPath, format);
}
