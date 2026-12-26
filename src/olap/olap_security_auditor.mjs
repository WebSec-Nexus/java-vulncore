// Role: Apache Druid & ClickHouse JDBC Dynamic SQL Concatenation & Vector Scan Memory DoS Auditor
// Flow: Inspect Java/Kotlin AST and OLAP configuration files -> detect dynamic SQL/ingestion spec concatenation, unbounded vector query batch sizes, unauthenticated coordinator exposure, and missing TLS encryption -> generate findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Apache Druid 0.20+ and ClickHouse JDBC/Client 0.4+

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const OLAP_SECURITY_RULES = {
  RAW_INGESTION_SQL_CONCATENATION: {
    ruleId: 'OLAP-SEC-001',
    cwe: 'CWE-89',
    name: 'Raw Ingestion Spec & SQL Query Concatenation in Druid / ClickHouse',
    severity: 'CRITICAL',
    description: 'Detects dynamic SQL string concatenation in druidClient.query, SqlQuerySpec, ClickHouseStatement.executeQuery, ClickHouseClient without prepared parameters, or unvalidated string interpolation in Druid ingestion specs, enabling SQL injection in OLAP pipelines.'
  },
  UNBOUNDED_VECTOR_SCAN_DOS: {
    ruleId: 'OLAP-SEC-002',
    cwe: 'CWE-400',
    name: 'Unbounded Vector Query Batch Sizes & Unpaged Segment Scans Memory DoS',
    severity: 'HIGH',
    description: 'Detects missing LIMIT or unconstrained batchSize > 100000, maxRowsInMemory > 500000, or setMaxRows(Integer.MAX_VALUE) in Druid/ClickHouse vector and scan queries, causing out-of-memory crashes on high-cardinality analytical datasets.'
  },
  UNAUTHENTICATED_COORDINATOR_EXPOSURE: {
    ruleId: 'OLAP-SEC-003',
    cwe: 'CWE-306',
    name: 'Unauthenticated Native Druid Coordinator & Overlord Console Exposure',
    severity: 'HIGH',
    description: 'Detects druid.escalator.type=noop, disabled or empty druid.auth.authenticatorChain, or unauthenticated coordinator/overlord console exposure allowing unauthorized cluster control and arbitrary ingestion task submission.'
  },
  MISSING_CLICKHOUSE_TLS: {
    ruleId: 'OLAP-SEC-004',
    cwe: 'CWE-319',
    name: 'Missing TLS Encryption on ClickHouse Native TCP/HTTP Ports',
    severity: 'HIGH',
    description: 'Detects ClickHouse JDBC URLs with plaintext port 8123/9000, ssl=false, sslmode=none, secure=false, or ClickHouseClient connecting over http:// without TLS encryption.'
  }
};

// Aliases for rule lookups
OLAP_SECURITY_RULES.DYNAMIC_SQL_CONCATENATION = OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION;
OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_BATCH_SIZE = OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS;
OLAP_SECURITY_RULES.UNAUTHENTICATED_DRUID_COORDINATOR = OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE;
OLAP_SECURITY_RULES.MISSING_TLS_CLICKHOUSE = OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS;

export function stripCommentsPreserveLines(source) {
  if (!source) return '';
  return source
    .replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '))
    .replace(/(?<![:/])\/\/[^\n]*/g, '');
}

export function extractStringLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Literal') {
    if (node.literalType === 'string') return String(node.value ?? '');
    if (!node.literalType && typeof node.value === 'string' && (!node.raw || node.raw.startsWith('"') || node.raw.startsWith("'"))) {
      return node.value;
    }
    return null;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = extractStringLiteral(node.left);
    const right = extractStringLiteral(node.right);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

export function extractNumericLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'UnaryExpression' && node.operator === '-' && node.argument) {
    const inner = extractNumericLiteral(node.argument);
    return inner !== null ? -inner : null;
  }
  if (node.type === 'Literal') {
    if (node.literalType === 'number' || typeof node.value === 'number' || (typeof node.raw === 'string' && /^-?\d+[lL]?$/.test(node.raw))) {
      const cleaned = String(node.raw ?? node.value).replace(/[lL]$/, '');
      const num = Number(cleaned);
      return Number.isNaN(num) ? null : num;
    }
  }
  if (node.type === 'Identifier') {
    if (node.name === 'MAX_VALUE' || node.name === 'Integer.MAX_VALUE' || node.name === 'Long.MAX_VALUE') return 2147483647;
    if (/^-?\d+[lL]?$/.test(node.name)) {
      const num = Number(node.name.replace(/[lL]$/, ''));
      return Number.isNaN(num) ? null : num;
    }
  }
  if (node.type === 'MemberSelect' && (node.property === 'MAX_VALUE')) {
    return 2147483647;
  }
  return null;
}

export function isDynamicSqlExpression(node, isKotlin = false) {
  if (!node || typeof node !== 'object') return false;

  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return true;
  }
  if (node.type === 'MethodInvocation') {
    const mName = (node.methodName || node.name || '').toLowerCase();
    if (mName === 'format' || mName === 'concat' || mName === 'formatted' || mName === 'tostring') {
      return true;
    }
  }
  if (isKotlin && node.type === 'Literal' && typeof node.value === 'string') {
    if (/\$\{[^}]+\}/.test(node.value) || /(?<!\\)\$[a-zA-Z_][a-zA-Z0-9_]*/.test(node.value)) {
      return true;
    }
  }
  return false;
}

export class OlapSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit Java or Kotlin source code
   */
  auditSource(code, filename = 'OlapAnalytics.java') {
    if (!code || typeof code !== 'string') return [];
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts') || code.includes('fun ') || code.includes('val ') || code.includes('var ');

    let ast = null;
    try {
      if (isKotlin) {
        ast = KotlinParser.parse(code, filename);
      } else {
        const preprocessed = code.replace(/\.<[A-Za-z0-9_,\s<>]+>/g, '.');
        ast = JavaParser.parse(preprocessed, filename);
      }
    } catch {
      // Graceful fallback to regex patterns on parsing failure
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
   * Audit parsed AST
   */
  auditAst(ast, filename, code) {
    const findings = [];
    if (!ast) return findings;

    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts') || code.includes('fun ') || code.includes('val ');
    const lines = code.split('\n');
    const getSnippet = (lineNum) => {
      const idx = Math.max(0, lineNum - 1);
      return lines[idx]?.trim() || '';
    };

    const traverse = (node) => {
      if (!node || typeof node !== 'object') return;

      // Check NewClass instantiations
      if (node.type === 'NewClass' || node.type === 'ConstructorCall' || node.type === 'NewExpression') {
        const className = node.className || node.name || '';
        const args = node.arguments || [];
        const lineNum = node.loc?.start?.line || node.line || 1;

        // OLAP-SEC-001: new SqlQuerySpec("..." + userInput) or new IndexTask(...)
        if (className === 'SqlQuerySpec' || className.endsWith('.SqlQuerySpec') ||
            className === 'IndexTask' || className.endsWith('.IndexTask')) {
          if (args.length >= 1 && isDynamicSqlExpression(args[0], isKotlin)) {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.ruleId,
              cwe: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.cwe,
              name: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.name,
              severity: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: `Dynamic SQL query or ingestion spec constructed via ${className} concatenation instead of parameterized parameters.`,
              remediation: 'Use parameterized queries with prepared bind markers (?, :param) or pass structured parameters.'
            });
          }
        }

        // OLAP-SEC-003: new NoopEscalator()
        if (className === 'NoopEscalator' || className.endsWith('.NoopEscalator')) {
          findings.push({
            ruleId: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.ruleId,
            cwe: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.cwe,
            name: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.name,
            severity: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: getSnippet(lineNum),
            message: 'NoopEscalator instantiated for Apache Druid cluster internal communication, bypassing authentication.',
            remediation: 'Configure BasicEscalator or Kerberos escalator with strong credentials.'
          });
        }
      }

      // Check string literals for ClickHouse JDBC URLs
      if (node.type === 'Literal' && typeof node.value === 'string') {
        const lit = node.value;
        const lineNum = node.loc?.start?.line || node.line || 1;

        // OLAP-SEC-004: ClickHouse JDBC URL with plaintext port 8123/9000 or disabled SSL
        if (lit.includes('jdbc:clickhouse://')) {
          const isPlaintextPort = /(?:8123|9000)/.test(lit) && !/ssl=true/i.test(lit);
          const isExplicitlyDisabled = /(?:ssl=false|sslmode=none|sslmode=disable|secure=false)/i.test(lit);
          if (isPlaintextPort || isExplicitlyDisabled) {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.ruleId,
              cwe: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.cwe,
              name: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.name,
              severity: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: 'ClickHouse JDBC URL configured with unencrypted port (8123/9000) or disabled SSL encryption.',
              remediation: 'Connect over TLS port (8443 or 9440) with ssl=true and valid truststore.'
            });
          }
        }

        // OLAP-SEC-004: ClickHouseClient connecting over http://
        if (lit.startsWith('http://') && (code.includes('ClickHouseNode') || code.includes('ClickHouseClient') || filename.toLowerCase().includes('clickhouse'))) {
          findings.push({
            ruleId: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.ruleId,
            cwe: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.cwe,
            name: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.name,
            severity: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: getSnippet(lineNum),
            message: 'ClickHouse client node configured with plaintext http:// URI scheme.',
            remediation: 'Use https:// URI scheme with verified TLS certificates.'
          });
        }
      }

      // Check method invocations
      if (node.type === 'MethodInvocation') {
        const mName = (node.methodName || node.name || '').toLowerCase();
        const args = node.arguments || [];
        const lineNum = node.loc?.start?.line || node.line || 1;

        // OLAP-SEC-001: druidClient.query / clickHouseStatement.executeQuery / client.query with dynamic SQL
        const queryMethods = new Set(['query', 'executequery', 'execute', 'setquery', 'sqlquery', 'posttask']);
        if (queryMethods.has(mName) && args.length >= 1) {
          const arg0 = args[0];
          if (isDynamicSqlExpression(arg0, isKotlin)) {
            const snippet = getSnippet(lineNum);
            findings.push({
              ruleId: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.ruleId,
              cwe: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.cwe,
              name: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.name,
              severity: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet,
              message: 'Dynamic SQL query or ingestion spec constructed via string concatenation instead of prepared bind parameters.',
              remediation: 'Use parameterized queries with prepared bind markers (?, :param) or parameterized SqlQuerySpec.'
            });
          }
        }

        // OLAP-SEC-002: batchSize > 100000 or <= 0
        if (mName === 'batchsize' && args.length >= 1) {
          const limit = extractNumericLiteral(args[0]);
          if (limit !== null && (limit > 100000 || limit <= 0 || limit === 2147483647)) {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
              cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
              name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
              severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: `Vector or scan query configured with unbounded or excessive batchSize (${limit}), risking driver heap exhaustion.`,
              remediation: 'Set a conservative batchSize (e.g. 1000 to 10000) and ensure memory limits are enforced.'
            });
          }
        }

        // OLAP-SEC-002: maxRowsInMemory > 500000 or <= 0
        if (mName === 'maxrowsinmemory' && args.length >= 1) {
          const limit = extractNumericLiteral(args[0]);
          if (limit !== null && (limit > 500000 || limit <= 0 || limit === 2147483647)) {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
              cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
              name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
              severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: `Scan query configured with excessive maxRowsInMemory (${limit}), risking JVM out-of-memory crash.`,
              remediation: 'Limit maxRowsInMemory to <= 500000 or configure segment disk-spill.'
            });
          }
        }

        // OLAP-SEC-002: statement.setMaxRows(Integer.MAX_VALUE) or setFetchSize excessive
        if (mName === 'setmaxrows' && args.length >= 1) {
          const rows = extractNumericLiteral(args[0]);
          if (rows !== null && (rows === 2147483647 || rows === 0 || rows > 100000)) {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
              cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
              name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
              severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: `Statement setMaxRows configured with unbounded or excessive limit (${rows}), risking heap exhaustion.`,
              remediation: 'Enforce explicit row limits on JDBC statements or use server-side pagination.'
            });
          }
        }

        if (mName === 'setfetchsize' && args.length >= 1) {
          const fetchSize = extractNumericLiteral(args[0]);
          if (fetchSize !== null && (fetchSize === 2147483647 || fetchSize > 100000)) {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
              cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
              name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
              severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: `Statement setFetchSize configured with excessive buffer size (${fetchSize}).`,
              remediation: 'Configure realistic fetchSize (e.g. 100 to 1000 rows) for streaming OLAP result sets.'
            });
          }
        }

        // OLAP-SEC-002: limit(Integer.MAX_VALUE)
        if (mName === 'limit' && args.length >= 1) {
          const limit = extractNumericLiteral(args[0]);
          if (limit !== null && (limit === 2147483647 || limit <= 0)) {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
              cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
              name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
              severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: `Scan query explicitly configured with unbounded limit (${limit}).`,
              remediation: 'Specify an explicit, bounded LIMIT on analytical queries.'
            });
          }
        }

        // OLAP-SEC-003: props.put("druid.escalator.type", "noop")
        if ((mName === 'put' || mName === 'setproperty') && args.length >= 2) {
          const keyLit = extractStringLiteral(args[0]) || '';
          const valLit = extractStringLiteral(args[1]) || '';
          if (keyLit === 'druid.escalator.type' && valLit.toLowerCase() === 'noop') {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.ruleId,
              cwe: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.cwe,
              name: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.name,
              severity: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: 'Druid escalator configured with noop type, disabling internal cluster node authentication.',
              remediation: 'Configure basic or kerberos escalator with strong credentials.'
            });
          }

          if (keyLit === 'druid.auth.authenticatorChain' && (valLit === '[]' || valLit === '' || valLit.toLowerCase() === 'noop')) {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.ruleId,
              cwe: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.cwe,
              name: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.name,
              severity: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: 'Druid authenticatorChain configured as empty or noop, exposing coordinator and overlord consoles.',
              remediation: 'Configure valid authenticator chain (e.g. basic auth) in Druid properties.'
            });
          }

          // OLAP-SEC-004: props.put("ssl", "false")
          if ((keyLit.toLowerCase() === 'ssl' && valLit.toLowerCase() === 'false') ||
              (keyLit.toLowerCase() === 'sslmode' && (valLit.toLowerCase() === 'none' || valLit.toLowerCase() === 'disable')) ||
              (keyLit.toLowerCase() === 'secure' && valLit.toLowerCase() === 'false')) {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.ruleId,
              cwe: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.cwe,
              name: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.name,
              severity: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: `ClickHouse connection property explicitly disables TLS: ${keyLit}=${valLit}.`,
              remediation: 'Enable SSL encryption with ssl=true and sslmode=strict.'
            });
          }
        }

        // OLAP-SEC-004: .ssl(false) or .secure(false)
        if ((mName === 'ssl' || mName === 'secure') && args.length >= 1) {
          const boolArg = args[0];
          if (boolArg?.value === false || boolArg?.name === 'false') {
            findings.push({
              ruleId: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.ruleId,
              cwe: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.cwe,
              name: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.name,
              severity: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: `ClickHouse client method call explicitly disables TLS encryption (.${mName}(false)).`,
              remediation: 'Enable SSL encryption on ClickHouse client builder.'
            });
          }
        }
      }

      // Recursively traverse child nodes
      for (const key of Object.keys(node)) {
        const val = node[key];
        if (Array.isArray(val)) {
          val.forEach(traverse);
        } else if (val && typeof val === 'object' && val.type) {
          traverse(val);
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
    const lines = cleanCode.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;
      const trimmed = line.trim();
      if (!trimmed) continue;

      // OLAP-SEC-001: Druid / ClickHouse query with string concatenation or Kotlin string template
      if (
        (/(?:druidClient|clickHouseClient|clickHouseStatement|statement|client|request|queryClient)\s*\.\s*(?:query|executeQuery|execute|setQuery)\s*\(\s*(?:"[^"]*"|'[^']*')\s*\+/i.test(line)) ||
        (/(?:druidClient|clickHouseClient|clickHouseStatement|statement|client|request|queryClient)\s*\.\s*(?:query|executeQuery|execute|setQuery)\s*\(\s*String\.format\s*\(/i.test(line)) ||
        (/(?:druidClient|clickHouseClient|clickHouseStatement|statement|client|request|queryClient)\s*\.\s*(?:query|executeQuery|execute|setQuery)\s*\(\s*["'][^"\r\n]*(?:\$\{|\$[a-zA-Z_])/i.test(line)) ||
        (/(?:val|var)\s+\w*query\w*\s*=\s*["'][^"\r\n]*(?:\$\{|\$[a-zA-Z_])/i.test(line)) ||
        (/(?:query|sql)\s*=\s*(?:"[^"]*"|'[^']*')\s*\+/i.test(line) && (code.includes('druid') || code.includes('clickhouse') || code.includes('ClickHouse') || code.includes('Druid'))) ||
        (/new\s+SqlQuerySpec\s*\(\s*(?:"[^"]*"|'[^']*')\s*\+/i.test(line)) ||
        (/new\s+SqlQuerySpec\s*\(\s*String\.format\s*\(/i.test(line)) ||
        (/new\s+SqlQuerySpec\s*\(\s*["'][^"\r\n]*(?:\$\{|\$[a-zA-Z_])/i.test(line)) ||
        (/\.read\s*\([^)]*\)\s*\.\s*query\s*\(\s*(?:"[^"]*"|'[^']*')\s*\+/i.test(line)) ||
        (/\.read\s*\([^)]*\)\s*\.\s*query\s*\(\s*String\.format\s*\(/i.test(line)) ||
        (/\.read\s*\([^)]*\)\s*\.\s*query\s*\(\s*["'][^"\r\n]*(?:\$\{|\$[a-zA-Z_])/i.test(line)) ||
        (/(?:new\s+(?:IndexTask|HadoopIndexTask)|postTask)\s*\(\s*(?:"[^"]*"|'[^']*')\s*\+/i.test(line)) ||
        (/(?:ingestionSpec|taskJson|specJson)\s*=\s*(?:"[^"]*"|'[^']*')\s*\+/i.test(line) && (code.includes('druid') || code.includes('Druid')))
      ) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.ruleId,
          cwe: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.cwe,
          name: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.name,
          severity: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Dynamic SQL query or raw ingestion spec constructed via string concatenation, enabling SQL/query injection in OLAP pipelines.',
          remediation: 'Use parameterized queries with prepared bind markers (?, :param) or parameterized SqlQuerySpec.'
        });
      }

      // OLAP-SEC-002: batchSize > 100000 or Integer.MAX_VALUE or 0
      if (/\.batchSize\s*\(\s*(?:Integer\.MAX_VALUE|Long\.MAX_VALUE|0|-1|[1-9]\d{5,})\s*\)/i.test(line)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
          cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
          name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
          severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Vector/Scan query configured with unbounded or excessive batchSize (> 100000), risking driver/segment memory exhaustion.',
          remediation: 'Constrain batchSize to a safe threshold (e.g. 1000 to 10000) and ensure memory paging is enabled.'
        });
      }

      // OLAP-SEC-002: maxRowsInMemory > 500000 or Integer.MAX_VALUE or 0
      if (/\.maxRowsInMemory\s*\(\s*(?:Integer\.MAX_VALUE|Long\.MAX_VALUE|0|-1|[5-9]\d{5,}|\d{7,})\s*\)/i.test(line)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
          cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
          name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
          severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Scan query configured with excessive maxRowsInMemory (> 500000), risking JVM heap exhaustion and OOM.',
          remediation: 'Set maxRowsInMemory to a conservative bound (<= 500000) or spill to disk.'
        });
      }

      // OLAP-SEC-002: setMaxRows(Integer.MAX_VALUE) or setFetchSize excessive
      if (/\.(?:setMaxRows)\s*\(\s*(?:Integer\.MAX_VALUE|Long\.MAX_VALUE|0|\d{6,})\s*\)/i.test(line) ||
          /\.(?:setFetchSize)\s*\(\s*(?:Integer\.MAX_VALUE|Long\.MAX_VALUE|\d{6,})\s*\)/i.test(line)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
          cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
          name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
          severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'ClickHouse/Druid JDBC statement configured with unbounded setMaxRows or excessive setFetchSize, risking memory DoS.',
          remediation: 'Apply bounded row fetch limits and pagination using LIMIT clauses.'
        });
      }

      // OLAP-SEC-002: limit(Integer.MAX_VALUE)
      if (/\.limit\s*\(\s*(?:Integer\.MAX_VALUE|Long\.MAX_VALUE|0|-1)\s*\)/i.test(line)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
          cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
          name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
          severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Scan or vector query explicitly configured with unbounded limit (Integer.MAX_VALUE or <= 0).',
          remediation: 'Specify an explicit, bounded LIMIT on analytical scan queries.'
        });
      }

      // OLAP-SEC-003: NoopEscalator in code
      if (/new\s+NoopEscalator\s*\(/i.test(line) ||
          /(?:druid\.escalator\.type|druid\.auth\.authenticatorChain)["']?\s*,\s*["']noop["']/i.test(line)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.ruleId,
          cwe: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.cwe,
          name: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.name,
          severity: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'NoopEscalator or noop authenticator configured, exposing Druid internal cluster communication without authentication.',
          remediation: 'Configure basic or kerberos escalator (e.g. BasicEscalator) with strong credentials.'
        });
      }

      // OLAP-SEC-004: Plaintext ClickHouse JDBC port 8123 or 9000
      if (/jdbc:clickhouse:\/\/[^/:\s"']+:8123(?![^"'`\s]*\bssl=true\b)/i.test(line) ||
          /jdbc:clickhouse:\/\/[^/:\s"']+:9000(?![^"'`\s]*\bssl=true\b)/i.test(line)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.ruleId,
          cwe: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.cwe,
          name: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.name,
          severity: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'ClickHouse JDBC connection configured with unencrypted plaintext port (8123 HTTP or 9000 native TCP).',
          remediation: 'Use secure ClickHouse ports (8443 for HTTPS, 9440 for native TCP with TLS) and enable ssl=true.'
        });
      }

      // OLAP-SEC-004: ssl=false, sslmode=none, or ClickHouseNode.of("http://...")
      if (/jdbc:clickhouse:\/\/[^"'`\s]*[?&](?:ssl=false|sslmode=none|sslmode=disable|secure=false)\b/i.test(line) ||
          /ClickHouseNode\.of\(\s*["']http:\/\/[^"']+["']\s*\)/i.test(line) ||
          /\.(?:ssl|secure)\s*\(\s*false\s*\)/i.test(line) ||
          /(?:props\.put|setProperty)\s*\(\s*["'](?:ssl|secure)["']\s*,\s*["']false["']\s*\)/i.test(line) ||
          /(?:props\.put|setProperty)\s*\(\s*["']sslmode["']\s*,\s*["'](?:none|disable)["']\s*\)/i.test(line)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.ruleId,
          cwe: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.cwe,
          name: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.name,
          severity: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'ClickHouse client or JDBC URL explicitly disables TLS encryption or connects over plaintext http://.',
          remediation: 'Enforce TLS encryption with ssl=true, sslmode=strict, and connect over https:// or secure TCP 9440.'
        });
      }
    }

    // Also check for Druid ScanQuery built without .limit() in the whole file
    if (code.includes('newScanQueryBuilder') && !code.includes('.limit(')) {
      const matchLine = lines.findIndex(l => l.includes('newScanQueryBuilder'));
      const lineNum = matchLine >= 0 ? matchLine + 1 : 1;
      findings.push({
        ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
        cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
        name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
        severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
        filename,
        line: lineNum,
        col: 1,
        snippet: lines[lineNum - 1]?.trim() || '',
        message: 'Apache Druid ScanQuery built without explicit .limit() constraint, risking segment scan memory exhaustion.',
        remediation: 'Always invoke .limit(n) with a bounded value on Druid ScanQuery builders.'
      });
    }

    return findings;
  }

  /**
   * Audit configuration files (.properties, .yml, .yaml, .xml)
   */
  auditConfigFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const text = fs.readFileSync(filePath, 'utf8');
    const relPath = path.basename(filePath);
    const findings = [];
    const lines = text.split('\n');
    const ext = path.extname(filePath).toLowerCase();

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

      // OLAP-SEC-003: druid.escalator.type=noop
      if (/^druid\.escalator\.type\s*[:=]\s*["']?noop["']?/i.test(trimmed)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.ruleId,
          cwe: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.cwe,
          name: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.name,
          severity: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Apache Druid escalator configured with type=noop, allowing unauthenticated internal communication between nodes.',
          remediation: 'Configure druid.escalator.type=basic or kerberos with valid credentials.'
        });
      }

      // OLAP-SEC-003: druid.auth.authenticatorChain disabled or empty
      if (/^druid\.auth\.authenticatorChain\s*[:=]\s*(?:\[\]|""|''|noop)?(?:\s*$|\s*#)/i.test(trimmed) ||
          /^druid\.auth\.authenticatorChain\.enabled\s*[:=]\s*false/i.test(trimmed) ||
          /^druid\.auth\.basic\.common\.enabled\s*[:=]\s*false/i.test(trimmed)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.ruleId,
          cwe: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.cwe,
          name: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.name,
          severity: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Apache Druid authenticatorChain is empty or disabled, exposing coordinator and overlord consoles to unauthenticated access.',
          remediation: 'Enable authenticator chain (e.g. druid.auth.authenticatorChain=["basic"]) and configure security filters.'
        });
      }

      // OLAP-SEC-004: Plaintext ClickHouse JDBC URL in properties
      if (/jdbc:clickhouse:\/\/[^/:\s"']+:8123(?![^"'`\s]*\bssl=true\b)/i.test(trimmed) ||
          /jdbc:clickhouse:\/\/[^/:\s"']+:9000(?![^"'`\s]*\bssl=true\b)/i.test(trimmed)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.ruleId,
          cwe: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.cwe,
          name: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.name,
          severity: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'ClickHouse JDBC URL in configuration file uses plaintext port (8123 HTTP or 9000 native TCP).',
          remediation: 'Configure ClickHouse with TLS enabled port (8443 or 9440) and append ssl=true.'
        });
      }

      // OLAP-SEC-004: clickhouse.ssl=false or sslmode=none
      if (/(?:clickhouse\.ssl|clickhouse\.secure|spring\.datasource\.clickhouse\.ssl)\s*[:=]\s*false/i.test(trimmed) ||
          /(?:clickhouse\.sslmode|clickhouse\.ssl-mode)\s*[:=]\s*(?:none|disable)/i.test(trimmed)) {
        findings.push({
          ruleId: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.ruleId,
          cwe: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.cwe,
          name: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.name,
          severity: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'ClickHouse TLS encryption is explicitly disabled in configuration file.',
          remediation: 'Set clickhouse.ssl=true and specify appropriate trust store or verification mode.'
        });
      }

      // OLAP-SEC-002: maxRowsInMemory or batchSize in properties
      if (/druid\.query\.scan\.maxRowsInMemory\s*[:=]\s*([0-9]+)/i.test(trimmed)) {
        const m = trimmed.match(/druid\.query\.scan\.maxRowsInMemory\s*[:=]\s*([0-9]+)/i);
        if (m && Number(m[1]) > 500000) {
          findings.push({
            ruleId: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.ruleId,
            cwe: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.cwe,
            name: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.name,
            severity: OLAP_SECURITY_RULES.UNBOUNDED_VECTOR_SCAN_DOS.severity,
            filename: relPath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `druid.query.scan.maxRowsInMemory set to ${m[1]}, exceeding safe threshold 500000.`,
            remediation: 'Lower druid.query.scan.maxRowsInMemory to <= 500000 to prevent heap exhaustion.'
          });
        }
      }
    }

    // Special XML parsing for clickhouse-client.xml or general XML
    if (ext === '.xml') {
      const portMatch = text.match(/<port>\s*(8123|9000)\s*<\/port>/i);
      const secureMatch = text.match(/<secure>\s*(1|true)\s*<\/secure>/i);
      const secureDisabledMatch = text.match(/<secure>\s*(0|false)\s*<\/secure>/i);
      const sslDisabledMatch = text.match(/<ssl>\s*(0|false)\s*<\/ssl>/i);

      if ((portMatch && !secureMatch) || secureDisabledMatch || sslDisabledMatch) {
        const lineIdx = text.split('\n').findIndex(l => /<(?:port|secure|ssl)>/i.test(l));
        const lineNum = lineIdx >= 0 ? lineIdx + 1 : 1;
        findings.push({
          ruleId: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.ruleId,
          cwe: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.cwe,
          name: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.name,
          severity: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: lines[lineNum - 1]?.trim() || '',
          message: 'clickhouse-client XML configuration specifies plaintext port or disables secure/ssl communication.',
          remediation: 'Configure <secure>1</secure> and use secure port (8443 / 9440).'
        });
      }

      // Check XML for druid escalator type noop
      if (/<property\s+name=["']druid\.escalator\.type["']\s+value=["']noop["']/i.test(text) ||
          /<druid\.escalator\.type>\s*noop\s*<\/druid\.escalator\.type>/i.test(text)) {
        const lineIdx = text.split('\n').findIndex(l => /druid\.escalator\.type/i.test(l));
        const lineNum = lineIdx >= 0 ? lineIdx + 1 : 1;
        findings.push({
          ruleId: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.ruleId,
          cwe: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.cwe,
          name: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.name,
          severity: OLAP_SECURITY_RULES.UNAUTHENTICATED_COORDINATOR_EXPOSURE.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: lines[lineNum - 1]?.trim() || '',
          message: 'Druid escalator type=noop configured in XML.',
          remediation: 'Configure secure escalator in XML configuration.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit a single file from disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.java' || ext === '.kt' || ext === '.kts') {
      const src = fs.readFileSync(filePath, 'utf8');
      return this.auditSource(src, path.basename(filePath));
    }
    if (ext === '.properties' || ext === '.xml' || ext === '.yml' || ext === '.yaml' || ext === '.conf') {
      return this.auditConfigFile(filePath);
    }
    return [];
  }

  /**
   * Audit an entire project directory recursively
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
        if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === 'target' || entry.name === 'build') {
          continue;
        }
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(fullPath);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          const base = entry.name.toLowerCase();
          if (ext === '.java' || ext === '.kt' || ext === '.kts') {
            try {
              const code = fs.readFileSync(fullPath, 'utf8');
              findings.push(...this.auditSource(code, path.relative(dirPath, fullPath)));
            } catch {}
          } else if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.xml' ||
                     base.includes('clickhouse') || base.includes('druid')) {
            try {
              findings.push(...this.auditConfigFile(fullPath));
            } catch {}
          }
        }
      }
    };

    walk(dirPath);
    return findings;
  }

  /**
   * Export structured JSON or Markdown reports
   */
  exportOlapReport(findings, outputPath, format = 'json') {
    const safeFindings = Array.isArray(findings) ? findings : [];
    const counts = {
      totalFindings: safeFindings.length,
      critical: safeFindings.filter(f => f.severity === 'CRITICAL').length,
      high: safeFindings.filter(f => f.severity === 'HIGH').length,
      medium: safeFindings.filter(f => f.severity === 'MEDIUM').length,
      low: safeFindings.filter(f => f.severity === 'LOW').length
    };

    const report = {
      subsystem: 'olap-security-auditor',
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
      let md = `# Apache Druid & ClickHouse OLAP Security Audit Report\n\n`;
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
        md += `*No Apache Druid or ClickHouse OLAP vulnerabilities detected.*\n`;
      } else {
        for (const f of safeFindings) {
          const lang = f.filename?.endsWith('.kt') || f.filename?.endsWith('.kts')
            ? 'kotlin'
            : (f.filename?.endsWith('.properties') || f.filename?.endsWith('.xml') || f.filename?.endsWith('.yml') ? 'xml' : 'java');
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
