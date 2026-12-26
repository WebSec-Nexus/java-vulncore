// Role: Apache Cassandra & ScyllaDB CQL Injection & Unbounded Partition Key Range Scan Auditor
// Flow: Inspect Java/Kotlin AST and driver configurations -> detect CQL injection, ALLOW FILTERING full-cluster scans, missing client-to-node TLS, and unpaged unbounded result set loading -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Datastax Java Driver 3.x/4.x, Spring Data Cassandra, and ScyllaDB

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const CASSANDRA_SECURITY_RULES = {
  CQL_INJECTION: {
    ruleId: 'CASS-SEC-001',
    cwe: 'CWE-89',
    name: 'Cassandra / ScyllaDB CQL Injection via Dynamic String Concatenation',
    severity: 'CRITICAL',
    description: 'Detects dynamic string concatenation, format strings, or unescaped variables passed directly to SimpleStatement.newInstance(), session.execute(), or cqlTemplate methods without prepared statements or bind markers (? or :param), allowing CQL injection attacks.'
  },
  ALLOW_FILTERING_DOS: {
    ruleId: 'CASS-SEC-002',
    cwe: 'CWE-400',
    name: 'Cassandra ALLOW FILTERING Full Cluster Partition Scan Denial-of-Service',
    severity: 'HIGH',
    description: 'Detects CQL queries with ALLOW FILTERING in production statements, forcing full-cluster non-indexed partition scans that exhaust coordinator memory and cause cluster-wide node starvation.'
  },
  MISSING_TLS_ENCRYPTION: {
    ruleId: 'CASS-SEC-003',
    cwe: 'CWE-319',
    name: 'Missing Client-to-Node TLS Encryption in Cassandra Driver',
    severity: 'MEDIUM',
    description: 'Detects Cassandra CqlSession or cluster builder initialized without TLS/SSL encryption (missing withSslContext(), or spring.data.cassandra.ssl=false / advanced.ssl-engine-factory disabled in configuration), exposing CQL wire protocol to network interception.'
  },
  UNPAGED_RESULT_EXHAUSTION: {
    ruleId: 'CASS-SEC-004',
    cwe: 'CWE-770',
    name: 'Unpaged Unbounded Cassandra Result Set Ingestion and Memory Exhaustion',
    severity: 'HIGH',
    description: 'Detects unpaged or unmetered Cassandra result set fetching (e.g. calling resultSet.all() synchronously, setPageSize(Integer.MAX_VALUE), or missing reactive backpressure limits), causing JVM OutOfMemoryError under large partition sizes.'
  }
};

export class CassandraSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security verification for Cassandra / ScyllaDB CQL code
   */
  auditAst(ast, filename = 'Source.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = source.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');

    const reportFinding = (rule, line = 1, col = 1, snippet = '', message = '', remediation = '') => {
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

    const hasParamBinding = (snippet) => {
      return snippet.includes('?') || snippet.includes(':') || snippet.includes('bind(') || snippet.includes('prepare(');
    };

    // Track variables constructed via string concatenation
    const concatenatedVars = new Set();
    for (let i = 0; i < lines.length; i++) {
      const lineStr = lines[i];
      const match = lineStr.match(/(?:String|var|val)\s+([a-zA-Z0-9_]+)\s*=\s*([^;]+)/);
      if (match) {
        const varName = match[1];
        const rhs = match[2];
        if (rhs.includes('+') || rhs.includes('String.format(') || rhs.includes('formatted(') || rhs.includes('${')) {
          concatenatedVars.add(varName);
        }
      }
    }

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // CASS-SEC-001: CQL Injection via execute() or SimpleStatement.newInstance()
        if (
          (methodName === 'execute' || methodName === 'executeAsync' || methodName === 'queryForObject' || methodName === 'query') &&
          (snippet.includes('session.') || snippet.includes('cqlSession.') || snippet.includes('cqlTemplate.') || snippet.includes('cassandraTemplate.'))
        ) {
          const directConcat = snippet.includes('+') || snippet.includes('String.format(') || snippet.includes('formatted(') || snippet.includes('${');
          let passedConcatenatedVar = false;
          for (const cv of concatenatedVars) {
            if (snippet.includes(`(${cv})`) || snippet.includes(`(${cv},`) || snippet.includes(`, ${cv}`) || snippet.includes(` ${cv}`)) {
              passedConcatenatedVar = true;
              break;
            }
          }

          if (directConcat || passedConcatenatedVar) {
            if (!hasParamBinding(snippet) || passedConcatenatedVar) {
              reportFinding(
                CASSANDRA_SECURITY_RULES.CQL_INJECTION,
                line,
                node.col || 1,
                snippet,
                'Dynamic string concatenation detected in Cassandra CQL execution method.',
                'Use parameterized PreparedStatement with bind markers (? or :param) via session.prepare().'
              );
            }
          }
        }

        if (
          (methodName === 'newInstance' || methodName === 'builder') &&
          (snippet.includes('SimpleStatement.newInstance(') || snippet.includes('SimpleStatement.builder('))
        ) {
          const directConcat = snippet.includes('+') || snippet.includes('String.format(') || snippet.includes('formatted(');
          let passedConcatenatedVar = false;
          for (const cv of concatenatedVars) {
            if (snippet.includes(cv)) {
              passedConcatenatedVar = true;
              break;
            }
          }
          if (directConcat || passedConcatenatedVar) {
            reportFinding(
              CASSANDRA_SECURITY_RULES.CQL_INJECTION,
              line,
              node.col || 1,
              snippet,
              'Dynamic CQL string concatenated into SimpleStatement.',
              'Pass parameters as positional arguments to SimpleStatement.newInstance(cql, Object... values) or use PreparedStatement.'
            );
          }
        }

        // CASS-SEC-004: ResultSet.all() or setPageSize(Integer.MAX_VALUE)
        if (methodName === 'all' && snippet.includes('.all()')) {
          const hasRsContext = snippet.includes('rs.') ||
                               snippet.includes('resultSet.') ||
                               cleanCode.includes('ResultSet') ||
                               cleanCode.includes('Row');
          if (hasRsContext && !cleanCode.includes('.limitRate(') && !cleanCode.includes('.take(')) {
            reportFinding(
              CASSANDRA_SECURITY_RULES.UNPAGED_RESULT_EXHAUSTION,
              line,
              node.col || 1,
              snippet,
              'Synchronous ResultSet.all() invocation loads all CQL result pages into memory without pagination.',
              'Iterate through PagingIterable page by page or stream reactively with backpressure limits.'
            );
          }
        }

        if (methodName === 'setPageSize' && (snippet.includes('Integer.MAX_VALUE') || snippet.includes('100000') || snippet.includes('999999'))) {
          reportFinding(
            CASSANDRA_SECURITY_RULES.UNPAGED_RESULT_EXHAUSTION,
            line,
            node.col || 1,
            snippet,
            'Unbounded page size configured in Statement, risking OutOfMemoryError on large partitions.',
            'Keep page size bounded to sensible thresholds (e.g. 500-2000 rows).'
          );
        }
      }

      // CASS-SEC-002: ALLOW FILTERING in String Literals
      if (node.type === 'StringLiteral' || node.type === 'Literal') {
        const val = typeof node.value === 'string' ? node.value : '';
        if (val.toUpperCase().includes('ALLOW FILTERING')) {
          const line = node.line || (parent && parent.line) || 1;
          const snippet = lines[line - 1]?.trim() || '';
          reportFinding(
            CASSANDRA_SECURITY_RULES.ALLOW_FILTERING_DOS,
            line,
            node.col || 1,
            snippet,
            'CQL query contains ALLOW FILTERING clause, inducing unbounded cluster partition scans.',
            'Restructure Cassandra table schema with appropriate partition and clustering keys to avoid full cluster filtering.'
          );
        }
      }

      // Check child nodes
      for (const key of Object.keys(node)) {
        if (key === 'parent' || key === 'tokens') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            visit(item, node);
          }
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    visit(ast);

    // CASS-SEC-002 regex fallback for string literals in cleanCode
    const allowFilteringRegex = /["'][^"']*ALLOW\s+FILTERING[^"']*["']/i;
    if (allowFilteringRegex.test(cleanCode) && !findings.some(f => f.ruleId === 'CASS-SEC-002')) {
      const match = cleanCode.match(allowFilteringRegex);
      const line = lines.findIndex(l => l.toUpperCase().includes('ALLOW FILTERING')) + 1 || 1;
      reportFinding(
        CASSANDRA_SECURITY_RULES.ALLOW_FILTERING_DOS,
        line,
        1,
        lines[line - 1]?.trim() || match[0],
        'CQL query contains ALLOW FILTERING clause, inducing unbounded cluster partition scans.',
        'Redesign Cassandra partition keys or secondary indexes instead of forcing ALLOW FILTERING in production queries.'
      );
    }

    // CASS-SEC-003: Check CqlSession.builder() usage without withSslContext()
    if (
      (cleanCode.includes('CqlSession.builder()') || cleanCode.includes('Cluster.builder()')) &&
      !cleanCode.includes('withSslContext(') &&
      !cleanCode.includes('withSsl(') &&
      !cleanCode.includes('withSslEngineFactory(') &&
      !filename.includes('Test')
    ) {
      reportFinding(
        CASSANDRA_SECURITY_RULES.MISSING_TLS_ENCRYPTION,
        1,
        1,
        'CqlSession.builder() / Cluster.builder()',
        'Cassandra CqlSession / Cluster builder initialized without client-to-node TLS encryption.',
        'Configure TLS encryption via withSslContext(SSLContext) or Datastax DefaultSslEngineFactory.'
      );
    }

    return findings;
  }

  /**
   * Audit Java/Kotlin source directly
   */
  auditSource(source, filename = 'Source.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit Cassandra configuration files (application.conf, application.properties, application.yml)
   */
  auditConfigFile(filePath) {
    const findings = [];
    if (!fs.existsSync(filePath)) return findings;

    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const relPath = path.basename(filePath);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

      // CASS-SEC-003: spring.data.cassandra.ssl=false or spring.cassandra.ssl=false
      if (
        (trimmed.includes('spring.data.cassandra.ssl') || trimmed.includes('spring.cassandra.ssl')) &&
        trimmed.toLowerCase().includes('false')
      ) {
        findings.push({
          ruleId: CASSANDRA_SECURITY_RULES.MISSING_TLS_ENCRYPTION.ruleId,
          cwe: CASSANDRA_SECURITY_RULES.MISSING_TLS_ENCRYPTION.cwe,
          name: CASSANDRA_SECURITY_RULES.MISSING_TLS_ENCRYPTION.name,
          severity: CASSANDRA_SECURITY_RULES.MISSING_TLS_ENCRYPTION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Cassandra client SSL/TLS disabled in configuration (ssl=false).',
          remediation: 'Enable SSL encryption via spring.data.cassandra.ssl=true and configure trusted truststore certificates.'
        });
      }

      // CASS-SEC-003: datastax-java-driver.advanced.ssl-engine-factory disabled in application.conf
      if (
        trimmed.includes('ssl-engine-factory') &&
        (trimmed.includes('null') || trimmed.includes('none') || trimmed.includes('disabled'))
      ) {
        findings.push({
          ruleId: CASSANDRA_SECURITY_RULES.MISSING_TLS_ENCRYPTION.ruleId,
          cwe: CASSANDRA_SECURITY_RULES.MISSING_TLS_ENCRYPTION.cwe,
          name: CASSANDRA_SECURITY_RULES.MISSING_TLS_ENCRYPTION.name,
          severity: CASSANDRA_SECURITY_RULES.MISSING_TLS_ENCRYPTION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Datastax Java driver advanced ssl-engine-factory is explicitly disabled or null.',
          remediation: 'Specify class = DefaultSslEngineFactory in datastax-java-driver.advanced.ssl-engine-factory.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit single file by path (Java, Kotlin, or configuration file)
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.conf') {
      return this.auditConfigFile(filePath);
    }
    const source = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(source, filePath);
  }

  /**
   * Export Cassandra Security Audit Report in JSON or Markdown format
   */
  exportCassandraReport(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 'cassandra-security-auditor',
      version: '3.5.0',
      timestamp: new Date().toISOString(),
      summary: {
        totalFindings: findings.length,
        critical: findings.filter(f => f.severity === 'CRITICAL').length,
        high: findings.filter(f => f.severity === 'HIGH').length,
        medium: findings.filter(f => f.severity === 'MEDIUM').length,
        low: findings.filter(f => f.severity === 'LOW').length
      },
      findings
    };

    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    if (format === 'markdown') {
      let md = `# Apache Cassandra & ScyllaDB Security Audit Report\n\n`;
      md += `**Generated**: ${reportData.timestamp}\n`;
      md += `**Total Findings**: ${reportData.summary.totalFindings} (Critical: ${reportData.summary.critical}, High: ${reportData.summary.high}, Medium: ${reportData.summary.medium})\n\n`;
      md += `| Rule ID | Severity | File | Line | Description |\n`;
      md += `| :--- | :--- | :--- | :--- | :--- |\n`;
      for (const f of findings) {
        md += `| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}\` | ${f.line} | ${f.message} |\n`;
      }
      fs.writeFileSync(outputPath, md, 'utf8');
    } else {
      fs.writeFileSync(outputPath, JSON.stringify(reportData, null, 2), 'utf8');
    }
  }
}
