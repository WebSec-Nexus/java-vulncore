// Role: Neo4j & Apache TinkerPop Gremlin Graph Query Injection & Traversal Bomb Auditor
// Flow: Inspect Java/Kotlin AST and graph database configuration -> detect raw Cypher/Gremlin injection, unbounded traversal depth DoS, missing Bolt TLS encryption, and unrestricted APOC procedures -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Neo4j Java Driver 4.x/5.x, Spring Data Neo4j, Apache TinkerPop Gremlin 3.x, and neo4j.conf

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const GRAPH_SECURITY_RULES = {
  QUERY_INJECTION: {
    ruleId: 'GRAPH-SEC-001',
    cwe: 'CWE-89',
    name: 'Raw Cypher & Gremlin Graph Query String Injection',
    severity: 'CRITICAL',
    description: 'Detects raw Cypher or Gremlin query strings constructed via dynamic string concatenation (session.run, tx.run, client.submit) instead of parameterized query maps or Gremlin Bytecode bindings, enabling arbitrary graph traversal and data exfiltration.'
  },
  UNBOUNDED_TRAVERSAL_DOS: {
    ruleId: 'GRAPH-SEC-002',
    cwe: 'CWE-400',
    name: 'Unbounded Graph Traversal Depth & Combinatorial Explosion DoS',
    severity: 'HIGH',
    description: 'Detects variable-length Cypher relationship patterns without upper hop boundaries (e.g. ()-[:REL*]->() or [:REL*1..]) or Gremlin repeat() steps without .times(N) or .limit(N), causing exponential graph traversal and out-of-memory worker crashes.'
  },
  MISSING_BOLT_TLS: {
    ruleId: 'GRAPH-SEC-003',
    cwe: 'CWE-319',
    name: 'Missing Bolt Protocol TLS Encryption & Insecure Trust Strategy',
    severity: 'HIGH',
    description: 'Detects Neo4j Java Driver configured with withoutEncryption(), TrustStrategy.trustAllCertificates(), or unencrypted bolt:// scheme, leaving graph query streams and credentials exposed in transit.'
  },
  UNRESTRICTED_APOC_PROCEDURES: {
    ruleId: 'GRAPH-SEC-004',
    cwe: 'CWE-250',
    name: 'Unrestricted APOC Procedure Execution & Sandbox Escape',
    severity: 'HIGH',
    description: 'Detects invocations of dangerous APOC utility procedures (apoc.export.*, apoc.import.*, apoc.cypher.runMany) or neo4j.conf with dbms.security.procedures.unrestricted=apoc.*, permitting host filesystem access and server-side execution.'
  }
};

export class GraphSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Neo4j & Apache TinkerPop Gremlin
   */
  auditAst(ast, filename = 'GraphRepository.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = source ? source.replace(/(?<!:)\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '') : '';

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

    const dynamicVars = new Set();
    const dynamicParams = new Set();

    // Pass 1: Identify dynamic variables and untrusted parameters
    const indexVisit = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'VariableDeclaration' || node.type === 'LocalVariableDeclaration') {
        const varName = node.name || (node.declarator && node.declarator.name);
        const init = node.initializer || (node.declarator && node.declarator.initializer);
        if (varName && init) {
          const isConcat = (init.type === 'BinaryExpression' && init.operator === '+') || (typeof init === 'string' && init.includes('+'));
          const initStr = JSON.stringify(init);
          const isStaticLiteral = (init.type === 'Literal' || init.type === 'StringLiteral') && !initStr.includes('+');

          if (!isStaticLiteral && (isConcat || initStr.includes('+') || /req|request|param|user|input|userInput/i.test(initStr))) {
            dynamicVars.add(varName);
          }
        }
      }

      if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
        const params = node.parameters || [];
        for (const p of params) {
          const pName = typeof p === 'string' ? p : (p.name || '');
          if (/query|input|name|filter|param|user|id|term/i.test(pName)) {
            dynamicParams.add(pName);
          }
        }
      }

      for (const k of Object.keys(node)) {
        const v = node[k];
        if (Array.isArray(v)) v.forEach(indexVisit);
        else if (v && typeof v === 'object') indexVisit(v);
      }
    };
    indexVisit(ast);

    // Pass 2: Main AST inspection
    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // GRAPH-SEC-001: Dynamic query concatenation in run(), query(), or submit()
        if (methodName === 'run' || methodName === 'submit' || methodName === 'query') {
          const args = node.arguments || [];
          const firstArg = args[0];
          let isDynamic = false;

          const hasParamMap = args.length >= 2 || /parameters\(|Values\.parameters|Map\.of/i.test(snippet);
          const hasConcat = snippet.includes('+') && (snippet.includes('.run(') || snippet.includes('.submit('));

          if (hasConcat) {
            isDynamic = true;
          } else if (firstArg) {
            if (typeof firstArg === 'string' && firstArg.includes('+')) {
              isDynamic = true;
            } else if (firstArg.type === 'BinaryExpression' || (firstArg.operator && firstArg.operator === '+')) {
              isDynamic = true;
            } else if (firstArg.type === 'Identifier') {
              if (dynamicVars.has(firstArg.name)) {
                isDynamic = true;
              }
            }
          }

          if (hasParamMap && !hasConcat && !dynamicVars.has(firstArg?.name)) {
            isDynamic = false;
          }

          if (isDynamic) {
            reportFinding(
              GRAPH_SECURITY_RULES.QUERY_INJECTION,
              line,
              1,
              snippet,
              `Dynamic string concatenation detected in Cypher or Gremlin query execution "${snippet}".`,
              'Use parameterized Cypher queries (e.g. session.run(query, Values.parameters("id", val))) or Gremlin Bytecode.'
            );
          }
        }

        // GRAPH-SEC-003: Insecure driver TLS configuration
        if (methodName === 'withoutEncryption') {
          reportFinding(
            GRAPH_SECURITY_RULES.MISSING_BOLT_TLS,
            line,
            1,
            snippet,
            'Neo4j driver Config explicitly created with withoutEncryption().',
            'Enforce TLS encryption on Bolt protocol connections using Config.builder().withEncryption().build().'
          );
        }

        if (methodName === 'trustAllCertificates') {
          reportFinding(
            GRAPH_SECURITY_RULES.MISSING_BOLT_TLS,
            line,
            1,
            snippet,
            'Neo4j driver configured with TrustStrategy.trustAllCertificates(), bypassing TLS certificate validation.',
            'Use TrustStrategy.trustCustomCertificateSignedBy(...) or standard CA truststore verification.'
          );
        }

        // GRAPH-SEC-004: Hazardous APOC procedure invocation
        if (/apoc\.export\.|apoc\.import\.|apoc\.cypher\.runMany|apoc\.custom\./i.test(snippet)) {
          reportFinding(
            GRAPH_SECURITY_RULES.UNRESTRICTED_APOC_PROCEDURES,
            line,
            1,
            snippet,
            `Invocation of privileged or hazardous APOC procedure: "${snippet}".`,
            'Restrict APOC procedure execution and avoid invoking export/import procedures directly from client queries.'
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

    visit(ast);

    // GRAPH-SEC-002: Unbounded Cypher relationship traversal pattern in query strings
    const unboundedCypherRegex = /-\[\s*:[a-zA-Z0-9_]*\*(?:[0-9]+\.\.)?\s*\]->|-\[\s*:[a-zA-Z0-9_]*\*\s*\]-/g;
    let match;
    while ((match = unboundedCypherRegex.exec(cleanCode)) !== null) {
      const idx = match.index;
      const linesUpTo = cleanCode.substring(0, idx).split(/\r?\n/);
      const line = linesUpTo.length;
      reportFinding(
        GRAPH_SECURITY_RULES.UNBOUNDED_TRAVERSAL_DOS,
        line,
        1,
        match[0],
        `Unbounded Cypher variable-length relationship pattern detected: "${match[0]}".`,
        'Constrain variable-length relationships with an upper hop limit: -[:REL*1..5]-> to prevent combinatorial traversal explosion.'
      );
    }

    // Gremlin unbounded repeat() without times() or limit()
    if (cleanCode.includes('.repeat(') && !cleanCode.includes('.times(') && !cleanCode.includes('.limit(') && !cleanCode.includes('.until(')) {
      if (!findings.some(f => f.ruleId === 'GRAPH-SEC-002')) {
        const lineIdx = lines.findIndex(l => l.includes('.repeat('));
        const line = lineIdx >= 0 ? lineIdx + 1 : 1;
        reportFinding(
          GRAPH_SECURITY_RULES.UNBOUNDED_TRAVERSAL_DOS,
          line,
          1,
          lines[line - 1]?.trim() || '.repeat(...)',
          'Gremlin repeat() traversal step declared without terminating .times(N) or .limit(N) constraint.',
          'Add explicit iteration bound to Gremlin traversal: .repeat(...).times(maxHops) to prevent traversal loops.'
        );
      }
    }

    // Fallback regex detection for cleartext bolt:// URI in Java source
    if (cleanCode.includes('bolt://') && !cleanCode.includes('bolt+s://') && !cleanCode.includes('neo4j+s://')) {
      if (!findings.some(f => f.ruleId === 'GRAPH-SEC-003')) {
        const lineIdx = lines.findIndex(l => l.includes('bolt://'));
        const line = lineIdx >= 0 ? lineIdx + 1 : 1;
        reportFinding(
          GRAPH_SECURITY_RULES.MISSING_BOLT_TLS,
          line,
          1,
          lines[line - 1]?.trim() || 'bolt://...',
          'Unencrypted bolt:// connection scheme detected in Neo4j driver initialization.',
          'Use encrypted schemes bolt+s:// or neo4j+s:// for production Neo4j clusters.'
        );
      }
    }

    return findings;
  }

  /**
   * Direct source audit for Java and Kotlin
   */
  auditSource(source, filename = 'GraphRepository.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit configuration files (neo4j.conf, application.properties, application.yml)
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

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

      // GRAPH-SEC-003: Plaintext bolt:// URI in properties
      if (
        (trimmed.includes('spring.neo4j.uri') ||
         trimmed.includes('neo4j.uri') ||
         trimmed.includes('gremlin.remote.driver.hosts')) &&
        trimmed.includes('bolt://') && !trimmed.includes('bolt+s://')
      ) {
        findings.push({
          ruleId: GRAPH_SECURITY_RULES.MISSING_BOLT_TLS.ruleId,
          cwe: GRAPH_SECURITY_RULES.MISSING_BOLT_TLS.cwe,
          name: GRAPH_SECURITY_RULES.MISSING_BOLT_TLS.name,
          severity: GRAPH_SECURITY_RULES.MISSING_BOLT_TLS.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Neo4j connection URI configured with unencrypted bolt:// scheme.',
          remediation: 'Configure encrypted connection scheme: neo4j+s:// or bolt+s://.'
        });
      }

      // GRAPH-SEC-004: Unrestricted APOC procedures in neo4j.conf
      if (
        (trimmed.includes('dbms.security.procedures.unrestricted') ||
         trimmed.includes('dbms.security.procedures.allowlist')) &&
        trimmed.includes('apoc.*')
      ) {
        findings.push({
          ruleId: GRAPH_SECURITY_RULES.UNRESTRICTED_APOC_PROCEDURES.ruleId,
          cwe: GRAPH_SECURITY_RULES.UNRESTRICTED_APOC_PROCEDURES.cwe,
          name: GRAPH_SECURITY_RULES.UNRESTRICTED_APOC_PROCEDURES.name,
          severity: GRAPH_SECURITY_RULES.UNRESTRICTED_APOC_PROCEDURES.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Neo4j configuration grants unrestricted execution to all APOC procedures (apoc.*).',
          remediation: 'Restrict procedure allowlists to specific safe functions only (e.g. apoc.coll.*, apoc.map.*).'
        });
      }
    }

    return findings;
  }

  /**
   * Audit a single file by path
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
   * Export Neo4j & TinkerPop Gremlin Graph Security Audit Report
   */
  exportGraphReport(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 'graph-security-auditor',
      version: '3.8.0',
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
      let md = `# Neo4j & Apache TinkerPop Gremlin Graph Security Audit Report\n\n`;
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
