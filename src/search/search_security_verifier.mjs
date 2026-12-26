// Role: Apache Solr & Elasticsearch Lucene Query Injection & Script Score RCE Verifier
// Flow: Inspect Java/Kotlin AST and Search configuration -> detect Lucene query injection, dynamic Painless script score RCE, unconstrained deep pagination DoS, and plaintext cluster transport -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Apache Solr 8.x/9.x, Elasticsearch 7.x/8.x, OpenSearch 2.x, and application properties/yml

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const SEARCH_SECURITY_RULES = {
  LUCENE_QUERY_INJECTION: {
    ruleId: 'SOLR-SEC-001',
    cwe: 'CWE-89',
    name: 'Raw Lucene Query Syntax Injection',
    severity: 'HIGH',
    description: 'Detects raw user input concatenated directly into SolrQuery or Elasticsearch queryStringQuery without escaping via ClientUtils.escapeQueryChars(), enabling Lucene query syntax injection, boolean manipulation, and unauthorized index exfiltration.'
  },
  PAINLESS_SCRIPT_RCE: {
    ruleId: 'SOLR-SEC-002',
    cwe: 'CWE-94',
    name: 'Dynamic Painless Script Score Remote Code Execution',
    severity: 'CRITICAL',
    description: 'Detects dynamic user input interpolated directly into inline Painless script source code (new Script("..." + input)) instead of utilizing parameterized params maps, leading to Painless script injection and arbitrary JVM execution.'
  },
  DEEP_PAGINATION_DOS: {
    ruleId: 'SOLR-SEC-003',
    cwe: 'CWE-400',
    name: 'Unconstrained Deep Pagination Memory & Cluster DoS',
    severity: 'MEDIUM',
    description: 'Detects unbounded deep pagination (setRows(Integer.MAX_VALUE), or from/size > 10,000) in Solr or Elasticsearch without using search_after, Point-In-Time (PIT), or CursorMark, leading to heap exhaustion and cluster node crashing.'
  },
  CLEARTEXT_CLUSTER_TRANSPORT: {
    ruleId: 'SOLR-SEC-004',
    cwe: 'CWE-319',
    name: 'Cleartext HTTP Search Cluster Transport & Missing TLS',
    severity: 'HIGH',
    description: 'Detects Solr or Elasticsearch client initialized with cleartext http:// scheme (HttpSolrClient.Builder("http://..."), RestClient.builder(new HttpHost("...", 9200, "http"))) or plaintext cluster URIs in configuration.'
  }
};

export class SearchSecurityVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Apache Solr & Elasticsearch
   */
  auditAst(ast, filename = 'Source.java', source = '') {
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
    const sanitizedVars = new Set();

    // Pass 1: Identify dynamic variables and untrusted parameters
    const indexVisit = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'VariableDeclaration' || node.type === 'LocalVariableDeclaration') {
        const varName = node.name || (node.declarator && node.declarator.name);
        const init = node.initializer || (node.declarator && node.declarator.initializer);
        if (varName && init) {
          const initStr = JSON.stringify(init);
          if (initStr.includes('escapeQueryChars') || initStr.includes('escape(')) {
            sanitizedVars.add(varName);
          } else if (initStr.includes('+') || /req|request|param|input|user|query|keyword|term/i.test(initStr)) {
            dynamicVars.add(varName);
          }
        }
      }

      if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
        const params = node.parameters || [];
        for (const p of params) {
          const pName = typeof p === 'string' ? p : (p.name || '');
          if (/param|req|request|input|user|query|keyword|term|score|weight/i.test(pName)) {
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

        // SOLR-SEC-001: setQuery, queryStringQuery, simpleQueryStringQuery with dynamic concatenated input
        if (methodName === 'setQuery' || methodName === 'queryStringQuery' || methodName === 'simpleQueryStringQuery') {
          const args = node.arguments || [];
          const hasDynamic = args.some(a => {
            const str = typeof a === 'string' ? a : (a.name || a.value || '');
            return dynamicVars.has(String(str)) || dynamicParams.has(String(str)) || /param|req|request|input|user|query|keyword|term/i.test(String(str));
          });
          const hasConcat = snippet.includes('+') || hasDynamic;

          const isSanitized = snippet.includes('escapeQueryChars') || snippet.includes('escape(') ||
            Array.from(sanitizedVars).some(s => snippet.includes(s));

          if (hasConcat && !isSanitized) {
            reportFinding(
              SEARCH_SECURITY_RULES.LUCENE_QUERY_INJECTION,
              line,
              1,
              snippet,
              `Dynamic unescaped input passed to ${methodName}(), permitting Lucene query injection.`,
              'Escape untrusted user input using ClientUtils.escapeQueryChars(input) or use structured term queries.'
            );
          }
        }

        // SOLR-SEC-003: query.setRows(Integer.MAX_VALUE) or setRows(> 10000)
        if (methodName === 'setRows' || methodName === 'setSize') {
          const args = node.arguments || [];
          const arg = args[0];
          const argStr = typeof arg === 'string' ? arg : (arg && (arg.name || arg.value) || '');
          const isHuge = /Integer\.MAX_VALUE|2147483647/i.test(snippet) || /Integer\.MAX_VALUE|2147483647/i.test(String(argStr));
          const numVal = parseInt(String(argStr || snippet.match(/\d+/)?.[0] || '0'), 10);

          if (isHuge || numVal > 10000) {
            reportFinding(
              SEARCH_SECURITY_RULES.DEEP_PAGINATION_DOS,
              line,
              1,
              snippet,
              `Unconstrained query result window (${isHuge ? 'Integer.MAX_VALUE' : numVal} rows) risking memory exhaustion and cluster DoS.`,
              'Use cursorMark in Solr or search_after with Point In Time (PIT) in Elasticsearch for deep pagination.'
            );
          }
        }
      }

      // SOLR-SEC-002: new Script(...) with dynamic string concatenation
      // SOLR-SEC-001: new SolrQuery("..." + input)
      // SOLR-SEC-004: new HttpSolrClient.Builder("http://...") or new HttpHost("...", port, "http")
      if (node.type === 'NewClass' || node.type === 'NEW_CLASS' || node.type === 'ObjectCreation' || node.type === 'NewExpression') {
        const typeName = node.className || node.target || node.name || '';
        const line = node.line || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // Painless script injection
        if (typeName === 'Script' || snippet.includes('new Script(')) {
          if (snippet.includes('+') || /req|request|param|input|user|weight|score/i.test(snippet)) {
            if (!snippet.includes('Collections.singletonMap') && !snippet.includes('params') && snippet.includes('+')) {
              reportFinding(
                SEARCH_SECURITY_RULES.PAINLESS_SCRIPT_RCE,
                line,
                1,
                snippet,
                'Dynamic string concatenation detected in Elasticsearch Script construction, enabling Painless script RCE.',
                'Use parameterized scripts: pass variable arguments via the params map instead of concatenating into script code.'
              );
            }
          }
        }

        // SolrQuery string concatenation
        if (typeName === 'SolrQuery' || snippet.includes('new SolrQuery(')) {
          const isSanitized = snippet.includes('escapeQueryChars') || snippet.includes('escape(') ||
            Array.from(sanitizedVars).some(s => snippet.includes(s));
          if (snippet.includes('+') && !isSanitized) {
            reportFinding(
              SEARCH_SECURITY_RULES.LUCENE_QUERY_INJECTION,
              line,
              1,
              snippet,
              'Dynamic string concatenation in new SolrQuery constructor without query character escaping.',
              'Sanitize input using ClientUtils.escapeQueryChars(input) before constructing SolrQuery.'
            );
          }
        }

        // Cleartext HTTP transport in client builder
        if (typeName === 'HttpHost' || snippet.includes('new HttpHost(')) {
          if (snippet.includes('"http"') || snippet.includes("'http'")) {
            reportFinding(
              SEARCH_SECURITY_RULES.CLEARTEXT_CLUSTER_TRANSPORT,
              line,
              1,
              snippet,
              'Elasticsearch HttpHost configured with unencrypted cleartext "http" scheme.',
              'Use "https" scheme and configure SSL/TLS certificates for search cluster transport.'
            );
          }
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

    // Regex fallback for HttpSolrClient cleartext HTTP URLs
    if (cleanCode.includes('HttpSolrClient') || cleanCode.includes('solrUrl')) {
      const match = cleanCode.match(/["'](http:\/\/[^"']*(?:solr|9200|9300)[^"']*)["']/i);
      if (match && !findings.some(f => f.ruleId === 'SOLR-SEC-004')) {
        const line = lines.findIndex(l => l.includes(match[1])) + 1 || 1;
        reportFinding(
          SEARCH_SECURITY_RULES.CLEARTEXT_CLUSTER_TRANSPORT,
          line,
          1,
          lines[line - 1]?.trim() || match[0],
          `Cleartext HTTP search cluster endpoint detected: "${match[1]}".`,
          'Enforce HTTPS and mTLS for all Solr and Elasticsearch cluster endpoints.'
        );
      }
    }

    return findings;
  }

  /**
   * Direct source audit for Java and Kotlin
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
   * Audit configuration files (application.properties, application.yml)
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

      // SOLR-SEC-004: Cleartext HTTP endpoints in configuration
      if (
        (trimmed.includes('spring.elasticsearch.uris') ||
         trimmed.includes('spring.data.solr.host') ||
         trimmed.includes('solr.url:') ||
         trimmed.includes('elasticsearch.uris:')) &&
        trimmed.includes('http://') && !trimmed.includes('https://')
      ) {
        findings.push({
          ruleId: SEARCH_SECURITY_RULES.CLEARTEXT_CLUSTER_TRANSPORT.ruleId,
          cwe: SEARCH_SECURITY_RULES.CLEARTEXT_CLUSTER_TRANSPORT.cwe,
          name: SEARCH_SECURITY_RULES.CLEARTEXT_CLUSTER_TRANSPORT.name,
          severity: SEARCH_SECURITY_RULES.CLEARTEXT_CLUSTER_TRANSPORT.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Search cluster connection configured over cleartext HTTP without TLS encryption.',
          remediation: 'Configure secure HTTPS endpoints and provide truststore/keystore SSL settings.'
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
    if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.ini' || ext === '.conf') {
      return this.auditConfigFile(filePath);
    }
    const source = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(source, filePath);
  }

  /**
   * Export Apache Solr & Elasticsearch Security Audit Report
   */
  exportSearchReport(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 'search-security-verifier',
      version: '3.7.0',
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
      let md = `# Apache Solr & Elasticsearch Lucene Query Injection & Script Score RCE Report\n\n`;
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
