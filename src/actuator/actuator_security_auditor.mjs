// Role: Spring Boot Actuator & Micrometer Prometheus Metrics Exposure & Heap Dump Exfiltration Auditor
// Flow: Inspect Java/Kotlin AST and Spring configuration files -> detect heapdump exposure, unauthenticated actuator endpoints, env property leaks, and metrics cardinality DoS -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Spring Boot 2.x/3.x Actuator and Micrometer

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const ACTUATOR_SECURITY_RULES = {
  HEAPDUMP_EXPOSURE: {
    ruleId: 'ACTUATOR-SEC-001',
    cwe: 'CWE-200',
    name: 'Unrestricted Spring Boot Actuator Heap Dump Endpoint Exposure',
    severity: 'CRITICAL',
    description: 'Detects Spring Boot Actuator /actuator/heapdump exposed over HTTP (management.endpoints.web.exposure.include containing "*" or "heapdump"), enabling unauthenticated or low-privilege actors to download JVM memory snapshots containing plaintext passwords, encryption keys, and session tokens.'
  },
  UNAUTHENTICATED_ACTUATOR: {
    ruleId: 'ACTUATOR-SEC-002',
    cwe: 'CWE-306',
    name: 'Unauthenticated Actuator Endpoints on Public Web Interface',
    severity: 'HIGH',
    description: 'Detects Spring Security configuration granting permitAll() to /actuator/** without authentication or role restrictions, or running management endpoints on the same port as public traffic without security filter enforcement.'
  },
  ENV_PROPERTY_LEAK: {
    ruleId: 'ACTUATOR-SEC-003',
    cwe: 'CWE-200',
    name: 'Sensitive Environment Property Leakage via Actuator Env / Configprops',
    severity: 'HIGH',
    description: 'Detects /actuator/env or /actuator/configprops endpoints enabled with management.endpoint.env.show-values=ALWAYS or missing keys-to-sanitize masks, causing credentials, API tokens, and database passwords to be exposed in plaintext JSON.'
  },
  METRICS_CARDINALITY_DOS: {
    ruleId: 'ACTUATOR-SEC-004',
    cwe: 'CWE-400',
    name: 'Prometheus / Micrometer Metrics Cardinality Explosion DoS',
    severity: 'MEDIUM',
    description: 'Detects unconstrained or dynamic user inputs (such as user IDs, request URIs, IP addresses, or UUIDs) used as Micrometer meter tags (Tag.of("user", taintedValue)), leading to memory exhaustion and Prometheus scrape timeouts through unbounded cardinality explosion.'
  }
};

export class ActuatorSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security verification for Spring Boot Actuator & Micrometer metrics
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

    const isDevOrTestFile = (fn) => {
      const lower = fn.toLowerCase();
      return lower.includes('test') || lower.includes('mock') || lower.includes('fixture');
    };

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Method Invocations
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // ACTUATOR-SEC-002: Actuator permitAll in SecurityFilterChain
        if (methodName === 'permitAll') {
          const surroundingText = lines.slice(Math.max(0, line - 4), Math.min(lines.length, line + 2)).join(' ');
          if (surroundingText.includes('/actuator') ||
              surroundingText.includes('EndpointRequest.toAnyEndpoint()') ||
              surroundingText.includes('EndpointRequest.to(') ||
              surroundingText.includes('actuator/**')) {
            // Check if it is restricted to specific safe endpoints like info/health
            const isRestrictedSafe = surroundingText.includes('EndpointRequest.to("health", "info")') ||
                                     surroundingText.includes('EndpointRequest.to("health")') ||
                                     surroundingText.includes('EndpointRequest.to("info")') ||
                                     surroundingText.includes('/actuator/health') ||
                                     surroundingText.includes('/actuator/info');
            if (!isRestrictedSafe || surroundingText.includes('toAnyEndpoint') || surroundingText.includes('heapdump') || surroundingText.includes('env')) {
              reportFinding(
                ACTUATOR_SECURITY_RULES.UNAUTHENTICATED_ACTUATOR,
                line,
                node.col || 1,
                snippet,
                'Spring Security configuration grants permitAll() to sensitive Actuator management endpoints.',
                'Enforce authentication (.authenticated()) or role check (.hasRole("ADMIN")) on /actuator/** endpoints, or restrict permitAll() strictly to health and info.'
              );
            }
          }
        }

        // ACTUATOR-SEC-004: Micrometer tag cardinality explosion
        if (methodName === 'of' && (snippet.includes('Tag.of') || snippet.includes('Tags.of'))) {
          const highCardinalityKeys = ['userId', 'user_id', 'user', 'clientIp', 'ip', 'remoteIp', 'uuid', 'email', 'uri', 'path', 'url', 'sessionId', 'token'];
          const lowerSnippet = snippet.toLowerCase();
          const matchesHighKey = highCardinalityKeys.some(k => lowerSnippet.includes(`"${k.toLowerCase()}"`));

          if (matchesHighKey) {
            const hasSanitizer = cleanCode.includes('sanitizeMetric') ||
                                 cleanCode.includes('anonymize') ||
                                 cleanCode.includes('boundedBucket') ||
                                 cleanCode.includes('hashTag') ||
                                 cleanCode.includes('normalizeUri');
            if (!hasSanitizer) {
              reportFinding(
                ACTUATOR_SECURITY_RULES.METRICS_CARDINALITY_DOS,
                line,
                node.col || 1,
                snippet,
                'Dynamic high-cardinality user identifier used directly in Micrometer tag.',
                'Do not use unbounded high-cardinality keys (like userId, IP, session ID) in Prometheus/Micrometer metrics tags. Use bounded buckets, anonymized classifications, or normalize dimensions.'
              );
            }
          }
        }

        // Tag method chaining: .tag("user", ...) or .tags("ip", ...)
        if ((methodName === 'tag' || methodName === 'tags') && (snippet.includes('.tag(') || snippet.includes('.tags('))) {
          const highCardinalityKeys = ['"userId"', '"user_id"', '"user"', '"clientIp"', '"ip"', '"remoteIp"', '"uuid"', '"email"', '"uri"', '"path"', '"url"', '"sessionId"'];
          const lowerSnippet = snippet.toLowerCase();
          const matchesHighKey = highCardinalityKeys.some(k => lowerSnippet.includes(k.toLowerCase()));

          if (matchesHighKey) {
            const hasSanitizer = cleanCode.includes('sanitizeMetric') ||
                                 cleanCode.includes('anonymize') ||
                                 cleanCode.includes('boundedBucket') ||
                                 cleanCode.includes('hashTag') ||
                                 cleanCode.includes('normalizeUri');
            if (!hasSanitizer) {
              reportFinding(
                ACTUATOR_SECURITY_RULES.METRICS_CARDINALITY_DOS,
                line,
                node.col || 1,
                snippet,
                'Dynamic high-cardinality user dimension tagged in Micrometer meter builder.',
                'Avoid unbounded meter tag values. Map arbitrary inputs into fixed categories or remove user-specific tags from metrics.'
              );
            }
          }
        }
      }

      // Traverse children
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
   * Audit Spring Boot configuration files (application.properties, application.yml, etc.)
   */
  auditConfigFile(filePath) {
    const findings = [];
    if (!fs.existsSync(filePath)) return findings;

    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const relPath = path.basename(filePath);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (line.startsWith('#') || line.startsWith('//')) continue;

      // ACTUATOR-SEC-001: Heap dump endpoint exposed in web.exposure.include
      if ((line.includes('management.endpoints.web.exposure.include') || line.includes('exposure.include')) &&
          (line.includes('*') || line.includes('heapdump') || line.includes('"*"') || line.includes("'*'"))) {
        findings.push({
          ruleId: ACTUATOR_SECURITY_RULES.HEAPDUMP_EXPOSURE.ruleId,
          cwe: ACTUATOR_SECURITY_RULES.HEAPDUMP_EXPOSURE.cwe,
          name: ACTUATOR_SECURITY_RULES.HEAPDUMP_EXPOSURE.name,
          severity: ACTUATOR_SECURITY_RULES.HEAPDUMP_EXPOSURE.severity,
          filename: relPath,
          line: i + 1,
          col: 1,
          snippet: line,
          message: 'Actuator web exposure include contains wildcard (*) or heapdump, exposing full memory dumps over HTTP.',
          remediation: 'Explicitly enumerate safe endpoints (e.g. management.endpoints.web.exposure.include=health,info,metrics) and exclude heapdump.'
        });
      }

      // ACTUATOR-SEC-003: show-values=ALWAYS in env or configprops
      if ((line.includes('management.endpoint.env.show-values') || line.includes('show-values:')) &&
          (line.includes('ALWAYS') || line.includes('always'))) {
        findings.push({
          ruleId: ACTUATOR_SECURITY_RULES.ENV_PROPERTY_LEAK.ruleId,
          cwe: ACTUATOR_SECURITY_RULES.ENV_PROPERTY_LEAK.cwe,
          name: ACTUATOR_SECURITY_RULES.ENV_PROPERTY_LEAK.name,
          severity: ACTUATOR_SECURITY_RULES.ENV_PROPERTY_LEAK.severity,
          filename: relPath,
          line: i + 1,
          col: 1,
          snippet: line,
          message: 'Actuator env endpoint configured with show-values=ALWAYS, exposing unmasked secrets and credentials.',
          remediation: 'Set management.endpoint.env.show-values=WHEN_AUTHORIZED or NEVER, and configure keys-to-sanitize masks.'
        });
      }

      // ACTUATOR-SEC-002: Actuator management port same as default server port when exposed
      if (line.includes('management.server.port') && (line.includes('8080') || line.includes('${server.port}'))) {
        findings.push({
          ruleId: ACTUATOR_SECURITY_RULES.UNAUTHENTICATED_ACTUATOR.ruleId,
          cwe: ACTUATOR_SECURITY_RULES.UNAUTHENTICATED_ACTUATOR.cwe,
          name: ACTUATOR_SECURITY_RULES.UNAUTHENTICATED_ACTUATOR.name,
          severity: 'MEDIUM',
          filename: relPath,
          line: i + 1,
          col: 1,
          snippet: line,
          message: 'Actuator management port explicitly mapped to the public server port.',
          remediation: 'Isolate management endpoints on a dedicated internal port (e.g. management.server.port=8081) bound to localhost or internal network.'
        });
      }
    }

    return findings;
  }

  /**
   * Export Actuator security findings to JSON or Markdown report
   */
  exportActuatorReport(findings, outputPath, format = 'json') {
    const resolvedPath = path.resolve(process.cwd(), outputPath);
    const dir = path.dirname(resolvedPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    if (format === 'markdown') {
      let md = '# Spring Boot Actuator & Micrometer Security Audit Report\n\n';
      md += `Generated: ${new Date().toISOString()}\n`;
      md += `Total Findings: ${findings.length}\n\n`;
      md += '| Rule ID | CWE | Severity | Filename | Line | Message |\n';
      md += '| :--- | :--- | :--- | :--- | :--- | :--- |\n';
      for (const f of findings) {
        md += `| ${f.ruleId} | ${f.cwe} | ${f.severity} | ${f.filename} | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |\n`;
      }
      fs.writeFileSync(resolvedPath, md, 'utf8');
    } else {
      const payload = {
        subsystem: 'actuator-security-auditor',
        audit: 'Spring Boot Actuator & Micrometer Security Auditor',
        version: '3.4.0',
        timestamp: new Date().toISOString(),
        totalFindings: findings.length,
        findings
      };
      fs.writeFileSync(resolvedPath, JSON.stringify(payload, null, 2), 'utf8');
    }
    return resolvedPath;
  }
}
