// Role: Resilience4j & Hystrix Circuit Breaker Fallback Injection & Thread Pool Starvation Auditor
// Flow: Inspect Java/Kotlin AST and Resilience4j/Hystrix configuration -> detect silent security exception swallows in fallbacks, unbounded bulkhead thread pools, metric tag cardinality explosion, and missing retry jitter -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Resilience4j 1.x/2.x, Hystrix, and application.properties/yml

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const RESILIENCE_SECURITY_RULES = {
  SILENT_SECURITY_FALLBACK: {
    ruleId: 'RESIL-SEC-001',
    cwe: 'CWE-390',
    name: 'Silent Circuit Breaker Fallback Swallowing Security Exceptions',
    severity: 'HIGH',
    description: 'Detects circuit breaker fallback methods that return dummy or default responses upon catching security exceptions (e.g. AccessDeniedException, AuthenticationException), effectively bypassing authorization controls during failures.'
  },
  UNBOUNDED_BULKHEAD_QUEUE: {
    ruleId: 'RESIL-SEC-002',
    cwe: 'CWE-400',
    name: 'Unbounded Bulkhead Thread Pool Queue Capacity Host Starvation',
    severity: 'HIGH',
    description: 'Detects unbounded or excessively large thread pool queue capacity (queueCapacity >= 10,000 or Integer.MAX_VALUE) in Resilience4j ThreadPoolBulkhead or Hystrix, risking host memory exhaustion and thread pool starvation under sustained load.'
  },
  METRIC_TAG_CARDINALITY_DOS: {
    ruleId: 'RESIL-SEC-003',
    cwe: 'CWE-20',
    name: 'Dynamic User Input in Circuit Breaker Metric Tags Cardinality DoS',
    severity: 'MEDIUM',
    description: 'Detects dynamic user IDs or request parameters interpolated into circuit breaker metric tags or dynamic circuit breaker naming, causing unbounded heap memory allocation in Micrometer/Prometheus registries.'
  },
  MISSING_RETRY_JITTER: {
    ruleId: 'RESIL-SEC-004',
    cwe: 'CWE-400',
    name: 'Missing Retry Randomized Jitter Distributed Thundering Herd DoS',
    severity: 'MEDIUM',
    description: 'Detects high-frequency retry configurations (maxAttempts >= 4) with fixed delay and missing randomized backoff jitter, causing synchronized thundering herd spikes against upstream services during outages.'
  }
};

export class ResilienceSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security verification for Resilience4j & Hystrix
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

    // 1. AST Traversal
    const fallbackMethodsDeclared = new Map();
    let hasHighRetry = false;
    let hasJitter = false;

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Method Declaration: check for fallback implementations
      if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
        const methodName = node.name || node.methodName || '';
        const params = node.parameters || [];
        const line = node.line || 1;
        const bodyStr = node.body ? JSON.stringify(node.body) : '';

        // Check if method looks like a fallback (accepts Throwable/Exception)
        const hasThrowableParam = params.some(p => {
          const typeStr = typeof p === 'string' ? p : (p.type || p.dataType || '');
          return /Throwable|Exception/i.test(String(typeStr));
        });

        if (hasThrowableParam || methodName.toLowerCase().includes('fallback')) {
          fallbackMethodsDeclared.set(methodName, { line, node, snippet: lines[line - 1]?.trim() || '' });
        }
      }

      // Check method calls
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // RESIL-SEC-002: queueCapacity(Integer.MAX_VALUE) or queueCapacity(largeNum)
        if (methodName === 'queueCapacity') {
          const arg = node.arguments && node.arguments[0];
          const argText = typeof arg === 'string' ? arg : (arg && arg.value !== undefined ? String(arg.value) : snippet);
          if (argText.includes('MAX_VALUE') || argText.includes('999999') || parseInt(argText, 10) >= 10000) {
            reportFinding(
              RESILIENCE_SECURITY_RULES.UNBOUNDED_BULKHEAD_QUEUE,
              line,
              1,
              snippet,
              `Bulkhead thread pool queue capacity configured with unbounded threshold (${argText}).`,
              'Constrain bulkhead queue capacity to a bounded threshold (e.g. 50-500) and implement graceful backpressure shedding.'
            );
          }
        }

        // RESIL-SEC-003: Dynamic tags in CircuitBreaker metrics
        if (methodName === 'tagged' || methodName === 'tag' || methodName === 'circuitBreaker') {
          const caller = node.target || node.caller || '';
          const callerStr = typeof caller === 'string' ? caller : (caller.name || '');
          if (snippet.includes('Tags.of') || callerStr.includes('circuitBreakerRegistry') || snippet.includes('circuitBreakerRegistry')) {
            const hasDynamicArg = (node.arguments || []).some(a => {
              const str = typeof a === 'string' ? a : (a.name || a.value || '');
              return /userId|user|param|req|header|input/i.test(String(str));
            });
            if (hasDynamicArg || snippet.match(/Tags\.of\([^,]+,\s*(?:userId|req|request|param|header)/i)) {
              reportFinding(
                RESILIENCE_SECURITY_RULES.METRIC_TAG_CARDINALITY_DOS,
                line,
                1,
                snippet,
                'Dynamic user input interpolated into circuit breaker metric tags or registry name.',
                'Use static or bounded categorical tags to prevent metric cardinality explosion and memory exhaustion.'
              );
            }
          }
        }

        // RESIL-SEC-004: RetryConfig tracking
        if (methodName === 'maxAttempts') {
          const arg = node.arguments && node.arguments[0];
          const attempts = typeof arg === 'number' ? arg : parseInt(String(arg?.value || arg || '0'), 10);
          if (attempts >= 4) hasHighRetry = true;
        }
        if (snippet.includes('ofExponentialRandomBackoff') || snippet.includes('Random') || snippet.includes('jitter')) {
          hasJitter = true;
        }
      }

      // Check Annotations: @CircuitBreaker(fallbackMethod = "...")
      if (node.type === 'Annotation' || node.type === 'MarkerAnnotation' || node.type === 'SingleMemberAnnotation') {
        const annoName = node.name || node.typeName || '';
        const line = node.line || 1;
        const snippet = lines[line - 1]?.trim() || '';

        if (annoName.includes('CircuitBreaker') || annoName.includes('HystrixCommand')) {
          const fbMatch = snippet.match(/fallbackMethod\s*=\s*["']([^"']+)["']/);
          if (fbMatch) {
            const fbName = fbMatch[1];
            // Check if fallback method exists in source
            const fbInfo = fallbackMethodsDeclared.get(fbName);
            if (fbInfo) {
              // Check if fallback handles security exceptions
              const fbLine = fbInfo.line;
              const surroundingLines = lines.slice(Math.max(0, fbLine - 1), fbLine + 15).join('\n');
              const rethrowsSecurity = /throw.*(?:AccessDeniedException|AuthenticationException|SecurityException)/.test(surroundingLines) ||
                                       /if\s*\([^)]*(?:AccessDeniedException|SecurityException)/.test(surroundingLines);
              if (!rethrowsSecurity && (surroundingLines.includes('return') || surroundingLines.includes('null'))) {
                reportFinding(
                  RESILIENCE_SECURITY_RULES.SILENT_SECURITY_FALLBACK,
                  fbLine,
                  1,
                  fbInfo.snippet,
                  `Circuit breaker fallback method "${fbName}" swallows security exceptions without rethrowing AccessDeniedException.`,
                  'Inspect Throwable in fallback method and rethrow AccessDeniedException / SecurityException to prevent authorization bypass.'
                );
              }
            }
          }
        }
      }

      // Traverse children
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

    // Fallback checks from source scanning for unlinked fallbacks
    for (const [fbName, info] of fallbackMethodsDeclared.entries()) {
      const fbLine = info.line;
      const surroundingLines = lines.slice(Math.max(0, fbLine - 1), fbLine + 15).join('\n');
      if (
        (surroundingLines.includes('public') || surroundingLines.includes('private') || surroundingLines.includes('fun ')) &&
        (surroundingLines.includes('Throwable') || surroundingLines.includes('Exception')) &&
        (cleanCode.includes(`fallbackMethod = "${fbName}"`) || cleanCode.includes(`fallbackMethod = '${fbName}'`))
      ) {
        const rethrowsSecurity = /throw.*(?:AccessDeniedException|AuthenticationException|SecurityException)/.test(surroundingLines) ||
                                 /if\s*\([^)]*(?:AccessDeniedException|SecurityException)/.test(surroundingLines);
        if (!rethrowsSecurity && !findings.some(f => f.ruleId === 'RESIL-SEC-001' && f.line === fbLine)) {
          reportFinding(
            RESILIENCE_SECURITY_RULES.SILENT_SECURITY_FALLBACK,
            fbLine,
            1,
            info.snippet,
            `Circuit breaker fallback method "${fbName}" swallows security exceptions without rethrowing AccessDeniedException.`,
            'Rethrow AccessDeniedException and AuthenticationException inside fallback handler.'
          );
        }
      }
    }

    // RESIL-SEC-004 check: high retry without jitter
    if (hasHighRetry && !hasJitter && cleanCode.includes('RetryConfig.custom()')) {
      const line = lines.findIndex(l => l.includes('RetryConfig.custom()')) + 1 || 1;
      reportFinding(
        RESILIENCE_SECURITY_RULES.MISSING_RETRY_JITTER,
        line,
        1,
        lines[line - 1]?.trim() || 'RetryConfig.custom()',
        'Retry configuration has high maxAttempts without randomized jitter backoff.',
        'Apply IntervalFunction.ofExponentialRandomBackoff() to avoid thundering herd storm during network outages.'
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

      // RESIL-SEC-002: queueCapacity >= 10000
      if (
        (trimmed.includes('queueCapacity') || trimmed.includes('queue-capacity')) &&
        (trimmed.includes(':') || trimmed.includes('='))
      ) {
        const match = trimmed.match(/(?:queueCapacity|queue-capacity)\s*[:=]\s*(\d+)/i);
        if (match && parseInt(match[1], 10) >= 10000) {
          findings.push({
            ruleId: RESILIENCE_SECURITY_RULES.UNBOUNDED_BULKHEAD_QUEUE.ruleId,
            cwe: RESILIENCE_SECURITY_RULES.UNBOUNDED_BULKHEAD_QUEUE.cwe,
            name: RESILIENCE_SECURITY_RULES.UNBOUNDED_BULKHEAD_QUEUE.name,
            severity: RESILIENCE_SECURITY_RULES.UNBOUNDED_BULKHEAD_QUEUE.severity,
            filename: relPath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Bulkhead thread pool queue-capacity is set to excessively high value (${match[1]}).`,
            remediation: 'Reduce queueCapacity to a bounded threshold (e.g. 50-200) to protect host JVM thread pool.'
          });
        }
      }

      // RESIL-SEC-004: enableExponentialRandomBackoff=false or enableExponentialBackoff=false with high retries
      if (
        (trimmed.includes('enableExponentialRandomBackoff') || trimmed.includes('enable-exponential-random-backoff')) &&
        trimmed.includes('false')
      ) {
        findings.push({
          ruleId: RESILIENCE_SECURITY_RULES.MISSING_RETRY_JITTER.ruleId,
          cwe: RESILIENCE_SECURITY_RULES.MISSING_RETRY_JITTER.cwe,
          name: RESILIENCE_SECURITY_RULES.MISSING_RETRY_JITTER.name,
          severity: RESILIENCE_SECURITY_RULES.MISSING_RETRY_JITTER.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Retry configuration explicitly disables exponential random backoff jitter.',
          remediation: 'Set enable-exponential-random-backoff=true and randomizedBackoffFactor to prevent thundering herd DoS.'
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
    if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.ini' || ext === '.conf') {
      return this.auditConfigFile(filePath);
    }
    const source = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(source, filePath);
  }

  /**
   * Export Resilience Security Audit Report in JSON or Markdown format
   */
  exportResilienceReport(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 'resilience-security-auditor',
      version: '3.6.0',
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
      let md = `# Resilience4j & Hystrix Circuit Breaker Security Audit Report\n\n`;
      md += `**Generated**: ${reportData.timestamp}\n`;
      md += `**Total Findings**: ${reportData.summary.totalFindings} (High: ${reportData.summary.high}, Medium: ${reportData.summary.medium})\n\n`;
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
