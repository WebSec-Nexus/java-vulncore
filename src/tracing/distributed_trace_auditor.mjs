// Role: Distributed Tracing W3C TraceContext & Baggage Taint Correlator
// Flow: Inspect Java/Kotlin AST and distributed tracing configurations -> detect unescaped baggage header injection, untruncated span attribute memory DoS, sensitive credential leakages into trace spans, and unvalidated upstream traceparent spoofing -> generate actionable security findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering OpenTelemetry Java SDK, Micrometer Tracing, and W3C TraceContext specifications

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const TRACE_SECURITY_RULES = {
  UNESCAPED_BAGGAGE_INJECTION: {
    ruleId: 'TRACE-SEC-001',
    cwe: 'CWE-113',
    name: 'Unescaped Baggage Header Injection & W3C TraceContext Splitting',
    severity: 'CRITICAL',
    description: 'Detects unvalidated user inputs directly injected into OpenTelemetry Baggage or W3C TraceContext headers (traceparent/tracestate) without sanitizing CRLF (\\r\\n), commas, or semicolons. Downstream HTTP trace propagation causes HTTP header injection, distributed context corruption, and tenant context spoofing.'
  },
  UNTRUNCATED_SPAN_ATTRIBUTE_DOS: {
    ruleId: 'TRACE-SEC-002',
    cwe: 'CWE-400',
    name: 'Untruncated Span Attribute Memory & High-Cardinality DoS',
    severity: 'HIGH',
    description: 'Detects unbounded user payloads, raw request bodies, or unbounded dynamic user keys recorded as span attributes or events without length truncation limits or cardinality bounds. In high-throughput distributed microservices, this triggers rapid JVM heap exhaustion (OutOfMemoryError) or collector buffer overflow.'
  },
  SENSITIVE_CREDENTIAL_SPAN_LEAK: {
    ruleId: 'TRACE-SEC-003',
    cwe: 'CWE-532',
    name: 'Sensitive Credential & PII Leakage into Distributed Span Attributes',
    severity: 'HIGH',
    description: 'Detects recording sensitive authentication tokens, authorization headers (Bearer), API keys, passwords, private secrets, or PII into OpenTelemetry Baggage or Span attributes. Distributed traces are propagated to external collectors (Jaeger, Zipkin, Tempo, Datadog), causing persistent secret exposure in logs and APM dashboards.'
  },
  UNVALIDATED_TRACEPARENT_SPOOFING: {
    ruleId: 'TRACE-SEC-004',
    cwe: 'CWE-290',
    name: 'Unvalidated Upstream Traceparent Spoofing & Distributed Context Forgery',
    severity: 'MEDIUM',
    description: 'Detects extracting traceparent/tracestate from incoming requests and adopting them directly on untrusted public ingress endpoints without origin verification, or configuring always-on samplers without rate limiting, allowing external attackers to force 100% trace sampling on malicious requests.'
  }
};

const SENSITIVE_KEY_PATTERN = /(?:password|passwd|secret|token|bearer|authorization|api[_-]?key|jwt|private[_-]?key|ssn|credit[_-]?card|cvv|auth[_-]?code|credential|auth\.token)/i;
const UNBOUNDED_PAYLOAD_PATTERN = /(?:request\.getReader|request\.getInputStream|rawBody|payload|body|document|message|xmlContent|jsonPayload|httpBody)/i;
const TAINTED_INPUT_PARAM = /(?:request\.getParameter|request\.getHeader|@RequestParam|@PathVariable|@RequestBody|@Header|@QueryValue|params?\.get|header|cookie|input|user|query|userTag)/i;

export class DistributedTraceAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for OpenTelemetry / W3C distributed tracing routines
   */
  auditAst(ast, filename = 'Source.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];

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

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const args = node.arguments || node.args || [];
        const line = node.line || (parent && parent.line) || 1;
        const lineStr = lines[line - 1] || '';

        // Rule TRACE-SEC-001: Baggage unescaped injection
        if (methodName === 'put' || methodName === 'putBaggage') {
          const isBaggage = lineStr.includes('Baggage') || lineStr.includes('baggage') || JSON.stringify(node.object || '').includes('Baggage');
          if (isBaggage && args.length >= 2) {
            const secondArgStr = JSON.stringify(args[1] || '');
            const isTainted = TAINTED_INPUT_PARAM.test(secondArgStr) || TAINTED_INPUT_PARAM.test(lineStr) || source.includes('request.getParameter');
            const isSanitized = lineStr.includes('replace') || lineStr.includes('encode') || lineStr.includes('sanitize') || lineStr.includes('strip');
            if (isTainted && !isSanitized) {
              reportFinding(
                TRACE_SECURITY_RULES.UNESCAPED_BAGGAGE_INJECTION,
                line,
                node.col || 1,
                lineStr.trim(),
                `Untrusted user input placed into OpenTelemetry Baggage ('${lineStr.trim()}') without CRLF or delimiter sanitization.`,
                'Sanitize baggage values before insertion using W3C-compliant encoding (e.g., removing \\r, \\n, semicolons, or percent-encoding).'
              );
            }
          }
        }

        // Direct traceparent/tracestate header setting: response.setHeader("traceparent", ...)
        if (methodName === 'setHeader' || methodName === 'addHeader' || methodName === 'header') {
          if (args.length >= 2) {
            const headerArg = args[0];
            const headerName = typeof headerArg?.value === 'string' ? headerArg.value.toLowerCase() : (headerArg?.raw || '');
            if (headerName.includes('traceparent') || headerName.includes('tracestate') || headerName.includes('baggage') || /setHeader\s*\(\s*["'](?:traceparent|tracestate|baggage)["']/i.test(lineStr)) {
              const isSanitized = lineStr.includes('isValid') || lineStr.includes('validate') || lineStr.includes('encode');
              if (!isSanitized) {
                reportFinding(
                  TRACE_SECURITY_RULES.UNESCAPED_BAGGAGE_INJECTION,
                  line,
                  node.col || 1,
                  lineStr.trim(),
                  `Direct injection of unsanitized input into W3C distributed trace header '${headerName || 'traceparent'}'.`,
                  'Validate traceparent against the W3C 00-traceId-spanId-flags regex before setting downstream HTTP headers.'
                );
              }
            }
          }
        }

        // Rule TRACE-SEC-003: Sensitive Credential & PII Leakage into Span attributes or Baggage
        if (methodName === 'setAttribute' || methodName === 'tag' || methodName === 'addEvent') {
          const firstArg = args[0];
          const firstArgStr = typeof firstArg?.value === 'string' ? firstArg.value : JSON.stringify(firstArg || '');
          const isSensitive = SENSITIVE_KEY_PATTERN.test(firstArgStr) || SENSITIVE_KEY_PATTERN.test(lineStr);
          const isSpanOrBaggage = lineStr.includes('span') || lineStr.includes('Span') || lineStr.includes('baggage') || lineStr.includes('tracer') || lineStr.includes('spanCustomizer');

          if (isSensitive && isSpanOrBaggage) {
            const isRedacted = lineStr.includes('redact') || lineStr.includes('mask') || lineStr.includes('hash') || lineStr.includes('***');
            if (!isRedacted) {
              reportFinding(
                TRACE_SECURITY_RULES.SENSITIVE_CREDENTIAL_SPAN_LEAK,
                line,
                node.col || 1,
                lineStr.trim(),
                `Sensitive credential or secret key recorded as distributed trace attribute/event without masking or redaction.`,
                'Mask or redact sensitive fields (passwords, auth tokens, secrets) before setting span attributes.'
              );
            }
          }
        }

        // Rule TRACE-SEC-002: Untruncated Span Attribute Memory & High-Cardinality DoS
        if (methodName === 'setAttribute' || methodName === 'tag') {
          const secondArg = args[1];
          const secondArgStr = JSON.stringify(secondArg || '');
          const isUnbounded = UNBOUNDED_PAYLOAD_PATTERN.test(secondArgStr) || UNBOUNDED_PAYLOAD_PATTERN.test(lineStr) || source.includes('getReader') || source.includes('getInputStream');
          const hasTruncation = lineStr.includes('substring') || lineStr.includes('truncate') || lineStr.includes('limit') || lineStr.includes('take');

          if (isUnbounded && !hasTruncation) {
            reportFinding(
              TRACE_SECURITY_RULES.UNTRUNCATED_SPAN_ATTRIBUTE_DOS,
              line,
              node.col || 1,
              lineStr.trim(),
              `Unbounded request payload/body recorded into span attribute without truncation limit.`,
              'Truncate span attribute values to a safe length (e.g. 512 or 1024 bytes) or configure otel.span.attribute.value.length.limit.'
            );
          }
        }

        // Rule TRACE-SEC-004: Unvalidated Upstream Traceparent Spoofing
        if (methodName === 'extract' || methodName === 'spanBuilderWithRemoteParent') {
          if (lineStr.includes('W3CTraceContextPropagator') || lineStr.includes('TextMapPropagator') || lineStr.includes('spanBuilderWithRemoteParent')) {
            const hasOriginValidation = lineStr.includes('isTrusted') || lineStr.includes('verifyOrigin') || lineStr.includes('trustedGateway');
            if (!hasOriginValidation) {
              reportFinding(
                TRACE_SECURITY_RULES.UNVALIDATED_TRACEPARENT_SPOOFING,
                line,
                node.col || 1,
                lineStr.trim(),
                `W3C trace context extracted directly on untrusted ingress without origin trust boundary validation.`,
                'Verify the upstream gateway origin or authenticate incoming traceparent headers before linking root transaction spans.'
              );
            }
          }
        }
      }

      for (const key of Object.keys(node)) {
        if (key === 'parent') continue;
        const child = node[key];
        if (Array.isArray(child)) {
          for (const item of child) {
            if (item && typeof item === 'object') visit(item, node);
          }
        } else if (child && typeof child === 'object') {
          visit(child, node);
        }
      }
    };

    visit(ast);
    return findings;
  }

  /**
   * Fast source code scanning
   */
  auditSource(source, filename = 'Source.java') {
    if (!source || typeof source !== 'string') return [];
    try {
      const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      const findings = this.auditAst(ast, filename, source);
      const heuristicFindings = this._fallbackRegexAudit(source, filename);
      for (const hf of heuristicFindings) {
        if (!findings.some(f => f.ruleId === hf.ruleId && Math.abs(f.line - hf.line) <= 2)) {
          findings.push(hf);
        }
      }
      return findings;
    } catch {
      return this._fallbackRegexAudit(source, filename);
    }
  }

  /**
   * Heuristic regex fallback
   */
  _fallbackRegexAudit(source, filename = 'Source.java') {
    const findings = [];
    const lines = source.split(/\r?\n/);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      if (/(?:Baggage\.current\(\)\.toBuilder\(\)|baggageBuilder)\.put\s*\([^,]+,\s*(?:request\.getParameter|@RequestParam|params?\.get|userInput|userTag|query)/i.test(trimmed)) {
        findings.push({
          ruleId: TRACE_SECURITY_RULES.UNESCAPED_BAGGAGE_INJECTION.ruleId,
          cwe: TRACE_SECURITY_RULES.UNESCAPED_BAGGAGE_INJECTION.cwe,
          name: TRACE_SECURITY_RULES.UNESCAPED_BAGGAGE_INJECTION.name,
          severity: TRACE_SECURITY_RULES.UNESCAPED_BAGGAGE_INJECTION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Unsanitized user parameter placed directly into OpenTelemetry Baggage.',
          remediation: 'Sanitize input for CRLF and W3C Baggage special characters.'
        });
      }

      if (/response\.setHeader\s*\(\s*["'](?:traceparent|tracestate|baggage)["']/i.test(trimmed)) {
        if (!trimmed.includes('isValid') && !trimmed.includes('validate')) {
          findings.push({
            ruleId: TRACE_SECURITY_RULES.UNESCAPED_BAGGAGE_INJECTION.ruleId,
            cwe: TRACE_SECURITY_RULES.UNESCAPED_BAGGAGE_INJECTION.cwe,
            name: TRACE_SECURITY_RULES.UNESCAPED_BAGGAGE_INJECTION.name,
            severity: TRACE_SECURITY_RULES.UNESCAPED_BAGGAGE_INJECTION.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Direct unvalidated setting of W3C distributed trace header.',
            remediation: 'Validate traceparent format before setting downstream header.'
          });
        }
      }

      if (/(?:span\.setAttribute|spanCustomizer\.tag|baggage\.put)\s*\(\s*["'](?:auth\.token|password|secret|token|bearer|authorization|api[_-]?key|jwt)/i.test(trimmed)) {
        if (!trimmed.includes('mask') && !trimmed.includes('redact')) {
          findings.push({
            ruleId: TRACE_SECURITY_RULES.SENSITIVE_CREDENTIAL_SPAN_LEAK.ruleId,
            cwe: TRACE_SECURITY_RULES.SENSITIVE_CREDENTIAL_SPAN_LEAK.cwe,
            name: TRACE_SECURITY_RULES.SENSITIVE_CREDENTIAL_SPAN_LEAK.name,
            severity: TRACE_SECURITY_RULES.SENSITIVE_CREDENTIAL_SPAN_LEAK.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Sensitive credential recorded into trace span attribute without masking.',
            remediation: 'Redact credentials before setting distributed span attributes.'
          });
        }
      }

      if (/span\.setAttribute\s*\([^,]+,\s*(?:rawBody|request\.getReader|payload)/i.test(trimmed)) {
        if (!trimmed.includes('substring') && !trimmed.includes('truncate') && !trimmed.includes('limit')) {
          findings.push({
            ruleId: TRACE_SECURITY_RULES.UNTRUNCATED_SPAN_ATTRIBUTE_DOS.ruleId,
            cwe: TRACE_SECURITY_RULES.UNTRUNCATED_SPAN_ATTRIBUTE_DOS.cwe,
            name: TRACE_SECURITY_RULES.UNTRUNCATED_SPAN_ATTRIBUTE_DOS.name,
            severity: TRACE_SECURITY_RULES.UNTRUNCATED_SPAN_ATTRIBUTE_DOS.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Unbounded request body recorded as span attribute without truncation.',
            remediation: 'Truncate attribute value or set otel.span.attribute.value.length.limit.'
          });
        }
      }
    });

    return findings;
  }

  /**
   * Audit distributed tracing configuration files
   */
  auditConfig(content, filename = 'application.properties') {
    const findings = [];
    const lines = content.split(/\r?\n/);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) return;

      const limitMatch = trimmed.match(/otel\.span\.attribute\.value\.length\.limit\s*[:=]\s*(-?\d+)/i);
      if (limitMatch) {
        const val = parseInt(limitMatch[1], 10);
        if (val === -1 || val > 8192) {
          findings.push({
            ruleId: TRACE_SECURITY_RULES.UNTRUNCATED_SPAN_ATTRIBUTE_DOS.ruleId,
            cwe: TRACE_SECURITY_RULES.UNTRUNCATED_SPAN_ATTRIBUTE_DOS.cwe,
            name: TRACE_SECURITY_RULES.UNTRUNCATED_SPAN_ATTRIBUTE_DOS.name,
            severity: TRACE_SECURITY_RULES.UNTRUNCATED_SPAN_ATTRIBUTE_DOS.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `OpenTelemetry span attribute value length limit is ${val === -1 ? 'disabled (-1)' : 'excessively high (' + val + ')'}, enabling heap exhaustion DoS.`,
            remediation: 'Set otel.span.attribute.value.length.limit to a conservative bound (e.g. 2048 or 4096 bytes).'
          });
        }
      }

      if (/otel\.traces\.sampler\s*[:=]\s*["']?always_on["']?/i.test(trimmed)) {
        findings.push({
          ruleId: TRACE_SECURITY_RULES.UNVALIDATED_TRACEPARENT_SPOOFING.ruleId,
          cwe: TRACE_SECURITY_RULES.UNVALIDATED_TRACEPARENT_SPOOFING.cwe,
          name: TRACE_SECURITY_RULES.UNVALIDATED_TRACEPARENT_SPOOFING.name,
          severity: TRACE_SECURITY_RULES.UNVALIDATED_TRACEPARENT_SPOOFING.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `OpenTelemetry sampler configured as 'always_on' without rate-limiting or parent-based filtering.`,
          remediation: 'Use parentbased_ratio_based or parentbased_always_on sampler to prevent trace injection DoS.'
        });
      }

      if (/otel\.instrumentation\.http\.capture-headers\.(?:client|server)\.request\s*[:=].*authorization/i.test(trimmed)) {
        findings.push({
          ruleId: TRACE_SECURITY_RULES.SENSITIVE_CREDENTIAL_SPAN_LEAK.ruleId,
          cwe: TRACE_SECURITY_RULES.SENSITIVE_CREDENTIAL_SPAN_LEAK.cwe,
          name: TRACE_SECURITY_RULES.SENSITIVE_CREDENTIAL_SPAN_LEAK.name,
          severity: TRACE_SECURITY_RULES.SENSITIVE_CREDENTIAL_SPAN_LEAK.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `OpenTelemetry configured to capture raw Authorization header into distributed traces.`,
          remediation: 'Do not capture Authorization or Cookie headers in trace spans, or apply redaction processors.'
        });
      }
    });

    return findings;
  }

  /**
   * Audit single file on disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    const ext = path.extname(filePath).toLowerCase();

    if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.conf') {
      return this.auditConfig(content, filePath);
    }
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   */
  exportTraceReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# Distributed Tracing & W3C TraceContext Security Audit Report\n\n`;
      md += `**Total Findings**: ${findings.length}\n\n`;
      md += `| Rule ID | Severity | File:Line | Title | Remediation |\n`;
      md += `| :--- | :--- | :--- | :--- | :--- |\n`;
      for (const f of findings) {
        md += `| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}:${f.line}\` | ${f.name} | ${f.remediation} |\n`;
      }
      fs.writeFileSync(outputPath, md, 'utf8');
    } else {
      fs.writeFileSync(outputPath, JSON.stringify({
        scanner: 'java-vulncore',
        subsystem: 'distributed-trace-auditor',
        module: 'DistributedTraceAuditor',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
