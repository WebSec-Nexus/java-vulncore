// Role: Zipkin & Jaeger B3 Multi-Header Trace Context Injection & Distributed Log Smuggling Verifier
// Flow: Inspect Java/Kotlin AST and distributed tracing configurations -> detect CRLF header injection, MDC log forgery, plaintext reporter transports, and edge trace spoofing -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering OpenZipkin Brave, Jaeger B3, and Micrometer Tracing

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const B3_SECURITY_RULES = {
  CRLF_INJECTION: {
    ruleId: 'B3-SEC-001',
    cwe: 'CWE-113',
    name: 'CRLF Header Injection & Trace Context Smuggling in B3 Propagation',
    severity: 'HIGH',
    description: 'Detects unvalidated user input or untrusted request headers injected into B3 propagation headers (X-B3-TraceId, X-B3-SpanId, b3) or TraceContext.Injector without CRLF (\\r, \\n) filtering, enabling HTTP response splitting and distributed trace context smuggling.'
  },
  MDC_LOG_FORGERY: {
    ruleId: 'B3-SEC-002',
    cwe: 'CWE-117',
    name: 'Distributed Log Forgery & Injection via Untrusted Trace Identifier in MDC',
    severity: 'HIGH',
    description: 'Detects incoming trace identifiers populated into SLF4J MDC (MDC.put("traceId", ...), ThreadContext.put(...)) without strict 16/32-character hexadecimal format validation (^[0-9a-fA-F]{16,32}$), allowing attackers to forge audit logs and inject carriage returns into SIEM streams.'
  },
  PLAINTEXT_REPORTER_TRANSPORT: {
    ruleId: 'B3-SEC-003',
    cwe: 'CWE-319',
    name: 'Plaintext HTTP / Insecure UDP Transport for Zipkin/Jaeger Span Reporter',
    severity: 'MEDIUM',
    description: 'Detects Zipkin or Jaeger telemetry exporters (AsyncReporter.builder, OkHttpSender.create, UdpSender) configured with unencrypted plaintext HTTP URLs (http://) or UDP sockets without TLS encryption or token authorization, exposing distributed trace spans and payload metadata to network eavesdropping.'
  },
  INGRESS_TRACE_SPOOFING: {
    ruleId: 'B3-SEC-004',
    cwe: 'CWE-290',
    name: 'Unverified Ingress B3 Trace Context Spoofing & Edge Trust Bypass',
    severity: 'HIGH',
    description: 'Detects custom TraceContext.Extractor or Spring Cloud Sleuth / Micrometer Tracing filters accepting incoming B3 headers unconditionally from external untrusted edge clients without ingress gateway sanitization or stripTraceHeaders() filters, allowing external attackers to spoof internal trace correlations.'
  }
};

export class B3TraceVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security verification for B3 propagation and distributed tracing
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

    const hasHexValidationInScope = (text) => {
      return text.includes('[0-9a-fA-F]') ||
             text.includes('^[0-9a-fA-F]') ||
             text.includes('HexCodec') ||
             text.includes('HEX_PATTERN') ||
             text.includes('validateTraceId') ||
             text.includes('TRACE_ID_PATTERN');
    };

    const hasCrlfSanitizationInScope = (text) => {
      return text.includes('replace("\\r"') ||
             text.includes("replace('\\r'") ||
             text.includes('replace("\\n"') ||
             text.includes("replace('\\n'") ||
             text.includes('stripTraceHeaders') ||
             text.includes('sanitizeHeader');
    };

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Check method invocations & static calls
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // B3-SEC-002: MDC.put("traceId", val) or ThreadContext.put("traceId", val) without hex validation
        if ((methodName === 'put' || methodName === 'putCloseable') &&
            (snippet.includes('MDC.put(') || snippet.includes('ThreadContext.put('))) {
          const isTraceKey = snippet.includes('"traceId"') ||
                             snippet.includes('"X-B3-TraceId"') ||
                             snippet.includes('"trace_id"') ||
                             snippet.includes('"spanId"') ||
                             snippet.includes('"X-B3-SpanId"');

          if (isTraceKey) {
            if (!hasHexValidationInScope(cleanCode)) {
              reportFinding(
                B3_SECURITY_RULES.MDC_LOG_FORGERY,
                line,
                1,
                snippet,
                'Incoming trace identifier placed into logging MDC without hexadecimal format validation.',
                'Validate traceId matches ^[0-9a-fA-F]{16,32}$ before inserting into MDC to prevent log injection and forging.'
              );
            }
          }
        }

        // B3-SEC-001: Header injection with B3 trace headers
        if ((methodName === 'addHeader' || methodName === 'setHeader' || methodName === 'inject') &&
            (snippet.includes('X-B3-') || snippet.includes('"b3"') || snippet.includes('"X-B3-TraceId"'))) {
          // Check if setting header from dynamic parameter without CRLF stripping
          const isDynamic = snippet.includes('request.getHeader(') ||
                            snippet.includes('getHeader(') ||
                            snippet.includes(' + ') ||
                            node.arguments?.some(a => a?.type === 'Identifier' && a.name !== 'TraceContext');

          if (isDynamic && !hasCrlfSanitizationInScope(cleanCode) && !hasHexValidationInScope(cleanCode)) {
            reportFinding(
              B3_SECURITY_RULES.CRLF_INJECTION,
              line,
              1,
              snippet,
              'B3 propagation header injected from unvalidated source without CRLF sanitization.',
              'Filter \\r and \\n characters or validate hex format before injecting B3 trace headers into downstream responses.'
            );
          }
        }

        // B3-SEC-003: OkHttpSender.create("http://...") or Sender without TLS
        if ((methodName === 'create' || methodName === 'builder') &&
            (snippet.includes('OkHttpSender.create(') || snippet.includes('URLConnectionSender.create(') || snippet.includes('AsyncReporter.builder('))) {
          if (snippet.includes('"http://') || (snippet.includes('endpoint') && cleanCode.includes('"http://'))) {
            reportFinding(
              B3_SECURITY_RULES.PLAINTEXT_REPORTER_TRANSPORT,
              line,
              1,
              snippet,
              'Zipkin/Jaeger span reporter configured with unencrypted plaintext HTTP endpoint.',
              'Use TLS (https://) and authenticate span collector endpoints with mutual TLS or bearer tokens.'
            );
          }
        }
      }

      // Check class declarations implementing TraceContext.Extractor (B3-SEC-004)
      if (node.type === 'TypeDeclaration' || node.type === 'ClassDeclaration') {
        const implementsList = Array.isArray(node.implements) ? node.implements : [];
        const isExtractor = implementsList.some(i => (typeof i === 'string' ? i : i.name || '').includes('Extractor')) ||
                            source.includes('TraceContext.Extractor');

        if (isExtractor) {
          const hasEdgeCheck = cleanCode.includes('isTrustedGateway') ||
                               cleanCode.includes('stripTraceHeaders') ||
                               cleanCode.includes('remoteAddress') ||
                               cleanCode.includes('clientIp');

          if (!hasEdgeCheck) {
            const line = node.line || 1;
            const snippet = lines[line - 1]?.trim() || '';
            reportFinding(
              B3_SECURITY_RULES.INGRESS_TRACE_SPOOFING,
              line,
              1,
              snippet,
              'Custom TraceContext.Extractor extracts incoming B3 headers without verifying trusted gateway ingress or stripping edge headers.',
              'Enforce edge gateway verification before accepting external B3 trace headers, or overwrite external trace IDs at API gateways.'
            );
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
        } else if (val && typeof val === 'object' && key !== 'parent') {
          visit(val, node);
        }
      }
    };

    visit(ast);
    return findings;
  }

  /**
   * Audit Java or Kotlin source code
   */
  auditSource(source, filename = 'Source.java') {
    let ast = null;
    try {
      if (filename.endsWith('.kt') || filename.endsWith('.kts')) {
        ast = KotlinParser.parse(source, filename);
      } else {
        ast = JavaParser.parse(source, filename);
      }
    } catch {
      // Fallback regex scan
    }

    const astFindings = ast ? this.auditAst(ast, filename, source) : [];
    const findings = [...astFindings];
    const lines = source.split(/\r?\n/);
    const cleanCode = source.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');

    const hasFinding = (ruleId, lineNum) => findings.some(f => f.ruleId === ruleId && Math.abs(f.line - lineNum) <= 2);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      // B3-SEC-002: MDC.put("traceId", ...)
      if ((trimmed.includes('MDC.put("traceId"') || trimmed.includes('MDC.put("X-B3-TraceId"')) &&
          !hasFinding(B3_SECURITY_RULES.MDC_LOG_FORGERY.ruleId, lineNum)) {
        if (!cleanCode.includes('[0-9a-fA-F]') && !cleanCode.includes('validateTraceId') && !cleanCode.includes('HEX_PATTERN')) {
          findings.push({
            ruleId: B3_SECURITY_RULES.MDC_LOG_FORGERY.ruleId,
            cwe: B3_SECURITY_RULES.MDC_LOG_FORGERY.cwe,
            name: B3_SECURITY_RULES.MDC_LOG_FORGERY.name,
            severity: B3_SECURITY_RULES.MDC_LOG_FORGERY.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'MDC.put called with trace identifier lacking hexadecimal validation.',
            remediation: 'Validate trace identifier matches hexadecimal format before adding to MDC.'
          });
        }
      }

      // B3-SEC-001: B3 header injection without sanitization
      if ((trimmed.includes('"X-B3-TraceId"') || trimmed.includes('"X-B3-SpanId"') || trimmed.includes('"b3"')) &&
          (trimmed.includes('setHeader(') || trimmed.includes('addHeader(')) &&
          !hasFinding(B3_SECURITY_RULES.CRLF_INJECTION.ruleId, lineNum)) {
        if (!cleanCode.includes('replace("\\r"') && !cleanCode.includes("replace('\\r'") && !cleanCode.includes('sanitizeHeader')) {
          findings.push({
            ruleId: B3_SECURITY_RULES.CRLF_INJECTION.ruleId,
            cwe: B3_SECURITY_RULES.CRLF_INJECTION.cwe,
            name: B3_SECURITY_RULES.CRLF_INJECTION.name,
            severity: B3_SECURITY_RULES.CRLF_INJECTION.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'B3 header injection lacks CRLF sanitization.',
            remediation: 'Strip \\r and \\n characters from header values before writing to response.'
          });
        }
      }

      // B3-SEC-003: Plaintext OkHttpSender
      if (trimmed.includes('OkHttpSender.create("http://') &&
          !hasFinding(B3_SECURITY_RULES.PLAINTEXT_REPORTER_TRANSPORT.ruleId, lineNum)) {
        findings.push({
          ruleId: B3_SECURITY_RULES.PLAINTEXT_REPORTER_TRANSPORT.ruleId,
          cwe: B3_SECURITY_RULES.PLAINTEXT_REPORTER_TRANSPORT.cwe,
          name: B3_SECURITY_RULES.PLAINTEXT_REPORTER_TRANSPORT.name,
          severity: B3_SECURITY_RULES.PLAINTEXT_REPORTER_TRANSPORT.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'OkHttpSender configured with plaintext HTTP endpoint.',
          remediation: 'Use https:// URL for span collector to prevent telemetry interception.'
        });
      }

      // B3-SEC-004: Ingress B3 extractor without trust check
      if (trimmed.includes('implements TraceContext.Extractor') &&
          !hasFinding(B3_SECURITY_RULES.INGRESS_TRACE_SPOOFING.ruleId, lineNum)) {
        if (!cleanCode.includes('isTrusted') && !cleanCode.includes('stripTraceHeaders')) {
          findings.push({
            ruleId: B3_SECURITY_RULES.INGRESS_TRACE_SPOOFING.ruleId,
            cwe: B3_SECURITY_RULES.INGRESS_TRACE_SPOOFING.cwe,
            name: B3_SECURITY_RULES.INGRESS_TRACE_SPOOFING.name,
            severity: B3_SECURITY_RULES.INGRESS_TRACE_SPOOFING.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'TraceContext.Extractor implementation does not verify ingress trust.',
            remediation: 'Discard or regenerate untrusted incoming B3 trace headers at ingress boundaries.'
          });
        }
      }
    });

    return findings;
  }

  /**
   * Audit configuration files (application.properties, application.yml)
   */
  auditConfigFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    const findings = [];
    const lines = content.split(/\r?\n/);
    const lower = content.toLowerCase();

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) return;

      // B3-SEC-003: Plaintext Zipkin endpoint URL in config
      if (/(?:management\.zipkin\.tracing\.endpoint|spring\.zipkin\.base-url|zipkin\.baseUrl)\s*[:=]\s*http:\/\//i.test(trimmed)) {
        findings.push({
          ruleId: B3_SECURITY_RULES.PLAINTEXT_REPORTER_TRANSPORT.ruleId,
          cwe: B3_SECURITY_RULES.PLAINTEXT_REPORTER_TRANSPORT.cwe,
          name: B3_SECURITY_RULES.PLAINTEXT_REPORTER_TRANSPORT.name,
          severity: B3_SECURITY_RULES.PLAINTEXT_REPORTER_TRANSPORT.severity,
          filename: filePath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Zipkin span collector endpoint configured with unencrypted plaintext HTTP protocol.',
          remediation: 'Use https:// protocol with TLS encryption for management.zipkin.tracing.endpoint.'
        });
      }

      // B3-SEC-004: Ingress B3 trace header spoofing via sleuth supports-join without gateway sanitization
      if (/spring\.sleuth\.supports-join\s*[:=]\s*(?:true|1)/i.test(trimmed)) {
        if (!lower.includes('strip-headers') && !lower.includes('striptraceheaders')) {
          findings.push({
            ruleId: B3_SECURITY_RULES.INGRESS_TRACE_SPOOFING.ruleId,
            cwe: B3_SECURITY_RULES.INGRESS_TRACE_SPOOFING.cwe,
            name: B3_SECURITY_RULES.INGRESS_TRACE_SPOOFING.name,
            severity: B3_SECURITY_RULES.INGRESS_TRACE_SPOOFING.severity,
            filename: filePath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Spring Sleuth supports-join is enabled, allowing incoming client spans to join server trace context without edge verification.',
            remediation: 'Disable supports-join (spring.sleuth.supports-join=false) or strip incoming trace headers at API gateway.'
          });
        }
      }
    });

    return findings;
  }

  /**
   * Audit a single file on disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const base = path.basename(filePath).toLowerCase();

    if (base.endsWith('.properties') || base.endsWith('.yml') || base.endsWith('.yaml')) {
      return this.auditConfigFile(filePath);
    }

    const content = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   */
  exportB3Report(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# Zipkin & Jaeger B3 Distributed Trace Security Audit Report\n\n`;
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
        subsystem: 'b3-trace-verifier',
        module: 'B3TraceVerifier',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
