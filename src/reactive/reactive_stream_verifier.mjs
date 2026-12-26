// Role: Jakarta REST & MicroProfile Reactive Security Stream Verifier
// Flow: Parse Java/Kotlin AST -> detect unbounded SSE backpressure DoS, cross-thread context bleed, security exception swallowing, and unmetered stream ingestion -> format findings and report
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Project Reactor (Flux/Mono), SmallRye / Mutiny (Multi/Uni), RxJava, and Jakarta REST SSE

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const REACTIVE_SECURITY_RULES = {
  UNBOUNDED_REACTIVE_STREAM_DOS: {
    ruleId: 'REAC-SEC-001',
    cwe: 'CWE-400',
    name: 'Unbounded / Unbackpressured Reactive Stream & Server-Sent Events (SSE) DoS',
    severity: 'HIGH',
    description: 'Detects Server-Sent Events (SSE) or reactive stream endpoints (Flux, Multi, Flowable, SseEventSink) returning unbounded streams without backpressure strategies, buffer limits, or rate limiters.'
  },
  REACTIVE_CONTEXT_PROPAGATION_LEAK: {
    ruleId: 'REAC-SEC-002',
    cwe: 'CWE-488',
    name: 'Reactive Context Propagation & Security Principal Leakage',
    severity: 'HIGH',
    description: 'Detects cross-thread scheduler execution (subscribeOn, publishOn, runOn) in reactive streams without explicit reactive security context propagation, leading to principal loss or cross-tenant context bleed.'
  },
  REACTIVE_ERROR_SWALLOWING: {
    ruleId: 'REAC-SEC-003',
    cwe: 'CWE-391',
    name: 'Reactive Error Swallowing & Silent Security Filter Bypass',
    severity: 'MEDIUM',
    description: 'Detects reactive error recovery operators (onErrorResume, onErrorReturn, onErrorComplete) swallowing security exceptions (AccessDeniedException, AuthenticationException) and continuing the stream or emitting default authorized payloads.'
  },
  UNMETERED_STREAM_INGESTION: {
    ruleId: 'REAC-SEC-004',
    cwe: 'CWE-20',
    name: 'Reactive Tainted Stream Ingestion without In-Flight Rate/Payload Limits',
    severity: 'HIGH',
    description: 'Detects raw reactive stream consumers or request body ingestion (Flux<DataBuffer>, Multi<ByteBuffer>) lacking in-flight resource guards such as takeUntil, timeout, maxBytes, or limitRequest.'
  }
};

const BACKPRESSURE_OPERATORS = new Set([
  'onBackpressureBuffer',
  'onBackpressureDrop',
  'onBackpressureLatest',
  'limitRate',
  'take',
  'takeUntil',
  'sample',
  'buffer',
  'window',
  'throttleFirst',
  'throttleLast',
  'capDemands'
]);

const CONTEXT_PROPAGATION_MARKERS = [
  'contextWrite',
  'contextCapture',
  'ReactiveSecurityContextHolder',
  'SecurityContextHolder.setDeferredContext',
  'propagate',
  'withSecurityContext',
  'ThreadLocalAccessor',
  'ContextRegistry',
  '@WithSecurityContext'
];

const SECURITY_EXCEPTIONS = [
  'AccessDeniedException',
  'AuthenticationException',
  'SecurityException',
  'ForbiddenException',
  'NotAuthorizedException'
];

export class ReactiveStreamVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for reactive streams and Jakarta REST SSE endpoints
   * @param {object} ast AST root node
   * @param {string} filename Source file path
   * @param {string} source Source code content
   * @returns {Array<object>} Detected reactive stream security findings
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

    // Global file context indicators
    const hasContextPropagation = CONTEXT_PROPAGATION_MARKERS.some(marker => source.includes(marker));

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // 1. Inspect MethodDeclaration for SSE endpoints & Unbounded streams (REAC-SEC-001)
      if (node.type === 'MethodDeclaration' || node.type === ASTNodeType.METHOD_DECLARATION) {
        const annos = node.annotations || [];
        const retType = node.returnType || '';
        const params = node.parameters || [];
        const methodName = node.name || '';
        const line = node.line || 1;
        const col = node.col || 1;

        const isSseEndpoint = (
          annos.some(a => {
            const aName = a.name || '';
            const aArgs = JSON.stringify(a.arguments || []);
            return (
              (aName === 'Produces' && (aArgs.includes('SERVER_SENT_EVENTS') || aArgs.includes('text/event-stream'))) ||
              (aName === 'GetMapping' && (aArgs.includes('SERVER_SENT_EVENTS') || aArgs.includes('text/event-stream'))) ||
              (aName === 'RequestMapping' && (aArgs.includes('SERVER_SENT_EVENTS') || aArgs.includes('text/event-stream')))
            );
          }) ||
          params.some(p => (p.type || p.fieldType || '').includes('SseEventSink')) ||
          retType.includes('Flux<ServerSentEvent') ||
          retType.includes('Multi<OutboundSseEvent')
        );

        const isReactiveStreamReturn = (
          retType.startsWith('Flux<') ||
          retType.startsWith('Multi<') ||
          retType.startsWith('Flowable<') ||
          retType.startsWith('Publisher<')
        );

        if (isSseEndpoint || (isReactiveStreamReturn && (annos.some(a => a.name === 'GET' || a.name === 'GetMapping')))) {
          // Check if method body or source contains backpressure controls
          const methodSource = this._extractNodeSource(node, lines);
          const hasBackpressure = Array.from(BACKPRESSURE_OPERATORS).some(op => methodSource.includes(op)) ||
                                  methodSource.includes('Backpressure') ||
                                  methodSource.includes('OverflowStrategy');

          if (!hasBackpressure) {
            reportFinding(
              REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS,
              line,
              col,
              lines[line - 1]?.trim() || `${retType} ${methodName}()`,
              `Server-Sent Events (SSE) or reactive streaming endpoint '${methodName}()' returns unbounded stream '${retType}' without backpressure operators or buffer bounds. Slow clients or network congestion will exhaust JVM heap via unbounded reactive queues.`,
              'Apply reactive backpressure strategies such as .onBackpressureBuffer(1024, BufferOverflowStrategy.DROP_OLDEST), .onBackpressureDrop(), or .limitRate(256).'
            );
          }
        }

        // 4. Ingesting raw reactive tainted streams (REAC-SEC-004)
        const hasTaintedStreamParam = params.some(p => {
          const pType = p.type || p.fieldType || '';
          return (
            pType.includes('Flux<DataBuffer>') ||
            pType.includes('Multi<ByteBuffer>') ||
            pType.includes('Publisher<ByteBuffer>') ||
            pType.includes('Flux<byte[]>') ||
            pType.includes('ByteBufFlux')
          );
        });

        if (hasTaintedStreamParam || (methodSource && (methodSource.includes('bodyToFlux') || methodSource.includes('DataBufferUtils.join')))) {
          const methodSource = this._extractNodeSource(node, lines);
          const hasRateOrPayloadLimit = (
            methodSource.includes('takeUntil') ||
            methodSource.includes('timeout') ||
            methodSource.includes('limitRequest') ||
            methodSource.includes('maxContentLength') ||
            methodSource.includes('MAX_BYTES') ||
            methodSource.includes('maxInMemorySize') ||
            methodSource.includes('take(')
          );

          if (!hasRateOrPayloadLimit) {
            reportFinding(
              REACTIVE_SECURITY_RULES.UNMETERED_STREAM_INGESTION,
              line,
              col,
              lines[line - 1]?.trim() || `${methodName}(...)`,
              `Reactive request ingestion in '${methodName}()' processes raw payload chunks without in-flight rate limits, max payload byte limits, or stream timeouts. Malicious clients can launch Slowloris stream starvation or JVM memory exhaustion.`,
              'Constrain reactive chunk ingestion with .timeout(Duration.ofSeconds(30)), .limitRequest(maxChunks), and explicit byte buffer length thresholds.'
            );
          }
        }
      }

      // 2. Inspect MethodInvocations
      if (node.type === 'MethodInvocation' || node.type === ASTNodeType.METHOD_INVOCATION) {
        const methodName = node.methodName || node.name || '';
        const target = this._extractIdentifier(node.object || node.receiver || node.target);
        const line = node.line || 1;
        const col = node.col || 1;

        // REAC-SEC-002: Cross-thread scheduler execution without security context propagation
        if (methodName === 'subscribeOn' || methodName === 'publishOn' || methodName === 'runOn') {
          if (!hasContextPropagation) {
            const surroundingSource = this._getSurroundingSnippet(lines, line, 4);
            const hasLocalPropagation = CONTEXT_PROPAGATION_MARKERS.some(m => surroundingSource.includes(m));

            if (!hasLocalPropagation) {
              reportFinding(
                REACTIVE_SECURITY_RULES.REACTIVE_CONTEXT_PROPAGATION_LEAK,
                line,
                col,
                lines[line - 1]?.trim() || `${target ? target + '.' : ''}${methodName}(...)`,
                `Reactive cross-thread scheduler dispatch '${methodName}()' without explicit reactive security context propagation. Security principals, authentication tokens, and tenant IDs stored in ThreadLocal will be wiped or cross-pollinated across worker threads.`,
                'Integrate reactive context propagation via .contextWrite(ReactiveSecurityContextHolder.withAuthentication(...)) or ContextRegistry.getInstance().registerThreadLocalAccessor().'
              );
            }
          }
        }

        // REAC-SEC-003: Reactive Error Swallowing of Security Exceptions
        if (
          methodName === 'onErrorResume' ||
          methodName === 'onErrorReturn' ||
          methodName === 'onErrorComplete' ||
          methodName === 'onExceptionResumeNext' ||
          methodName === 'recoverWithItem' ||
          methodName === 'recoverWithUni'
        ) {
          const surroundingSource = this._getSurroundingSnippet(lines, line, 5);
          const explicitlyChecksSecurity = SECURITY_EXCEPTIONS.some(ex => surroundingSource.includes(ex));
          const returnsFallbackOrSwallows = (
            methodName === 'onErrorComplete' ||
            surroundingSource.includes('empty()') ||
            surroundingSource.includes('just(') ||
            surroundingSource.includes('fallback') ||
            surroundingSource.includes('recoverWithItem') ||
            surroundingSource.includes('Mono.empty') ||
            surroundingSource.includes('Flux.empty')
          );

          if (!explicitlyChecksSecurity && returnsFallbackOrSwallows) {
            reportFinding(
              REACTIVE_SECURITY_RULES.REACTIVE_ERROR_SWALLOWING,
              line,
              col,
              lines[line - 1]?.trim() || `${target ? target + '.' : ''}${methodName}(...)`,
              `Reactive error operator '${methodName}()' catches downstream exceptions without filtering out security exceptions (AccessDeniedException, AuthenticationException). This silently swallows authorization failures and grants unauthorized fallback access.`,
              'Verify error type before returning fallbacks: if (e instanceof AccessDeniedException) return Mono.error(e); or use .onErrorResume(AccessDeniedException.class, Mono::error).'
            );
          }
        }
      }

      // Recurse into children
      for (const key of Object.keys(node)) {
        if (key === 'parent' || key === 'lock') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) visit(item, node);
        } else if (val && typeof val === 'object') {
          visit(val, node);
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
   * Multi-file project audit
   */
  auditProject(projectDir, options = {}) {
    const findings = [];
    if (!fs.existsSync(projectDir)) return findings;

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
        const relPath = path.relative(projectDir, fullPath).replace(/\\/g, '/');

        if (entry.isDirectory()) {
          walk(fullPath);
        } else if (entry.isFile() && (entry.name.endsWith('.java') || entry.name.endsWith('.kt') || entry.name.endsWith('.kts'))) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            findings.push(...this.auditSource(content, relPath));
          } catch {}
        }
      }
    };

    walk(projectDir);
    return findings;
  }

  /**
   * Export structured report (.json or .md)
   */
  exportReactiveReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      const mdLines = [
        '# Jakarta REST & MicroProfile Reactive Stream Security Report',
        '',
        `> Generated by java-vulncore ReactiveStreamVerifier at ${new Date().toISOString()}`,
        `> Total Findings: ${findings.length}`,
        '',
        '| Rule ID | Severity | File : Line | Description | Remediation |',
        '| :--- | :--- | :--- | :--- | :--- |'
      ];
      for (const f of findings) {
        mdLines.push(`| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}:${f.line}\` | ${f.message.replace(/\|/g, '\\|')} | ${f.remediation.replace(/\|/g, '\\|')} |`);
      }
      mdLines.push('');
      fs.writeFileSync(outputPath, mdLines.join('\n'), 'utf8');
    } else {
      const jsonContent = {
        subsystem: 'reactive-stream-verifier',
        version: '2.6.0',
        timestamp: new Date().toISOString(),
        totalFindings: findings.length,
        findings
      };
      fs.writeFileSync(outputPath, JSON.stringify(jsonContent, null, 2), 'utf8');
    }
  }

  _extractIdentifier(node) {
    if (!node) return '';
    if (typeof node === 'string') return node;
    if (node.type === 'Identifier') return node.name || '';
    if (node.type === 'MemberSelect' || node.type === 'MemberAccess' || node.type === 'FieldAccess') {
      const expr = node.expression || node.target;
      const target = this._extractIdentifier(expr);
      return target ? `${target}.${node.property || node.name}` : (node.property || node.name || '');
    }
    if (node.type === 'MethodInvocation') {
      const obj = this._extractIdentifier(node.object || node.receiver || node.target);
      const mName = node.methodName || node.name || '';
      return obj ? `${obj}.${mName}` : mName;
    }
    return '';
  }

  _extractNodeSource(node, lines) {
    if (!node) return '';
    const startLine = (node.line || 1) - 1;
    const endLine = Math.min(startLine + 40, lines.length);
    return lines.slice(startLine, endLine).join('\n');
  }

  _getSurroundingSnippet(lines, lineNum, radius = 3) {
    const start = Math.max(0, lineNum - 1 - radius);
    const end = Math.min(lines.length, lineNum + radius);
    return lines.slice(start, end).join('\n');
  }

  _fallbackRegexAudit(source, filename) {
    const findings = [];
    const lines = source.split(/\r?\n/);

    const hasContextProp = CONTEXT_PROPAGATION_MARKERS.some(m => source.includes(m));

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();

      if (trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      // REAC-SEC-001: SSE endpoint without backpressure
      if (
        (trimmed.includes('SERVER_SENT_EVENTS') || trimmed.includes('text/event-stream') || trimmed.includes('SseEventSink')) &&
        (trimmed.includes('@Produces') || trimmed.includes('@GetMapping') || trimmed.includes('@Path'))
      ) {
        const snippet = this._getSurroundingSnippet(lines, lineNum, 10);
        const hasBackpressure = Array.from(BACKPRESSURE_OPERATORS).some(op => snippet.includes(op));
        if (!hasBackpressure) {
          findings.push({
            ruleId: REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS.ruleId,
            cwe: REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS.cwe,
            name: REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS.name,
            severity: REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Server-Sent Events (SSE) reactive stream defined without backpressure operators or buffer bounds.',
            remediation: 'Configure explicit onBackpressureBuffer() or limitRate() operators on the returned stream.'
          });
        }
      }

      // REAC-SEC-002: Cross-thread hop without context
      if ((trimmed.includes('.subscribeOn(') || trimmed.includes('.publishOn(') || trimmed.includes('.runOn(')) && !hasContextProp) {
        findings.push({
          ruleId: REACTIVE_SECURITY_RULES.REACTIVE_CONTEXT_PROPAGATION_LEAK.ruleId,
          cwe: REACTIVE_SECURITY_RULES.REACTIVE_CONTEXT_PROPAGATION_LEAK.cwe,
          name: REACTIVE_SECURITY_RULES.REACTIVE_CONTEXT_PROPAGATION_LEAK.name,
          severity: REACTIVE_SECURITY_RULES.REACTIVE_CONTEXT_PROPAGATION_LEAK.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Reactive thread hopping via subscribeOn / publishOn without reactive security context propagation.',
          remediation: 'Attach reactive security context using .contextWrite() or configure ReactiveSecurityContextHolder.'
        });
      }

      // REAC-SEC-003: Error swallowing
      if (
        (trimmed.includes('.onErrorResume(') || trimmed.includes('.onErrorReturn(') || trimmed.includes('.onErrorComplete(')) &&
        !trimmed.includes('AccessDeniedException') &&
        !trimmed.includes('AuthenticationException')
      ) {
        if (trimmed.includes('empty()') || trimmed.includes('just(') || trimmed.includes('onErrorComplete')) {
          findings.push({
            ruleId: REACTIVE_SECURITY_RULES.REACTIVE_ERROR_SWALLOWING.ruleId,
            cwe: REACTIVE_SECURITY_RULES.REACTIVE_ERROR_SWALLOWING.cwe,
            name: REACTIVE_SECURITY_RULES.REACTIVE_ERROR_SWALLOWING.name,
            severity: REACTIVE_SECURITY_RULES.REACTIVE_ERROR_SWALLOWING.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Reactive error handler swallows exceptions unconditionally, potentially bypassing security authorization filters.',
            remediation: 'Explicitly re-throw AccessDeniedException and AuthenticationException inside onErrorResume.'
          });
        }
      }

      // REAC-SEC-004: Raw stream ingestion
      if (
        (trimmed.includes('Flux<DataBuffer>') || trimmed.includes('Multi<ByteBuffer>') || trimmed.includes('bodyToFlux')) &&
        (trimmed.includes('@RequestBody') || trimmed.includes('consume') || trimmed.includes('processStream'))
      ) {
        const snippet = this._getSurroundingSnippet(lines, lineNum, 10);
        if (!snippet.includes('timeout') && !snippet.includes('takeUntil') && !snippet.includes('limitRequest') && !snippet.includes('maxBytes')) {
          findings.push({
            ruleId: REACTIVE_SECURITY_RULES.UNMETERED_STREAM_INGESTION.ruleId,
            cwe: REACTIVE_SECURITY_RULES.UNMETERED_STREAM_INGESTION.cwe,
            name: REACTIVE_SECURITY_RULES.UNMETERED_STREAM_INGESTION.name,
            severity: REACTIVE_SECURITY_RULES.UNMETERED_STREAM_INGESTION.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Unmetered reactive chunk stream ingestion lacking in-flight timeouts or payload size limits.',
            remediation: 'Constrain reactive stream ingestion with .timeout() and maximum payload byte bounds.'
          });
        }
      }
    });

    return findings;
  }
}
