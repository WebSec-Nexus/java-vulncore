// Role: Java Flight Recorder (JFR) Custom Event & Sensitive Telemetry Leak Verifier
// Flow: Inspect Java/Kotlin AST and JFR configuration (.jfc) files -> detect sensitive credential/PII telemetry emissions, unbounded event buffer allocation & high-frequency overhead DoS, unauthenticated FlightRecorderMXBean remote triggers, and insecure JFC disk recording profiles -> generate actionable security findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering jdk.jfr.Event, FlightRecorderMXBean, and .jfc configuration files

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const JFR_SECURITY_RULES = {
  SENSITIVE_TELEMETRY_LEAK: {
    ruleId: 'JFR-SEC-001',
    cwe: 'CWE-532',
    name: 'Sensitive Credential, PII & Secret Telemetry Emission in JFR Custom Events',
    severity: 'CRITICAL',
    description: 'Detects custom JDK Flight Recorder (JFR) Event classes declaring or recording sensitive credential fields (password, secret, apiKey, token, privateKey, credential, pin, ssn, privateKeyBytes) or accepting them in constructors/setters without masking or redaction. JFR events persist unencrypted telemetry into binary recording files on disk, exposing secrets to unauthorized operators and diagnostic log analysis tools.'
  },
  UNBOUNDED_EVENT_BUFFER_DOS: {
    ruleId: 'JFR-SEC-002',
    cwe: 'CWE-400',
    name: 'Unbounded JFR Custom Event Buffer Allocation & High-Frequency Overhead DoS',
    severity: 'HIGH',
    description: 'Detects high-frequency JFR Event classes instantiated or committed inside loops or stream handlers without @Threshold or missing @StackTrace(false), or holding unbounded byte array, List, or Map buffer fields. High-frequency custom JFR events without duration thresholds or callstack suppression trigger severe CPU profiling overhead and rapid JVM flight recorder ring buffer exhaustion.'
  },
  UNAUTHENTICATED_JMX_JFR_TRIGGER: {
    ruleId: 'JFR-SEC-003',
    cwe: 'CWE-306',
    name: 'Unauthenticated JMX Flight Recording Remote Trigger Vulnerability',
    severity: 'HIGH',
    description: 'Detects public web controllers or remote endpoints invoking FlightRecorderMXBean or FlightRecorder methods (newRecording, startRecording, dumpRecording, copyTo) without administrative authorization checks. Remote unauthenticated callers can trigger arbitrary JFR disk dumps, causing disk space exhaustion DoS or diagnostic data exfiltration.'
  },
  INSECURE_JFC_CONFIGURATION: {
    ruleId: 'JFR-SEC-004',
    cwe: 'CWE-200',
    name: 'Insecure JFC Configuration Profile & Unrestricted Dump Storage',
    severity: 'MEDIUM',
    description: 'Detects insecure Java Flight Recorder configuration profiles (.jfc or XML) with disk recording enabled (disk="true") without maximum size (maxsize) or age (maxage) retention bounds, or dump paths configured in world-writable shared directories (/tmp, /var/tmp), or sensitive events enabled without access controls.'
  }
};

const SENSITIVE_KEY_PATTERN = /(?:password|passwd|secret|api[_-]?key|token|bearer|private[_-]?key|credential|pin|ssn|privateKeyBytes|jwt|auth[_-]?token|client[_-]?secret|session[_-]?id|credit[_-]?card|cvv)/i;
const SAFE_MASK_PATTERN = /(?:hash|mask|redact|\*\*\*|obscure|salt|digest|anon|dummy)/i;
const UNBOUNDED_BUFFER_PATTERN = /(?:byte\[\]|ByteArray|List<|Map<|Set<|Collection<|ByteBuffer|byte\s*\[\s*\])/i;
const UNBOUNDED_NAME_PATTERN = /(?:payload|buffer|body|packet|data|rawBytes|chunk|chunks)/i;
const HIGH_FREQ_METHOD_PATTERN = /(?:packet|stream|chunk|handlePacket|onMessage|processStream|dispatch|receiveLoop|readLoop|processNext|poll)/i;
const AUTH_ANNOTATION_PATTERN = /(?:@PreAuthorize|@Secured|@RolesAllowed|@AdminOnly|@RequirePermission)/i;
const AUTH_METHOD_PATTERN = /(?:hasRole|isAdmin|isUserInRole|SecurityContextHolder|SecurityContext|checkPermission|principal|authentication|getPrincipal)/i;
const CONTROLLER_ANNOTATION_PATTERN = /(?:@RestController|@Controller|@RequestMapping|@GetMapping|@PostMapping|@PutMapping|@DeleteMapping|@PatchMapping|@Endpoint|@WebEndpoint)/i;

export class JfrEventAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for JFR Custom Events and JFR JMX triggers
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

    // Helper: extract all types (including inner classes)
    const types = [];
    const collectTypes = (node) => {
      if (!node) return;
      if (node.type === ASTNodeType.TYPE_DECLARATION || node.type === 'TypeDeclaration' || node.type === 'ClassDeclaration') {
        types.push(node);
      }
      if (node.types && Array.isArray(node.types)) {
        for (const t of node.types) collectTypes(t);
      }
      if (node.body?.innerTypes && Array.isArray(node.body.innerTypes)) {
        for (const it of node.body.innerTypes) collectTypes(it);
      }
    };
    collectTypes(ast);

    // Track event classes
    const eventClassNames = new Set();

    for (const typeDecl of types) {
      const className = typeDecl.name || 'Anonymous';
      const superName = typeDecl.superClass || typeDecl.extendsClause || '';
      const annotations = typeDecl.annotations || [];

      const hasJfrAnnotation = annotations.some(a => {
        const rawName = (a.name || a.value || '').replace(/^@/, '');
        return ['Label', 'Category', 'Name', 'Description', 'Threshold', 'StackTrace', 'Period'].includes(rawName) ||
               rawName.startsWith('jdk.jfr.');
      });

      const isEvent = superName === 'Event' || superName === 'jdk.jfr.Event' || superName.endsWith('.Event') ||
                      (hasJfrAnnotation && (className.endsWith('Event') || source.includes('jdk.jfr'))) ||
                      (className.endsWith('Event') && (source.includes('import jdk.jfr.Event') || source.includes('import jdk.jfr.*')));

      if (isEvent) {
        eventClassNames.add(className);

        // Check annotations for Threshold and StackTrace
        const hasThreshold = annotations.some(a => (a.name || a.value || '').replace(/^@/, '') === 'Threshold');
        const hasStackTraceFalse = annotations.some(a => {
          const rawName = (a.name || a.value || '').replace(/^@/, '');
          if (rawName === 'StackTrace') {
            const argsStr = JSON.stringify(a.arguments || '');
            return argsStr.includes('false');
          }
          return false;
        });

        // 1. Audit fields in JFR Event class (JFR-SEC-001 & JFR-SEC-002)
        const fields = typeDecl.body?.fields || [];
        for (const field of fields) {
          const fieldName = field.name || '';
          const fieldType = field.fieldType || field.varType || '';
          const lineNum = field.line || typeDecl.line || 1;
          const fieldSnippet = lines[lineNum - 1]?.trim() || `${fieldType} ${fieldName}`;

          // JFR-SEC-001: Sensitive credential fields
          if (SENSITIVE_KEY_PATTERN.test(fieldName) || fieldType === 'PrivateKey' || fieldType === 'SecretKey') {
            if (!SAFE_MASK_PATTERN.test(fieldName) && !SAFE_MASK_PATTERN.test(fieldSnippet)) {
              reportFinding(
                JFR_SECURITY_RULES.SENSITIVE_TELEMETRY_LEAK,
                lineNum,
                field.col || 1,
                fieldSnippet,
                `Sensitive credential field '${fieldName}' declared in JFR Event '${className}'.`,
                'Remove sensitive credential fields from JFR events, or apply explicit masking/redaction (e.g. SHA-256 hash or ***) before event recording.'
              );
            }
          }

          // JFR-SEC-002: Unbounded buffer fields without @Threshold or @StackTrace(false)
          const isUnboundedBuffer = UNBOUNDED_BUFFER_PATTERN.test(fieldType) || UNBOUNDED_NAME_PATTERN.test(fieldName);
          if (isUnboundedBuffer && (!hasThreshold || !hasStackTraceFalse)) {
            reportFinding(
              JFR_SECURITY_RULES.UNBOUNDED_EVENT_BUFFER_DOS,
              lineNum,
              field.col || 1,
              fieldSnippet,
              `Unbounded buffer/payload field '${fieldName}' (${fieldType || 'unbounded'}) in JFR Event '${className}' without @Threshold or @StackTrace(false).`,
              'Annotate high-frequency JFR events with @StackTrace(false) and specify @Threshold (e.g. @Threshold("20 ms")) to mitigate profiling overhead and buffer DoS.'
            );
          }
        }

        // 2. Audit record components for records extending Event (JFR-SEC-001 & JFR-SEC-002)
        const recordComponents = typeDecl.recordComponents || [];
        for (const comp of recordComponents) {
          const compName = comp.name || '';
          const compType = comp.type || '';
          const lineNum = comp.line || typeDecl.line || 1;
          const compSnippet = lines[lineNum - 1]?.trim() || `${compType} ${compName}`;

          if (SENSITIVE_KEY_PATTERN.test(compName) || compType === 'PrivateKey' || compType === 'SecretKey') {
            if (!SAFE_MASK_PATTERN.test(compName) && !SAFE_MASK_PATTERN.test(compSnippet)) {
              reportFinding(
                JFR_SECURITY_RULES.SENSITIVE_TELEMETRY_LEAK,
                lineNum,
                comp.col || 1,
                compSnippet,
                `Sensitive record component '${compName}' declared in JFR Event record '${className}'.`,
                'Exclude sensitive credentials from JFR event records or redact values before constructing the event.'
              );
            }
          }
        }

        // 3. Audit constructors and setters for sensitive parameters (JFR-SEC-001)
        const methods = typeDecl.body?.methods || [];
        for (const method of methods) {
          const isCtor = method.type === ASTNodeType.CONSTRUCTOR_DECLARATION || method.name === className || method.name === '<init>';
          const isSetter = method.name?.startsWith('set');
          if (isCtor || isSetter) {
            for (const param of (method.parameters || [])) {
              const paramName = param.name || '';
              const paramType = param.type || '';
              const lineNum = param.line || method.line || 1;
              const paramSnippet = lines[lineNum - 1]?.trim() || `${paramType} ${paramName}`;

              if (SENSITIVE_KEY_PATTERN.test(paramName) || paramType === 'PrivateKey' || paramType === 'SecretKey') {
                if (!SAFE_MASK_PATTERN.test(paramName) && !SAFE_MASK_PATTERN.test(paramSnippet)) {
                  reportFinding(
                    JFR_SECURITY_RULES.SENSITIVE_TELEMETRY_LEAK,
                    lineNum,
                    param.col || 1,
                    paramSnippet,
                    `Sensitive parameter '${paramName}' passed into JFR Event '${className}' constructor/setter without redaction.`,
                    'Mask or redact sensitive fields before passing them to JFR Event constructors or setters.'
                  );
                }
              }
            }
          }
        }
      }

      // Check Controller or public endpoint invoking FlightRecorderMXBean (JFR-SEC-003)
      const isController = annotations.some(a => CONTROLLER_ANNOTATION_PATTERN.test(a.name || a.value || '')) ||
                           className.endsWith('Controller') || className.endsWith('Endpoint') || filename.includes('Controller');

      const classHasAuth = annotations.some(a => AUTH_ANNOTATION_PATTERN.test(a.name || a.value || ''));

      for (const method of (typeDecl.body?.methods || [])) {
        const methodAnnotations = method.annotations || [];
        const methodHasAuth = classHasAuth || methodAnnotations.some(a => AUTH_ANNOTATION_PATTERN.test(a.name || a.value || ''));
        const methodSource = lines.slice((method.line || 1) - 1, (method.line || 1) + 40).join('\n');
        const hasCodeAuth = AUTH_METHOD_PATTERN.test(methodSource);

        if (isController && !methodHasAuth && !hasCodeAuth) {
          if (/(?:dumpRecording|startRecording|newRecording|copyTo)\s*\(/i.test(methodSource) ||
              methodSource.includes('FlightRecorderMXBean') ||
              methodSource.includes('getPlatformMXBean(FlightRecorderMXBean.class)')) {
            const matchLine = lines.findIndex((l, i) => i >= (method.line || 1) - 1 && /(?:dumpRecording|startRecording|newRecording|copyTo)/i.test(l));
            const lineNum = matchLine !== -1 ? matchLine + 1 : (method.line || 1);
            reportFinding(
              JFR_SECURITY_RULES.UNAUTHENTICATED_JMX_JFR_TRIGGER,
              lineNum,
              1,
              lines[lineNum - 1]?.trim() || `method ${method.name}`,
              `Unauthenticated invocation of FlightRecorderMXBean operation in controller endpoint '${className}.${method.name}'.`,
              'Enforce administrative authorization (e.g., @PreAuthorize("hasRole(\'ADMIN\')") or @Secured) on endpoints invoking FlightRecorderMXBean recording and dump operations.'
            );
          }
        }
      }
    }

    // 4. AST visitor for loops and method invocations (JFR-SEC-002 & JFR-SEC-003)
    let loopDepth = 0;
    let currentMethodName = '';

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      const isLoop = node.type === ASTNodeType.WHILE_STATEMENT || node.type === ASTNodeType.FOR_STATEMENT ||
                     node.type === 'WhileStatement' || node.type === 'ForStatement' || node.type === 'DoWhileStatement';

      if (isLoop) loopDepth++;

      if (node.type === ASTNodeType.METHOD_DECLARATION || node.type === 'MethodDeclaration') {
        currentMethodName = node.name || '';
      }

      // Check JFR Event creation or commit inside loops or high-frequency methods (JFR-SEC-002)
      if (node.type === ASTNodeType.NEW_CLASS || node.type === 'NewClass' || node.type === 'ConstructorCall') {
        const instantiatedClass = node.name || node.identifier || '';
        const line = node.line || (parent && parent.line) || 1;
        const lineStr = lines[line - 1] || '';

        const isJfrEvent = eventClassNames.has(instantiatedClass) ||
                           instantiatedClass.endsWith('Event') ||
                           lineStr.includes('Event') ||
                           /new\s+\w+Event\s*\(/.test(lineStr);

        const isHighFreq = loopDepth > 0 || HIGH_FREQ_METHOD_PATTERN.test(currentMethodName);

        if (isJfrEvent && isHighFreq) {
          const hasThreshold = source.includes('@Threshold');
          const hasStackTraceFalse = /@StackTrace\s*\(\s*false\s*\)/.test(source);

          if (!hasThreshold || !hasStackTraceFalse) {
            reportFinding(
              JFR_SECURITY_RULES.UNBOUNDED_EVENT_BUFFER_DOS,
              line,
              node.col || 1,
              lineStr.trim(),
              `High-frequency JFR Event '${instantiatedClass || 'Event'}' instantiated in loop or stream processing without @Threshold or @StackTrace(false).`,
              'Annotate high-frequency JFR custom events with @StackTrace(false) and specify @Threshold to prevent severe profiling CPU overhead and ring-buffer exhaustion.'
            );
          }
        }
      }

      // Check method invocations: event.commit() in loops, or FlightRecorderMXBean dumpRecording (JFR-SEC-002, JFR-SEC-003)
      if (node.type === ASTNodeType.METHOD_INVOCATION || node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const lineStr = lines[line - 1] || '';

        // JFR-SEC-003: FlightRecorderMXBean dumpRecording / startRecording / newRecording / copyTo
        if (['dumpRecording', 'startRecording', 'newRecording', 'copyTo'].includes(methodName)) {
          const isJfrBean = lineStr.includes('FlightRecorder') || lineStr.includes('jfr') || lineStr.includes('Bean') || lineStr.includes('recording');
          const hasAuth = AUTH_ANNOTATION_PATTERN.test(source) || AUTH_METHOD_PATTERN.test(source);
          const isPublicOrController = CONTROLLER_ANNOTATION_PATTERN.test(source) || filename.includes('Controller') || source.includes('HttpServlet');

          if (isJfrBean && isPublicOrController && !hasAuth) {
            reportFinding(
              JFR_SECURITY_RULES.UNAUTHENTICATED_JMX_JFR_TRIGGER,
              line,
              node.col || 1,
              lineStr.trim(),
              `Unauthenticated FlightRecorderMXBean '${methodName}' trigger vulnerability in controller or public endpoint.`,
              'Enforce administrative authorization (e.g., @PreAuthorize("hasRole(\'ADMIN\')") or @Secured) on endpoints that trigger FlightRecorderMXBean operations.'
            );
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

      if (isLoop) loopDepth--;
    };

    visit(ast);
    return findings;
  }

  /**
   * Fast source code scanning (Java or Kotlin) with AST + regex fallback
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
   * Heuristic regex fallback for Java and Kotlin JFR routines
   */
  _fallbackRegexAudit(source, filename = 'Source.java') {
    const findings = [];
    const lines = source.split(/\r?\n/);

    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    const isEventClass = /class\s+\w+\s*(?:\([^)]*\))?\s*:\s*(?:jdk\.jfr\.)?Event/i.test(source) ||
                         /class\s+\w+\s+extends\s+(?:jdk\.jfr\.)?Event/i.test(source) ||
                         /@(?:Name|Category|Label|Threshold)\b[\s\S]*?class\s+\w+/i.test(source);

    const hasThreshold = /@Threshold\b/i.test(source);
    const hasStackTraceFalse = /@StackTrace\s*\(\s*false\s*\)/i.test(source);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      // JFR-SEC-001: Sensitive credential fields or parameters in Event class
      if (isEventClass) {
        if (/(?:val|var|private|public|protected)?\s*(?:String|char\[\]|byte\[\]|ByteArray)?\s*(?:password|secret|apiKey|token|credential|pin|ssn|privateKeyBytes|privateKey)\b/i.test(trimmed)) {
          if (!SAFE_MASK_PATTERN.test(trimmed)) {
            findings.push({
              ruleId: JFR_SECURITY_RULES.SENSITIVE_TELEMETRY_LEAK.ruleId,
              cwe: JFR_SECURITY_RULES.SENSITIVE_TELEMETRY_LEAK.cwe,
              name: JFR_SECURITY_RULES.SENSITIVE_TELEMETRY_LEAK.name,
              severity: JFR_SECURITY_RULES.SENSITIVE_TELEMETRY_LEAK.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: `Sensitive telemetry field or parameter emitted in JFR Event class ('${trimmed}').`,
              remediation: 'Exclude credentials from JFR events, or redact/mask values prior to event emission.'
            });
          }
        }

        // JFR-SEC-002: Unbounded buffer field in JFR Event class
        if (/(?:byte\[\]|ByteArray|List<|Map<|Set<|Collection<|ByteBuffer)\s+\w*(?:payload|buffer|body|packet|data)/i.test(trimmed)) {
          if (!hasThreshold || !hasStackTraceFalse) {
            findings.push({
              ruleId: JFR_SECURITY_RULES.UNBOUNDED_EVENT_BUFFER_DOS.ruleId,
              cwe: JFR_SECURITY_RULES.UNBOUNDED_EVENT_BUFFER_DOS.cwe,
              name: JFR_SECURITY_RULES.UNBOUNDED_EVENT_BUFFER_DOS.name,
              severity: JFR_SECURITY_RULES.UNBOUNDED_EVENT_BUFFER_DOS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: `Unbounded buffer/payload field in JFR Event class ('${trimmed}') without @Threshold or @StackTrace(false).`,
              remediation: 'Annotate event with @StackTrace(false) and specify @Threshold or bound buffer size.'
            });
          }
        }
      }

      // JFR-SEC-002: High-frequency loop instantiating JFR event
      if (/(?:for|while)\s*\([^)]*\)\s*\{/i.test(trimmed) || /event\.commit\(\)/i.test(trimmed)) {
        if ((source.includes('Event') || source.includes('commit()')) && (!hasThreshold || !hasStackTraceFalse)) {
          if (/for\s*\([^)]*\)\s*\{/i.test(trimmed) || /while\s*\([^)]*\)\s*\{/i.test(trimmed)) {
            findings.push({
              ruleId: JFR_SECURITY_RULES.UNBOUNDED_EVENT_BUFFER_DOS.ruleId,
              cwe: JFR_SECURITY_RULES.UNBOUNDED_EVENT_BUFFER_DOS.cwe,
              name: JFR_SECURITY_RULES.UNBOUNDED_EVENT_BUFFER_DOS.name,
              severity: JFR_SECURITY_RULES.UNBOUNDED_EVENT_BUFFER_DOS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: `High-frequency loop executing custom JFR event recordings without @Threshold or @StackTrace(false).`,
              remediation: 'Annotate high-frequency custom events with @StackTrace(false) and specify duration @Threshold.'
            });
          }
        }
      }

      // JFR-SEC-003: Unauthenticated FlightRecorderMXBean dumpRecording in controller
      if (/(?:dumpRecording|startRecording|newRecording|copyTo)\s*\(/i.test(trimmed)) {
        const isController = CONTROLLER_ANNOTATION_PATTERN.test(source) || filename.includes('Controller');
        const hasAuth = AUTH_ANNOTATION_PATTERN.test(source) || AUTH_METHOD_PATTERN.test(source);
        if (isController && !hasAuth) {
          findings.push({
            ruleId: JFR_SECURITY_RULES.UNAUTHENTICATED_JMX_JFR_TRIGGER.ruleId,
            cwe: JFR_SECURITY_RULES.UNAUTHENTICATED_JMX_JFR_TRIGGER.cwe,
            name: JFR_SECURITY_RULES.UNAUTHENTICATED_JMX_JFR_TRIGGER.name,
            severity: JFR_SECURITY_RULES.UNAUTHENTICATED_JMX_JFR_TRIGGER.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Unauthenticated FlightRecorderMXBean operation ('${trimmed}') in public controller/endpoint.`,
            remediation: 'Enforce administrative authorization (e.g. @PreAuthorize("hasRole(\'ADMIN\')")) on JFR recording operations.'
          });
        }
      }
    });

    return findings;
  }

  /**
   * Audit JFR configuration profiles (.jfc or XML or properties)
   */
  auditJfcConfig(content, filename = 'profile.jfc') {
    const findings = [];
    if (!content || typeof content !== 'string') return findings;

    const lines = content.split(/\r?\n/);

    // Check disk=true setting
    const hasDiskTrue = /disk\s*=\s*["']?true["']?/i.test(content) ||
                        /<setting\s+name=["']disk["'][^>]*>\s*true\s*<\/setting>/i.test(content);

    // Check retention limits (maxsize and maxage)
    const hasMaxSize = /maxsize\s*=\s*["']?\d+[a-zA-Z]*["']?/i.test(content) ||
                       /<setting\s+name=["']maxsize["'][^>]*>\s*\d+/i.test(content) ||
                       /jfr\.maxsize\s*[:=]\s*\d+/i.test(content);

    const hasMaxAge = /maxage\s*=\s*["']?\d+[a-zA-Z]*["']?/i.test(content) ||
                      /<setting\s+name=["']maxage["'][^>]*>\s*\d+/i.test(content) ||
                      /jfr\.maxage\s*[:=]\s*\d+/i.test(content);

    if (hasDiskTrue && (!hasMaxSize || !hasMaxAge)) {
      let diskLine = 1;
      lines.forEach((l, idx) => {
        if (/disk\s*=\s*["']?true["']?/i.test(l) || /<setting\s+name=["']disk["']/i.test(l)) {
          diskLine = idx + 1;
        }
      });

      findings.push({
        ruleId: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.ruleId,
        cwe: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.cwe,
        name: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.name,
        severity: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.severity,
        filename,
        line: diskLine,
        col: 1,
        snippet: lines[diskLine - 1]?.trim() || 'disk="true"',
        message: 'JFR configuration profile enables continuous recording to disk (disk="true") without retention limits (missing maxsize and/or maxage), risking disk space exhaustion DoS.',
        remediation: 'Specify both maxsize (e.g. maxsize="250MB") and maxage (e.g. maxage="7d") to bound disk recording space and retention.'
      });
    }

    // Check dump path or repository path in shared temporary folders (/tmp, /var/tmp, C:\Temp)
    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('<!--')) return;

      const tmpMatch = trimmed.match(/(?:dumppath|filename|repository|dumpDirectory|path)\s*[:=]\s*["']?((?:\/tmp|\/var\/tmp|C:[\\\/]Temp|C:[\\\/]Windows[\\\/]Temp)[^"'\s>]*)/i) ||
                       trimmed.match(/<setting\s+name=["'](?:dumppath|filename|repository)["'][^>]*>\s*((?:\/tmp|\/var\/tmp|C:[\\\/]Temp)[^<]*)\s*<\/setting>/i);

      if (tmpMatch) {
        findings.push({
          ruleId: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.ruleId,
          cwe: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.cwe,
          name: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.name,
          severity: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `JFR dump or storage path configured in shared world-writable temporary directory ('${tmpMatch[1]}').`,
          remediation: 'Store JFR flight recordings in a private dedicated directory with restricted filesystem permissions (0600 or 0700).'
        });
      }

      // Check sensitive security events enabled without access controls
      if (/<event\s+name=["'](?:jdk\.SecurityPropertyModification|.*Credential.*|.*Password.*)["'][^>]*>/i.test(trimmed) && /enabled=["']true["']/i.test(trimmed)) {
        findings.push({
          ruleId: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.ruleId,
          cwe: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.cwe,
          name: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.name,
          severity: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `Sensitive security telemetry event enabled in JFR profile without access restrictions ('${trimmed}').`,
          remediation: 'Disable sensitive security event recording or protect the resulting flight recordings with administrative access controls.'
        });
      }
    });

    return findings;
  }

  /**
   * Audit a single file on disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    const ext = path.extname(filePath).toLowerCase();

    if (ext === '.jfc' || ext === '.xml') {
      return this.auditJfcConfig(content, filePath);
    }
    if (ext === '.properties' || ext === '.conf') {
      if (content.includes('jfr.') || content.includes('flightrecorder') || content.includes('disk=')) {
        return this.auditJfcConfig(content, filePath);
      }
    }
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   */
  exportJfrReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# Java Flight Recorder (JFR) Security Audit Report\n\n`;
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
        subsystem: 'jfr-event-auditor',
        module: 'JfrEventAuditor',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
