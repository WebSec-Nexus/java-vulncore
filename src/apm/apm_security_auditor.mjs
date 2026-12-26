// Role: Apache Pinpoint & SkyWalking APM Agent Bytecode Instrumentation & Class Injection Auditor
// Flow: Inspect Java/Kotlin AST and APM configs -> detect dynamic bytecode injection into bootstrap classloaders, unverified agent JAR loading, sensitive span telemetry exfiltration, and unauthenticated collector transport -> generate findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering ByteBuddy, ClassFileTransformer, VirtualMachine.loadAgent, SkyWalking ContextManager, Pinpoint Profiler, and agent configuration files

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const APM_SECURITY_RULES = {
  DYNAMIC_BYTECODE_INJECTION: {
    ruleId: 'APM-SEC-001',
    cwe: 'CWE-94',
    name: 'Unvalidated Dynamic Bytecode Injection into Bootstrap Classloaders',
    severity: 'CRITICAL',
    description: 'Detects unvalidated dynamic bytecode injection into bootstrap or system classloaders via ByteBuddy, ClassFileTransformer, or Instrumentation.appendToBootstrapClassLoaderSearch without class allowlists or cryptographic verification, risking JVM-wide arbitrary code execution.'
  },
  UNVERIFIED_AGENT_ATTACH: {
    ruleId: 'APM-SEC-002',
    cwe: 'CWE-347',
    name: 'Missing Signature Verification on Dynamically Attached Java Agent JARs',
    severity: 'HIGH',
    description: 'Detects dynamic Java agent loading via VirtualMachine.attach() and vm.loadAgent() without verifying digital code signatures or SHA-256 integrity digests of the target agent JAR, allowing arbitrary agent injection into running Java processes.'
  },
  TELEMETRY_DATA_EXFILTRATION: {
    ruleId: 'APM-SEC-003',
    cwe: 'CWE-532',
    name: 'Sensitive HTTP Header and SQL Parameter Exfiltration in Distributed Trace Spans Without Masking',
    severity: 'HIGH',
    description: 'Detects unmasked ingestion of sensitive HTTP authorization headers, session cookies, raw SQL parameters, or secrets into distributed trace span tags via SkyWalking ContextManager, Pinpoint Trace, or Tracer.tag(), risking telemetry data leakage.'
  },
  UNAUTHENTICATED_COLLECTOR: {
    ruleId: 'APM-SEC-004',
    cwe: 'CWE-306',
    name: 'Unauthenticated gRPC/REST Collector Reporting Endpoints',
    severity: 'HIGH',
    description: 'Detects APM agents configured with plaintext gRPC/REST transport (usePlaintext) or missing authentication tokens in skywalking-agent.config or pinpoint.config, exposing distributed trace graphs and metrics to eavesdropping and telemetry spoofing.'
  }
};

// Aliases for direct lookup by ruleId
APM_SECURITY_RULES['APM-SEC-001'] = APM_SECURITY_RULES.DYNAMIC_BYTECODE_INJECTION;
APM_SECURITY_RULES['APM-SEC-002'] = APM_SECURITY_RULES.UNVERIFIED_AGENT_ATTACH;
APM_SECURITY_RULES['APM-SEC-003'] = APM_SECURITY_RULES.TELEMETRY_DATA_EXFILTRATION;
APM_SECURITY_RULES['APM-SEC-004'] = APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR;

/**
 * Strips comments while preserving exact line positions
 */
export function stripCommentsPreserveLines(source) {
  if (!source) return '';
  return source
    .replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '))
    .replace(/(?<![:/])\/\/[^\n]*/g, '');
}

function realpathWithUncreated(targetPath) {
  const abs = path.resolve(targetPath);
  const missing = [];
  let curr = abs;
  while (!fs.existsSync(curr)) {
    const parent = path.dirname(curr);
    if (parent === curr) break;
    missing.unshift(path.basename(curr));
    curr = parent;
  }
  const realBase = fs.existsSync(curr) ? fs.realpathSync(curr) : curr;
  return path.join(realBase, ...missing);
}

/**
 * Validates and resolves an export path, preventing path traversal outside CWD or temp dir
 */
function resolveSafeExportPath(outputPath) {
  if (outputPath === undefined || outputPath === null || outputPath === '') return null;
  if (typeof outputPath !== 'string') {
    throw new Error('Invalid outputPath: must be a non-empty string');
  }
  if (outputPath.includes('\0')) {
    throw new Error('Invalid outputPath: null byte is not allowed');
  }
  if (outputPath.trim() === '') {
    throw new Error('Invalid outputPath: path cannot be empty or whitespace');
  }
  const rawSegments = outputPath.split(/[/\\]+/);
  if (rawSegments.includes('..')) {
    throw new Error('Invalid outputPath: path traversal segments ("..") are not allowed');
  }

  const resolved = realpathWithUncreated(outputPath);
  const allowedRoots = [path.resolve(process.cwd()), path.resolve(os.tmpdir())].map(r => realpathWithUncreated(r));
  const isAllowed = allowedRoots.some(root => {
    const rel = path.relative(root, resolved);
    return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
  });

  if (!isAllowed) {
    throw new Error(`Invalid outputPath: path escapes allowed directories (${outputPath})`);
  }
  return resolved;
}

/**
 * Strips Java explicit generic method type witnesses (e.g., obj.<T>call()) in linear time
 */
function stripJavaGenericWitnesses(code) {
  if (!code || !code.includes('.<')) return code;
  let out = '';
  let i = 0;
  while (i < code.length) {
    if (code[i] === '.' && code[i + 1] === '<') {
      let depth = 1;
      let j = i + 2;
      let valid = true;
      while (j < code.length && depth > 0) {
        const ch = code[j];
        if (ch === '<') depth++;
        else if (ch === '>') depth--;
        else if (!/[A-Za-z0-9_,\s.?&]/.test(ch) || ch === '\n' || ch === '\r') {
          valid = false;
          break;
        }
        j++;
      }
      if (valid && depth === 0) {
        out += '.';
        i = j;
        continue;
      }
    }
    out += code[i];
    i++;
  }
  return out;
}

/**
 * Extracts string literal from AST node
 */
export function extractStringLiteral(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 512) return null;
  if (node.type === 'Literal') {
    if (node.literalType === 'string') return String(node.value ?? '');
    if (!node.literalType && typeof node.value === 'string') return node.value;
    return typeof node.value === 'string' ? node.value : null;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = extractStringLiteral(node.left, depth + 1);
    const right = extractStringLiteral(node.right, depth + 1);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

export class ApmSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit Java or Kotlin source code
   */
  auditSource(code, filename = 'ApmAgent.java') {
    if (!code || typeof code !== 'string') return [];

    const targetFile = typeof filename === 'string' && filename.trim() ? filename : 'ApmAgent.java';
    const lowerName = targetFile.toLowerCase();
    const isExplicitJava = lowerName.endsWith('.java');
    const isKotlin = !isExplicitJava && (
      lowerName.endsWith('.kt') ||
      lowerName.endsWith('.kts') ||
      code.includes('fun ') ||
      code.includes('val ')
    );

    let ast = null;
    try {
      if (isKotlin) {
        ast = KotlinParser.parse(code, targetFile);
      } else {
        const preprocessed = stripJavaGenericWitnesses(code);
        ast = JavaParser.parse(preprocessed, targetFile);
      }
    } catch {
      // AST parse fallback
    }

    const findings = [];
    if (ast) {
      findings.push(...this.auditAst(ast, targetFile, code));
    }

    findings.push(...this.auditRegexPatterns(code, targetFile));

    // Deduplicate findings by ruleId, file, and line
    const seen = new Set();
    const deduped = [];
    for (const f of findings) {
      const normalizedFile = f.file || f.filename || targetFile;
      if (!f.file) f.file = normalizedFile;
      if (!f.filename) f.filename = normalizedFile;
      const key = `${f.ruleId}:${normalizedFile}:${f.line}`;
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(f);
      }
    }
    return deduped;
  }

  /**
   * Walk AST to detect APM vulnerabilities
   */
  auditAst(ast, filename, code) {
    const findings = [];
    if (!ast) return findings;

    const lines = code ? code.split(/\r?\n/) : [];
    const cleanCode = code ? stripCommentsPreserveLines(code) : '';
    const cleanLines = cleanCode ? cleanCode.split(/\r?\n/) : [];
    const getSnippet = (lineNum) => {
      if (lineNum < 1 || lineNum > lines.length) return '';
      return lines[lineNum - 1]?.trim() || '';
    };
    const getCleanSnippet = (lineNum) => {
      if (lineNum < 1 || lineNum > cleanLines.length) return '';
      return cleanLines[lineNum - 1]?.trim() || '';
    };

    const hasBytecodeVerification = (contextCode) => {
      return (
        contextCode.includes('verifyBytecode') ||
        contextCode.includes('checkSignature') ||
        contextCode.includes('JarVerifier') ||
        contextCode.includes('CodeSigner') ||
        contextCode.includes('MessageDigest') ||
        contextCode.includes('SHA-256') ||
        contextCode.includes('ALLOWED_CLASSES') ||
        contextCode.includes('classAllowlist') ||
        contextCode.includes('allowlist') ||
        contextCode.includes('matchesNamed')
      );
    };

    const hasAgentVerification = (contextCode) => {
      return (
        contextCode.includes('verifySignature') ||
        contextCode.includes('getCertificates') ||
        contextCode.includes('CodeSigner') ||
        contextCode.includes('SHA-256') ||
        contextCode.includes('verifyAgent') ||
        contextCode.includes('checkAgentDigest') ||
        contextCode.includes('trustedAgent')
      );
    };

    const hasMaskingOrRedaction = (contextCode) => {
      return (
        contextCode.includes('mask(') ||
        contextCode.includes('redact(') ||
        contextCode.includes('sanitize(') ||
        contextCode.includes('hash(') ||
        contextCode.includes('filter(') ||
        contextCode.includes('maskSensitive') ||
        contextCode.includes('DataMasker')
      );
    };

    const sensitiveTagPattern = /authorization|cookie|set-cookie|x-api-key|bearer|token|password|secret|creditcard|ssn|sql\.params|db\.bind_variables/i;

    const MAX_AST_DEPTH = 512;
    const traverse = (node, parent = null, depth = 0) => {
      if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH) return;

      // Method invocation detection
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression') {
        const methodName = node.methodName || node.name || (node.callee && (node.callee.name || node.callee.property)) || '';
        const line = node.line || (node.loc && node.loc.start && node.loc.start.line) || 1;
        const snippet = getSnippet(line);
        const cleanSnippet = getCleanSnippet(line);

        // APM-SEC-001: Dynamic Bytecode Injection into Bootstrap Classloaders
        if (
          methodName === 'appendToBootstrapClassLoaderSearch' ||
          methodName === 'redefineClasses' ||
          methodName === 'retransformClasses'
        ) {
          const surroundingContext = cleanLines.slice(Math.max(0, line - 10), Math.min(cleanLines.length, line + 10)).join('\n');
          if (!hasBytecodeVerification(surroundingContext)) {
            findings.push({
              ruleId: 'APM-SEC-001',
              cwe: APM_SECURITY_RULES.DYNAMIC_BYTECODE_INJECTION.cwe,
              name: APM_SECURITY_RULES.DYNAMIC_BYTECODE_INJECTION.name,
              severity: APM_SECURITY_RULES.DYNAMIC_BYTECODE_INJECTION.severity,
              file: filename,
              filename,
              line,
              snippet,
              message: `Dynamic bytecode instrumentation via Instrumentation.${methodName}() without bytecode verification or class allowlist check.`,
              remediation: 'Verify cryptographic signatures or SHA-256 digests of injected bytecode and restrict classes using strict allowlists before modifying bootstrap classloader search paths.'
            });
          }
        }

        // ByteBuddy dynamic injection check
        if (methodName === 'installOn' || methodName === 'rebase' || methodName === 'redefine' || methodName === 'subclass') {
          const surroundingContext = cleanLines.slice(Math.max(0, line - 9), Math.min(cleanLines.length, line + 8)).join('\n');
          const hasBootstrapContext =
            surroundingContext.includes('ClassLoadingStrategy.ForBootstrapInjection') ||
            (surroundingContext.includes('appendToBootstrapClassLoaderSearch') &&
              !findings.some(f => f.ruleId === 'APM-SEC-001' && Math.abs(f.line - line) <= 8));
          if (
            (surroundingContext.includes('ByteBuddy') || surroundingContext.includes('AgentBuilder')) &&
            hasBootstrapContext &&
            !hasBytecodeVerification(surroundingContext)
          ) {
            findings.push({
              ruleId: 'APM-SEC-001',
              cwe: APM_SECURITY_RULES.DYNAMIC_BYTECODE_INJECTION.cwe,
              name: APM_SECURITY_RULES.DYNAMIC_BYTECODE_INJECTION.name,
              severity: APM_SECURITY_RULES.DYNAMIC_BYTECODE_INJECTION.severity,
              file: filename,
              filename,
              line,
              snippet,
              message: 'ByteBuddy agent builder injecting unvalidated dynamic classes into bootstrap classloader without allowlist constraints.',
              remediation: 'Configure ElementMatcher allowlists and enforce cryptographic integrity checks before injecting classes via ByteBuddy bootstrap injection.'
            });
          }
        }

        // APM-SEC-002: Missing Signature Verification on Dynamically Attached Java Agent JARs
        if (methodName === 'loadAgent' || methodName === 'loadAgentLibrary' || methodName === 'loadAgentPath') {
          const surroundingContext = cleanLines.slice(Math.max(0, line - 10), Math.min(cleanLines.length, line + 10)).join('\n');
          if (!hasAgentVerification(surroundingContext)) {
            findings.push({
              ruleId: 'APM-SEC-002',
              cwe: APM_SECURITY_RULES.UNVERIFIED_AGENT_ATTACH.cwe,
              name: APM_SECURITY_RULES.UNVERIFIED_AGENT_ATTACH.name,
              severity: APM_SECURITY_RULES.UNVERIFIED_AGENT_ATTACH.severity,
              file: filename,
              filename,
              line,
              snippet,
              message: `Dynamic Java agent loaded via VirtualMachine.${methodName}() without prior digital signature or SHA-256 integrity verification.`,
              remediation: 'Validate CodeSigner certificates or compute and verify SHA-256 hash against a trusted signature store before invoking VirtualMachine.loadAgent().'
            });
          }
        }

        // APM-SEC-003: Sensitive HTTP Header and SQL Parameter Exfiltration in Distributed Trace Spans Without Masking
        if (methodName === 'tag' || methodName === 'setTag' || methodName === 'putTag' || methodName === 'asyncTag') {
          const args = node.arguments || [];
          let tagKey = '';
          if (args.length > 0) {
            const firstArg = args[0];
            tagKey = extractStringLiteral(firstArg) || '';
            if (!tagKey && firstArg.name) {
              tagKey = String(firstArg.name);
            }
          }

          if (sensitiveTagPattern.test(tagKey) || sensitiveTagPattern.test(cleanSnippet)) {
            const surroundingContext = cleanLines.slice(Math.max(0, line - 6), Math.min(cleanLines.length, line + 5)).join('\n');
            if (!hasMaskingOrRedaction(surroundingContext) && !hasMaskingOrRedaction(cleanSnippet)) {
              findings.push({
                ruleId: 'APM-SEC-003',
                cwe: APM_SECURITY_RULES.TELEMETRY_DATA_EXFILTRATION.cwe,
                name: APM_SECURITY_RULES.TELEMETRY_DATA_EXFILTRATION.name,
                severity: APM_SECURITY_RULES.TELEMETRY_DATA_EXFILTRATION.severity,
                file: filename,
                filename,
                line,
                snippet,
                message: `Sensitive credential, header, or SQL parameter tagged in APM trace span (${tagKey || 'sensitive data'}) without masking or redaction.`,
                remediation: 'Apply data masking (e.g., DataMasker.mask() or regex redaction) to authorization headers, cookies, and SQL bind variables before recording trace span tags.'
              });
            }
          }
        }

        // APM-SEC-004: Unauthenticated gRPC/REST Collector Reporting Endpoints in code
        if (methodName === 'usePlaintext') {
          const surroundingContext = cleanLines.slice(Math.max(0, line - 9), Math.min(cleanLines.length, line + 8)).join('\n');
          if (
            surroundingContext.includes('ManagedChannelBuilder') ||
            surroundingContext.includes('collector') ||
            surroundingContext.includes('SkyWalking') ||
            surroundingContext.includes('Pinpoint') ||
            surroundingContext.includes('Agent')
          ) {
            findings.push({
              ruleId: 'APM-SEC-004',
              cwe: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.cwe,
              name: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.name,
              severity: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.severity,
              file: filename,
              filename,
              line,
              snippet,
              message: 'APM collector communication channel configured with usePlaintext() transport lacking TLS encryption.',
              remediation: 'Configure gRPC channel with useTransportSecurity() and provide trusted CA certificates for secure collector communication.'
            });
          }
        }
      }

      // Traverse children
      for (const key of Object.keys(node)) {
        if (key === 'parent') continue;
        const child = node[key];
        if (Array.isArray(child)) {
          for (const item of child) {
            if (item && typeof item === 'object') traverse(item, node, depth + 1);
          }
        } else if (child && typeof child === 'object') {
          traverse(child, node, depth + 1);
        }
      }
    };

    traverse(ast);
    return findings;
  }

  /**
   * Fallback regex-based audit for patterns and config files
   */
  auditRegexPatterns(code, filename) {
    const findings = [];
    const lines = code.split(/\r?\n/);
    const cleanCode = stripCommentsPreserveLines(code);
    const cleanLines = cleanCode.split(/\r?\n/);

    for (let i = 0; i < cleanLines.length; i++) {
      const line = cleanLines[i];
      const origLine = lines[i]?.trim() || '';
      const lineNum = i + 1;

      // APM-SEC-001: Bytecode injection
      if (
        line.includes('appendToBootstrapClassLoaderSearch(') ||
        line.includes('.redefineClasses(') ||
        line.includes('.retransformClasses(')
      ) {
        const surrounding = cleanLines.slice(Math.max(0, i - 10), Math.min(cleanLines.length, i + 10)).join('\n');
        if (
          !surrounding.includes('verifyBytecode') &&
          !surrounding.includes('checkSignature') &&
          !surrounding.includes('JarVerifier') &&
          !surrounding.includes('allowlist')
        ) {
          findings.push({
            ruleId: 'APM-SEC-001',
            cwe: APM_SECURITY_RULES.DYNAMIC_BYTECODE_INJECTION.cwe,
            name: APM_SECURITY_RULES.DYNAMIC_BYTECODE_INJECTION.name,
            severity: APM_SECURITY_RULES.DYNAMIC_BYTECODE_INJECTION.severity,
            file: filename,
            filename,
            line: lineNum,
            snippet: origLine,
            message: 'Dynamic bytecode modification or bootstrap classloader expansion without validation.',
            remediation: 'Ensure all injected bytecode is cryptographically validated and constrained by an approved allowlist.'
          });
        }
      }

      // APM-SEC-002: Dynamic agent attach without verification
      if (
        (line.includes('loadAgent(') || line.includes('loadAgentLibrary(') || line.includes('loadAgentPath(')) &&
        !line.trim().startsWith('//')
      ) {
        const surrounding = cleanLines.slice(Math.max(0, i - 10), Math.min(cleanLines.length, i + 10)).join('\n');
        if (
          !surrounding.includes('verifySignature') &&
          !surrounding.includes('getCertificates') &&
          !surrounding.includes('CodeSigner') &&
          !surrounding.includes('SHA-256') &&
          !surrounding.includes('trustedAgent')
        ) {
          findings.push({
            ruleId: 'APM-SEC-002',
            cwe: APM_SECURITY_RULES.UNVERIFIED_AGENT_ATTACH.cwe,
            name: APM_SECURITY_RULES.UNVERIFIED_AGENT_ATTACH.name,
            severity: APM_SECURITY_RULES.UNVERIFIED_AGENT_ATTACH.severity,
            file: filename,
            filename,
            line: lineNum,
            snippet: origLine,
            message: 'Dynamic Java agent attachment without signature or hash validation.',
            remediation: 'Verify digital signatures using JarFile code signers before attaching Java agents at runtime.'
          });
        }
      }

      // APM-SEC-003: Sensitive span tag regex fallback
      if (
        /(\.tag|\.setTag|\.putTag|\.asyncTag)\s*\(\s*["'](?:authorization|cookie|set-cookie|x-api-key|password|secret|sql\.params)["']/i.test(line)
      ) {
        const surrounding = cleanLines.slice(Math.max(0, i - 4), Math.min(cleanLines.length, i + 4)).join('\n');
        if (!surrounding.includes('mask') && !surrounding.includes('redact') && !surrounding.includes('sanitize')) {
          findings.push({
            ruleId: 'APM-SEC-003',
            cwe: APM_SECURITY_RULES.TELEMETRY_DATA_EXFILTRATION.cwe,
            name: APM_SECURITY_RULES.TELEMETRY_DATA_EXFILTRATION.name,
            severity: APM_SECURITY_RULES.TELEMETRY_DATA_EXFILTRATION.severity,
            file: filename,
            filename,
            line: lineNum,
            snippet: origLine,
            message: 'Telemetry span tagged with sensitive credential or header without masking.',
            remediation: 'Mask or strip sensitive values prior to recording distributed trace tags.'
          });
        }
      }

      // APM-SEC-004: usePlaintext() in gRPC collector channel
      if (line.includes('usePlaintext()') && !line.trim().startsWith('//')) {
        findings.push({
          ruleId: 'APM-SEC-004',
          cwe: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.cwe,
          name: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.name,
          severity: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: origLine,
          message: 'APM collector transport explicitly configured with usePlaintext().',
          remediation: 'Use TLS encryption (useTransportSecurity) for APM collector telemetry ingestion.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit SkyWalking / Pinpoint configuration files
   */
  auditConfigFile(filePath, displayPath = null) {
    if (!fs.existsSync(filePath)) return [];
    let content = '';
    try {
      content = fs.readFileSync(filePath, 'utf8');
    } catch {
      return [];
    }
    const filename = displayPath || path.basename(filePath);
    const findings = [];
    const lines = content.split(/\r?\n/);
    const hasHeaderMaskDirective = lines.some(raw => {
      const t = raw.trim();
      if (!t || t.startsWith('#') || t.startsWith('//')) return false;
      return /(?:header.*(?:mask|redact|filter)|(?:mask|redact|filter).*header|plugin\.http\..*(?:mask|redact))/i.test(t);
    });

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      const lineNum = i + 1;
      if (line.startsWith('#') || line.startsWith('//')) continue;

      // APM-SEC-003: Insecure HTTP header inclusion in config
      if (
        /plugin\.http\.include_http_headers\s*=\s*.*(?:authorization|cookie)/i.test(line) ||
        /profiler\.http\.header\.include\s*=\s*.*(?:authorization|cookie)/i.test(line)
      ) {
        if (!/(?:mask|redact)/i.test(line) && !hasHeaderMaskDirective) {
          findings.push({
            ruleId: 'APM-SEC-003',
            cwe: APM_SECURITY_RULES.TELEMETRY_DATA_EXFILTRATION.cwe,
            name: APM_SECURITY_RULES.TELEMETRY_DATA_EXFILTRATION.name,
            severity: APM_SECURITY_RULES.TELEMETRY_DATA_EXFILTRATION.severity,
            file: filename,
            filename,
            line: lineNum,
            snippet: line,
            message: 'APM agent configuration enables capture of Authorization or Cookie headers without masking filters.',
            remediation: 'Exclude Authorization and Cookie headers or enable regex masking rules in agent.config.'
          });
        }
      }

      // APM-SEC-004: Unauthenticated collector or plaintext in config
      if (
        /collector\.backend_service\s*=\s*http:\/\//i.test(line) ||
        /agent\.force_tls\s*=\s*false/i.test(line) ||
        /profiler\.collector\.transport\s*=\s*tcp\b/i.test(line) ||
        /collector\.ssl\.enabled\s*=\s*false/i.test(line)
      ) {
        findings.push({
          ruleId: 'APM-SEC-004',
          cwe: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.cwe,
          name: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.name,
          severity: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: line,
          message: 'APM collector transport configured with plaintext or disabled TLS encryption.',
          remediation: 'Enable SSL/TLS transport by setting agent.force_tls=true and collector.ssl.enabled=true.'
        });
      }

      // APM-SEC-004: Missing/empty authentication token in agent config
      if (/agent\.authentication\s*=\s*["']?\s*["']?$/i.test(line) || /profiler\.collector\.token\s*=\s*$/i.test(line)) {
        findings.push({
          ruleId: 'APM-SEC-004',
          cwe: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.cwe,
          name: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.name,
          severity: APM_SECURITY_RULES.UNAUTHENTICATED_COLLECTOR.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: line,
          message: 'APM agent authentication token is empty or unconfigured, permitting unauthenticated telemetry ingestion.',
          remediation: 'Set a cryptographically strong authentication token in agent.authentication or profiler.collector.token.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit an individual file from disk
   */
  auditFile(filePath, displayPath = null) {
    if (!filePath || typeof filePath !== 'string' || !fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    const base = path.basename(filePath).toLowerCase();
    const label = displayPath || path.basename(filePath);

    if (ext === '.java' || ext === '.kt' || ext === '.kts') {
      try {
        const code = fs.readFileSync(filePath, 'utf8');
        return this.auditSource(code, label);
      } catch {
        return [];
      }
    }

    if (
      base.includes('agent.config') ||
      base.includes('pinpoint.config') ||
      base.includes('skywalking') ||
      ext === '.config' ||
      ext === '.properties' ||
      ext === '.yml' ||
      ext === '.yaml'
    ) {
      return this.auditConfigFile(filePath, label);
    }

    return [];
  }

  /**
   * Audit directory recursively
   */
  auditDirectory(dirPath) {
    const findings = [];
    if (!dirPath || typeof dirPath !== 'string' || !fs.existsSync(dirPath)) return findings;

    const MAX_WALK_DEPTH = 64;
    const walk = (currentDir, depth = 0) => {
      if (depth > MAX_WALK_DEPTH) return;
      let entries;
      try {
        entries = fs.readdirSync(currentDir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        const full = path.join(currentDir, entry.name);
        if (entry.isDirectory()) {
          if (!entry.name.startsWith('.') && entry.name !== 'node_modules' && entry.name !== 'target' && entry.name !== 'build' && entry.name !== 'dist') {
            walk(full, depth + 1);
          }
        } else if (entry.isFile()) {
          const rel = path.relative(dirPath, full).replace(/\\/g, '/');
          findings.push(...this.auditFile(full, rel));
        }
      }
    };

    walk(dirPath);
    return findings;
  }

  /**
   * Export structured APM security audit report in JSON or Markdown format
   */
  exportApmReport(findings, outputPath, format = 'json') {
    const safeOutputPath = resolveSafeExportPath(outputPath);
    const safeFindings = Array.isArray(findings) ? findings : [];
    const counts = {
      totalFindings: safeFindings.length,
      critical: safeFindings.filter(f => f.severity === 'CRITICAL').length,
      high: safeFindings.filter(f => f.severity === 'HIGH').length,
      medium: safeFindings.filter(f => f.severity === 'MEDIUM').length,
      low: safeFindings.filter(f => f.severity === 'LOW').length
    };

    const report = {
      subsystem: 'apm-security-auditor',
      version: '3.13.0',
      timestamp: new Date().toISOString(),
      ...counts,
      summary: { ...counts },
      findings: safeFindings
    };

    let content = '';
    const fmt = typeof format === 'string' ? format.toLowerCase() : 'json';
    const isMarkdown = fmt === 'markdown' || (safeOutputPath && safeOutputPath.toLowerCase().endsWith('.md'));

    if (!isMarkdown) {
      content = JSON.stringify(report, null, 2);
    } else {
      let md = `# Apache Pinpoint & SkyWalking APM Agent Security Audit Report\n\n`;
      md += `**Generated**: ${report.timestamp}\n`;
      md += `**Subsystem**: \`${report.subsystem}\` (v${report.version})\n\n`;

      md += `## Executive Summary\n\n`;
      md += `- **Total Findings**: ${report.summary.totalFindings}\n`;
      md += `- **Critical**: ${report.summary.critical}\n`;
      md += `- **High**: ${report.summary.high}\n`;
      md += `- **Medium**: ${report.summary.medium}\n`;
      md += `- **Low**: ${report.summary.low}\n\n`;

      md += `## Detailed Findings\n\n`;
      if (safeFindings.length === 0) {
        md += `*No APM agent bytecode injection or telemetry exfiltration security vulnerabilities detected.*\n`;
      } else {
        for (const f of safeFindings) {
          const fileLabel = f.filename || f.file || 'unknown';
          const lang = fileLabel.endsWith('.kt') || fileLabel.endsWith('.kts')
            ? 'kotlin'
            : (fileLabel.endsWith('.yml') || fileLabel.endsWith('.yaml') ? 'yaml' : (fileLabel.endsWith('.config') || fileLabel.endsWith('.properties') ? 'properties' : 'java'));
          md += `### [${f.severity}] ${f.ruleId}: ${f.name}\n\n`;
          md += `- **File**: \`${fileLabel}:${f.line}\`\n`;
          md += `- **CWE**: ${f.cwe}\n`;
          md += `- **Message**: ${f.message}\n`;
          md += `- **Code Snippet**:\n\`\`\`${lang}\n${f.snippet}\n\`\`\`\n`;
          md += `- **Remediation**: ${f.remediation}\n\n`;
        }
      }
      content = md;
    }

    if (safeOutputPath) {
      const dir = path.dirname(safeOutputPath);
      if (dir && !fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(safeOutputPath, content, 'utf8');
    }

    return content;
  }
}

/**
 * Functional audit helper
 */
export function auditApm(targetPath, options = {}) {
  const auditor = new ApmSecurityAuditor(options);
  if (fs.existsSync(targetPath)) {
    const stat = fs.statSync(targetPath);
    if (stat.isDirectory()) {
      return auditor.auditDirectory(targetPath);
    }
    return auditor.auditFile(targetPath);
  }
  return [];
}

/**
 * Functional report exporter helper
 */
export function exportApmReport(findings, outputPath, format = 'json') {
  const auditor = new ApmSecurityAuditor();
  return auditor.exportApmReport(findings, outputPath, format);
}
