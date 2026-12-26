// Role: Multi-Architecture GraalVM Native Image & JNI Memory Safety Verifier
// Flow: Audit GraalVM descriptors (reflect-config.json, jni-config.json) + Java 22+ Panama FFM (foreign memory, downcalls) + JNI boundaries -> synthesize memory findings & reports
// Boundary: Pure JavaScript ESM, zero external dependencies (Node.js node:fs, node:path)

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';

/**
 * Catalog of Native & Foreign Memory Security Rules
 */
export const NATIVE_SECURITY_RULES = {
  GRAALVM_SENSITIVE_REFLECTION: {
    ruleId: 'GRAAL-SEC-001',
    name: 'Sensitive Internal Types Exposed in GraalVM Native Image Descriptors',
    severity: 'HIGH',
    cwe: 'CWE-200',
    owasp: 'A05:2021-Security Misconfiguration',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    description: 'Sensitive JVM internals (sun.misc.Unsafe, ProcessBuilder, Runtime) or credential/secret providers exposed in GraalVM reflect-config.json or jni-config.json with unrestricted reflection capabilities (allDeclaredMethods, allDeclaredConstructors).',
    remediation: 'Restrict GraalVM reflection descriptors to the minimal explicit methods required. Remove sensitive JVM internals and credential stores from reflection exposure.'
  },
  PANAMA_FFM_UNBOUNDED_REINTERPRET: {
    ruleId: 'FFM-SEC-001',
    name: 'Panama FFM Unbounded Memory Segment Reinterpretation & Arbitrary Access',
    severity: 'HIGH',
    cwe: 'CWE-119',
    owasp: 'A04:2021-Insecure Design',
    cvssScore: 8.1,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    description: 'MemorySegment.reinterpret() called with unchecked, negative, or unbounded size (Long.MAX_VALUE), or Linker downcall invoked without validating native memory boundaries. Allows arbitrary off-heap read/write and memory corruption.',
    remediation: 'Enforce strict bounds checking before reinterpreting native memory segments. Ensure downcall parameters are validated against known buffer allocations.'
  },
  PANAMA_FFM_USE_AFTER_FREE: {
    ruleId: 'FFM-SEC-002',
    name: 'Panama FFM Dangling Pointer & Off-Heap Use-After-Free Hazard',
    severity: 'HIGH',
    cwe: 'CWE-416',
    owasp: 'A04:2021-Insecure Design',
    cvssScore: 7.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H',
    description: 'Off-heap MemorySegment created inside a confined Arena escaped or accessed outside of its deterministic lifecycle (e.g. returned from try-with-resources Arena), or raw off-heap pointer arithmetic performed via segment.address() + offset.',
    remediation: 'Keep MemorySegment references strictly scoped within the Arena lifetime (using try-with-resources or Arena.ofAuto()). Never perform raw pointer arithmetic on segment.address().'
  },
  JNI_UNCHECKED_BUFFER_EXPOSURE: {
    ruleId: 'JNI-SEC-001',
    name: 'Unchecked Buffer Boundary & Raw Pointer Exposure in Legacy JNI Bridges',
    severity: 'MEDIUM',
    cwe: 'CWE-120',
    owasp: 'A04:2021-Insecure Design',
    cvssScore: 6.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H',
    description: 'Native JNI method declarations called with arrays or raw byte buffers without verifying length and offset bounds prior to crossing the Java-to-C/C++ native boundary, risking heap/stack buffer overflows in native code.',
    remediation: 'Validate buffer boundaries (offset >= 0 && length >= 0 && offset + length <= buffer.length) before passing byte buffers to native JNI methods.'
  }
};

/**
 * Sensitive class patterns hazardous to expose to reflection
 */
const SENSITIVE_CLASS_PATTERNS = [
  /sun\.misc\.Unsafe/i,
  /jdk\.internal\.misc\.Unsafe/i,
  /java\.lang\.ProcessBuilder/i,
  /java\.lang\.Runtime/i,
  /java\.lang\.invoke\.MethodHandles\$Lookup/i,
  /.*SecretKey.*/i,
  /.*PrivateKey.*/i,
  /.*PasswordCredential.*/i,
  /.*VaultToken.*/i,
  /.*KeyStore.*/i
];

/**
 * Multi-Architecture GraalVM Native Image & JNI Memory Safety Verifier
 */
export class NativeMemoryAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  createFinding(rule, { file, line = 1, col = 1, message, snippet = '', context = {} }) {
    return {
      ruleId: rule.ruleId,
      ruleName: rule.name,
      severity: rule.severity,
      cwe: rule.cwe,
      owasp: rule.owasp,
      cvssScore: rule.cvssScore,
      cvssVector: rule.cvssVector,
      file,
      line,
      col,
      message,
      snippet,
      confidence: 'HIGH',
      remediation: rule.remediation,
      context
    };
  }

  /**
   * Audits GraalVM native image descriptor files (reflect-config.json, jni-config.json, serialization-config.json)
   * @param {string} content - Raw JSON string
   * @param {string} filename - Config file path
   * @returns {Array<Object>} List of security findings
   */
  auditGraalConfig(content, filename = 'reflect-config.json') {
    const findings = [];
    if (!content || typeof content !== 'string') return findings;

    let parsed;
    try {
      parsed = JSON.parse(content);
    } catch {
      return findings;
    }

    const entries = Array.isArray(parsed) ? parsed : [parsed];

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      if (!entry || typeof entry !== 'object') continue;

      const className = entry.name || '';
      const isSensitive = SENSITIVE_CLASS_PATTERNS.some(pat => pat.test(className));

      // Flag sensitive class with permissive reflection flags
      const isPermissive = entry.allDeclaredConstructors === true ||
                           entry.allDeclaredMethods === true ||
                           entry.allDeclaredFields === true ||
                           entry.queryAllDeclaredMethods === true ||
                           entry.allPublicMethods === true;

      if (isSensitive && isPermissive) {
        findings.push(this.createFinding(NATIVE_SECURITY_RULES.GRAALVM_SENSITIVE_REFLECTION, {
          file: filename,
          line: i + 1,
          col: 1,
          message: `Sensitive internal or credential class '${className}' exposed with permissive reflection options (allDeclaredMethods/allDeclaredConstructors) in GraalVM native image configuration.`,
          snippet: `{"name": "${className}", ...}`,
          context: {
            className,
            configEntry: entry
          }
        }));
      }
    }

    return findings;
  }

  /**
   * Audits Java AST for Java 22+ Panama Foreign Function & Memory (FFM) API safety
   * @param {Object} ast - CompilationUnit AST node
   * @param {string} filename - Source file path
   * @param {string} sourceCode - Raw source code string
   */
  auditFfmAst(ast, filename = '<anonymous>', sourceCode = '') {
    const findings = [];
    if (!sourceCode.includes('java.lang.foreign') &&
        !sourceCode.includes('MemorySegment') &&
        !sourceCode.includes('Arena') &&
        !sourceCode.includes('Linker')) {
      return findings;
    }

    const lines = sourceCode.split(/\r?\n/);
    const getSnippet = (lineNum) => {
      if (lineNum > 0 && lineNum <= lines.length) {
        return lines[lineNum - 1].trim();
      }
      return '';
    };

    // 1. Check for MemorySegment.reinterpret with unbounded or unverified sizes
    const reinterpretRegex = /MemorySegment\s+([a-zA-Z0-9_$]+)\s*=\s*([^;]+)\.reinterpret\s*\(\s*([^)]+)\s*\)/g;
    let match;
    while ((match = reinterpretRegex.exec(sourceCode)) !== null) {
      const targetVar = match[1];
      const sourceExpr = match[2];
      const sizeArg = match[3].trim();
      const lineNum = sourceCode.slice(0, match.index).split(/\r?\n/).length;

      // Check if size is Long.MAX_VALUE or arbitrary unvalidated constant/variable
      const isUnbounded = sizeArg === 'Long.MAX_VALUE' ||
                          sizeArg === 'Integer.MAX_VALUE' ||
                          /^[0-9]{8,}/.test(sizeArg) ||
                          !/(Math\.min|size\s*<=|checkBounds|validate)/.test(sourceCode);

      if (isUnbounded) {
        findings.push(this.createFinding(NATIVE_SECURITY_RULES.PANAMA_FFM_UNBOUNDED_REINTERPRET, {
          file: filename,
          line: lineNum,
          col: 1,
          message: `Panama FFM unbounded memory reinterpretation: '${sourceExpr}.reinterpret(${sizeArg})' expands native segment without boundary validation. Allows arbitrary out-of-bounds native memory access.`,
          snippet: getSnippet(lineNum),
          context: { targetVar, sizeArg }
        }));
      }
    }

    // 2. Check for MemorySegment use-after-free: returning segment from try-with-resources Arena
    const arenaTryRegex = /try\s*\(\s*(?:var|Arena)\s+([a-zA-Z0-9_$]+)\s*=\s*Arena\.ofConfined\s*\(\s*\)\s*\)\s*\{([^}]+)\}/g;
    while ((match = arenaTryRegex.exec(sourceCode)) !== null) {
      const arenaVar = match[1];
      const blockBody = match[2];

      // Check if block allocates a segment and returns it
      const allocMatch = new RegExp(`(?:var|MemorySegment)\\s+([a-zA-Z0-9_$]+)\\s*=\\s*${arenaVar}\\.allocate`).exec(blockBody);
      if (allocMatch) {
        const segVar = allocMatch[1];
        if (new RegExp(`return\\s+${segVar}\\b`).test(blockBody)) {
          const lineNum = sourceCode.slice(0, match.index).split(/\r?\n/).length;
          findings.push(this.createFinding(NATIVE_SECURITY_RULES.PANAMA_FFM_USE_AFTER_FREE, {
            file: filename,
            line: lineNum,
            col: 1,
            message: `Panama FFM use-after-free hazard: MemorySegment '${segVar}' allocated from confined Arena '${arenaVar}' is returned outside the try-with-resources lifecycle. Segment will be closed upon scope exit.`,
            snippet: getSnippet(lineNum),
            context: { arenaVar, segVar }
          }));
        }
      }
    }

    // 3. Check for raw off-heap pointer arithmetic via segment.address() + offset
    const addressArithmeticRegex = /\.address\s*\(\s*\)\s*[\+\-]\s*[a-zA-Z0-9_$]+/g;
    while ((match = addressArithmeticRegex.exec(sourceCode)) !== null) {
      const lineNum = sourceCode.slice(0, match.index).split(/\r?\n/).length;
      findings.push(this.createFinding(NATIVE_SECURITY_RULES.PANAMA_FFM_USE_AFTER_FREE, {
        file: filename,
        line: lineNum,
        col: 1,
        message: `Unsafe raw off-heap pointer arithmetic detected: '${match[0]}'. Direct native pointer arithmetic bypasses MemorySegment spatial bounds checks.`,
        snippet: getSnippet(lineNum),
        context: { match: match[0] }
      }));
    }

    return findings;
  }

  /**
   * Audits Java AST for legacy JNI method boundary risks
   */
  auditJniAst(ast, filename = '<anonymous>', sourceCode = '') {
    const findings = [];
    if (!sourceCode.includes('native') && !sourceCode.includes('System.loadLibrary')) {
      return findings;
    }

    const lines = sourceCode.split(/\r?\n/);
    const getSnippet = (lineNum) => {
      if (lineNum > 0 && lineNum <= lines.length) {
        return lines[lineNum - 1].trim();
      }
      return '';
    };

    // 1. Detect native method declarations taking byte buffers/arrays
    const nativeMethodRegex = /(?:public|private|protected)?\s+native\s+[a-zA-Z0-9_<>[\]]+\s+([a-zA-Z0-9_$]+)\s*\(([^)]+)\)\s*;/g;
    let match;
    const nativeMethods = new Map();

    while ((match = nativeMethodRegex.exec(sourceCode)) !== null) {
      const methodName = match[1];
      const params = match[2];
      const lineNum = sourceCode.slice(0, match.index).split(/\r?\n/).length;

      if (params.includes('byte[]') || params.includes('ByteBuffer') || params.includes('int[]')) {
        nativeMethods.set(methodName, { lineNum, params });
      }
    }

    // 2. Check call sites of these native methods for boundary checks
    for (const [methodName, meta] of nativeMethods.entries()) {
      const callSiteRegex = new RegExp(`\\b${methodName}\\s*\\(([^)]+)\\)`, 'g');
      let callMatch;
      while ((callMatch = callSiteRegex.exec(sourceCode)) !== null) {
        const callArgs = callMatch[1];
        const callOffset = callMatch.index;
        const callLine = sourceCode.slice(0, callOffset).split(/\r?\n/).length;

        // Skip the declaration line itself
        if (callLine === meta.lineNum) continue;

        // Inspect surrounding method context for boundary verification
        const surroundingCode = lines.slice(Math.max(0, callLine - 10), callLine).join('\n');
        const hasBoundsCheck = /(?:(?:length|size|count)\s*(?:<=|<|==|>|>=)\s*|(?:offset|index)\s*\+\s*(?:length|size|count)|checkBounds|Objects\.checkFromIndexSize)/i.test(surroundingCode);

        const lowerArgs = callArgs.toLowerCase();
        if (!hasBoundsCheck && (callArgs.includes(',') && (lowerArgs.includes('len') || lowerArgs.includes('length') || lowerArgs.includes('size') || lowerArgs.includes('count')))) {
          findings.push(this.createFinding(NATIVE_SECURITY_RULES.JNI_UNCHECKED_BUFFER_EXPOSURE, {
            file: filename,
            line: callLine,
            col: 1,
            message: `Unchecked buffer boundary in JNI invocation: '${methodName}(${callArgs})' called without preceding length/offset boundary verification before crossing native boundary.`,
            snippet: getSnippet(callLine),
            context: { methodName, callArgs }
          }));
        }
      }
    }

    return findings;
  }

  /**
   * Audits source code across both Panama FFM and JNI safety
   */
  auditSource(sourceCode, filename = '<anonymous>') {
    const findings = [];
    try {
      const ast = JavaParser.parse(sourceCode, filename);
      findings.push(...this.auditFfmAst(ast, filename, sourceCode));
      findings.push(...this.auditJniAst(ast, filename, sourceCode));
    } catch {
      // In case of syntax error, run regex-based AST analyzers directly
      findings.push(...this.auditFfmAst(null, filename, sourceCode));
      findings.push(...this.auditJniAst(null, filename, sourceCode));
    }
    return this.deduplicateFindings(findings);
  }

  /**
   * Audits a file on disk (Java source or GraalVM JSON descriptor)
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    const lower = filePath.toLowerCase();

    if (lower.endsWith('.json') && (lower.includes('reflect') || lower.includes('jni') || lower.includes('serialization'))) {
      return this.auditGraalConfig(content, filePath);
    } else if (lower.endsWith('.java') || lower.endsWith('.kt')) {
      return this.auditSource(content, filePath);
    }
    return [];
  }

  /**
   * Audits an entire project directory for GraalVM descriptors, Panama FFM, and JNI safety
   */
  auditProject(projectDir) {
    const findings = [];
    const walk = (dir) => {
      if (!fs.existsSync(dir)) return;
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        const relPath = path.relative(projectDir, fullPath).replace(/\\/g, '/');

        if (entry.isDirectory()) {
          if (!['node_modules', '.git', 'target', 'build', 'dist', '.idea'].includes(entry.name)) {
            walk(fullPath);
          }
        } else if (entry.isFile()) {
          const lower = entry.name.toLowerCase();
          if (lower.endsWith('.java') || lower.endsWith('.kt') ||
              (lower.endsWith('.json') && (lower.includes('reflect') || lower.includes('jni') || lower.includes('serialization')))) {
            const fileFindings = this.auditFile(fullPath);
            for (const f of fileFindings) {
              f.file = relPath;
              findings.push(f);
            }
          }
        }
      }
    };

    walk(projectDir);
    return this.deduplicateFindings(findings);
  }

  /**
   * Exports audit report to disk
   */
  exportNativeReport(findings, outputPath, format = 'json') {
    const resolvedPath = path.resolve(process.cwd(), outputPath);
    fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });

    if (format === 'json') {
      const report = {
        tool: 'java-vulncore',
        subsystem: 'native-memory-auditor',
        timestamp: new Date().toISOString(),
        findingsCount: findings.length,
        findings
      };
      fs.writeFileSync(resolvedPath, JSON.stringify(report, null, 2), 'utf8');
    } else {
      // Markdown format
      const lines = [
        '# Native Image & JNI Memory Safety Audit Report',
        '',
        `*Generated on: ${new Date().toISOString()}* | *Total Findings: ${findings.length}*`,
        '',
        '| Rule ID | Severity | File | Line | Description |',
        '| :--- | :--- | :--- | :--- | :--- |'
      ];
      for (const f of findings) {
        lines.push(`| \`${f.ruleId}\` | **${f.severity}** | \`${f.file}\` | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      fs.writeFileSync(resolvedPath, lines.join('\n') + '\n', 'utf8');
    }
  }

  deduplicateFindings(findings) {
    const seen = new Set();
    return findings.filter(f => {
      const key = `${f.ruleId}:${f.file}:${f.line}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }
}
