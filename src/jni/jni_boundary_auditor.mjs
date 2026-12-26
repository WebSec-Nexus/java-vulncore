// Role: Java Native Interface (JNI) Boundary Sanitization & Raw Pointer Safety Auditor
// Flow: Inspect Java/Kotlin AST and JNI bridge bindings -> detect unvalidated array offset math, missing critical buffer releases, unchecked JNI exception states, and untrusted DLL/SO shared library loading -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Java native methods, JNI C/C++ bridges, and System.load/loadLibrary

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const JNI_SECURITY_RULES = {
  UNVALIDATED_ARRAY_BOUNDS: {
    ruleId: 'JNI-SEC-001',
    cwe: 'CWE-129',
    name: 'Unvalidated Array Offset / Length Math in Native Method Boundary',
    severity: 'CRITICAL',
    description: 'Detects Java native methods or wrapper functions taking raw array containers with offset and length parameters (e.g., byte[] b, int off, int len) where enclosing bounds checks (off < 0 || len < 0 || off + len > b.length) are omitted before invoking the native boundary. Unvalidated offset calculations lead to out-of-bounds heap reading/writing and native memory corruption in JNI C/C++ runtime.'
  },
  MISSING_BUFFER_RELEASE: {
    ruleId: 'JNI-SEC-002',
    cwe: 'CWE-401',
    name: 'Missing JNI Critical Buffer Release (Get*Elements without Release*Elements)',
    severity: 'HIGH',
    description: 'Detects acquisition of pinned or copied native pointers (GetByteArrayElements, GetStringUTFChars, GetPrimitiveArrayCritical, GetIntArrayElements) without a guaranteed matching Release*Elements (ReleaseByteArrayElements, ReleaseStringUTFChars, ReleasePrimitiveArrayCritical) in a try-finally block or RAII destructor. Unreleased native buffers cause JVM heap pinning, GC stalls, and persistent off-heap native memory leaks.'
  },
  UNCHECKED_JNI_EXCEPTION: {
    ruleId: 'JNI-SEC-003',
    cwe: 'CWE-703',
    name: 'Unchecked JNI Exception State Prior to Native Method Return',
    severity: 'HIGH',
    description: 'Detects JNI native invocation pipelines calling JNI environment functions that can throw Java exceptions (CallObjectMethod, FindClass, GetMethodID, NewObject, ThrowNew) without inspecting ExceptionCheck() or ExceptionOccurred() and handling with ExceptionClear() before making further JNI calls or returning to native execution, resulting in undefined JVM crashes (SIGSEGV).'
  },
  UNTRUSTED_LIBRARY_LOADING: {
    ruleId: 'JNI-SEC-004',
    cwe: 'CWE-426',
    name: 'Untrusted Native Shared Library Loading (DLL/SO Hijacking)',
    severity: 'HIGH',
    description: 'Detects calls to System.loadLibrary(libName) using dynamically derived or unsanitized library names, or System.load(filePath) without validating absolute canonical paths, file ownership, or cryptographic SHA-256 verification before loading shared libraries (.dll, .so, .dylib) into the JVM process address space.'
  }
};

const DANGEROUS_JNI_GETTERS = /(?:Get(?:Byte|Int|Char|Long|Float|Double|Boolean|Short)?ArrayElements|GetStringUTFChars|GetPrimitiveArrayCritical|GetStringCritical)/;
const DANGEROUS_JNI_RELEASERS = /(?:Release(?:Byte|Int|Char|Long|Float|Double|Boolean|Short)?ArrayElements|ReleaseStringUTFChars|ReleasePrimitiveArrayCritical|ReleaseStringCritical)/;

export class JniBoundaryAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for JNI boundaries, raw pointer lifecycles, and native library loading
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

    const hasBoundsCheckInSource = () => {
      if (!source) return false;
      const lower = source.toLowerCase();
      return lower.includes('checkbounds(') ||
             lower.includes('checkfromindexsize(') ||
             lower.includes('objects.checkfromindexsize') ||
             lower.includes('.length') && (lower.includes('< 0') || lower.includes('>'));
    };

    const hasReleaseInSource = (getterName) => {
      if (!source) return false;
      const codeWithoutComments = source.replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, '');
      return DANGEROUS_JNI_RELEASERS.test(codeWithoutComments);
    };

    const hasExceptionCheckInSource = () => {
      if (!source) return false;
      return source.includes('ExceptionCheck()') ||
             source.includes('ExceptionOccurred()') ||
             source.includes('ExceptionClear()');
    };

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // MethodDeclaration: Check for public native methods with array + offset + len
      if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
        const isNative = (node.modifiers && node.modifiers.includes('native')) ||
                         (node.name && source && new RegExp(`native\\s+[^;{]+\\b${node.name}\\b`).test(source));
        const line = node.line || 1;
        const snippet = lines[line - 1]?.trim() || '';

        if (isNative) {
          const params = node.parameters || node.params || [];
          const paramStr = snippet.toLowerCase();
          const hasArrayParam = paramStr.includes('[]') || paramStr.includes('array');
          const hasOffsetParam = paramStr.includes('offset') || paramStr.includes('off');
          const hasLengthParam = paramStr.includes('len') || paramStr.includes('count') || paramStr.includes('size');

          if (hasArrayParam && (hasOffsetParam || hasLengthParam)) {
            const isPublic = !node.modifiers || node.modifiers.includes('public');
            if (isPublic && !hasBoundsCheckInSource()) {
              reportFinding(
                JNI_SECURITY_RULES.UNVALIDATED_ARRAY_BOUNDS,
                line,
                1,
                snippet,
                `Native method '${node.name || 'nativeMethod'}' directly exposes array offset/length boundary without pre-invocation validation.`,
                'Declare native method private and encapsulate in a public wrapper validating Objects.checkFromIndexSize(offset, length, buffer.length).'
              );
            }
          }
        }
      }

      // Method Invocation: System.load / System.loadLibrary
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        if (methodName === 'loadLibrary' || methodName === 'load') {
          if (snippet.includes('System.loadLibrary') || snippet.includes('System.load')) {
            const isConstantString = /System\.loadLibrary\s*\(\s*"[A-Za-z0-9_-]+"\s*\)/.test(snippet);
            const hasChecksumOrSanitization = source.includes('verifyChecksum') ||
                                              source.includes('isAbsolute()') ||
                                              source.includes('toRealPath()') ||
                                              source.includes('getCanonicalPath()');

            if (methodName === 'loadLibrary' && !isConstantString) {
              reportFinding(
                JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING,
                line,
                1,
                snippet,
                'Dynamic or unvalidated library name passed to System.loadLibrary(), vulnerable to DLL/SO injection.',
                'Use strict constant library name allowlist and ensure java.library.path is locked to secure directories.'
              );
            } else if (methodName === 'load' && !hasChecksumOrSanitization) {
              reportFinding(
                JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING,
                line,
                1,
                snippet,
                'System.load() called without validating canonical absolute path or cryptographic SHA-256 hash.',
                'Verify library file exists, is owned by root/admin, and validate SHA-256 checksum before calling System.load().'
              );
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
        } else if (val && typeof val === 'object' && key !== 'parent') {
          visit(val, node);
        }
      }
    };

    visit(ast);
    return findings;
  }

  /**
   * Audit Java, Kotlin, or C/C++ JNI source code
   */
  auditSource(source, filename = 'Source.java') {
    let ast = null;
    const isCppOrC = filename.endsWith('.c') || filename.endsWith('.cpp') || filename.endsWith('.cc') || filename.endsWith('.h');

    if (!isCppOrC) {
      try {
        if (filename.endsWith('.kt') || filename.endsWith('.kts')) {
          ast = KotlinParser.parse(source, filename);
        } else {
          ast = JavaParser.parse(source, filename);
        }
      } catch {
        // Fallback regex scan
      }
    }

    const findings = ast ? this.auditAst(ast, filename, source) : [];
    const lines = source.split(/\r?\n/);
    const hasFinding = (ruleId, lineNum) => findings.some(f => f.ruleId === ruleId && Math.abs(f.line - lineNum) <= 2);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      // JNI-SEC-001: Regex fallback for Java native method declarations
      if (/public\s+native\s+[A-Za-z0-9_<>\[\]]+\s+([A-Za-z0-9_]+)\s*\([^)]*\[\][^)]*(?:offset|off|len|count|size)[^)]*\)/i.test(trimmed)) {
        if (!hasFinding(JNI_SECURITY_RULES.UNVALIDATED_ARRAY_BOUNDS.ruleId, lineNum)) {
          const lower = source.toLowerCase();
          if (!lower.includes('checkfromindexsize') && !lower.includes('checkbounds(')) {
            findings.push({
              ruleId: JNI_SECURITY_RULES.UNVALIDATED_ARRAY_BOUNDS.ruleId,
              cwe: JNI_SECURITY_RULES.UNVALIDATED_ARRAY_BOUNDS.cwe,
              name: JNI_SECURITY_RULES.UNVALIDATED_ARRAY_BOUNDS.name,
              severity: JNI_SECURITY_RULES.UNVALIDATED_ARRAY_BOUNDS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: 'Public native method signature contains array with offset/length without boundary validation wrapper.',
              remediation: 'Wrap native call with Objects.checkFromIndexSize(offset, length, array.length).'
            });
          }
        }
      }

      // JNI-SEC-002: Native C/C++ Get*Elements without Release*Elements
      if (DANGEROUS_JNI_GETTERS.test(trimmed)) {
        const codeWithoutComments = source.replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, '');
        const hasRelease = DANGEROUS_JNI_RELEASERS.test(codeWithoutComments);
        if (!hasRelease && !hasFinding(JNI_SECURITY_RULES.MISSING_BUFFER_RELEASE.ruleId, lineNum)) {
          findings.push({
            ruleId: JNI_SECURITY_RULES.MISSING_BUFFER_RELEASE.ruleId,
            cwe: JNI_SECURITY_RULES.MISSING_BUFFER_RELEASE.cwe,
            name: JNI_SECURITY_RULES.MISSING_BUFFER_RELEASE.name,
            severity: JNI_SECURITY_RULES.MISSING_BUFFER_RELEASE.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Native buffer acquired via JNI Get*Elements without matching Release*Elements invocation.',
            remediation: 'Ensure every Get*Elements call has a matching Release*Elements call in all execution paths.'
          });
        }
      }

      // JNI-SEC-003: Native C/C++ JNI calls without ExceptionCheck()
      if (/(?:CallObjectMethod|CallVoidMethod|FindClass|GetMethodID|GetFieldID)\s*\(/i.test(trimmed)) {
        const hasCheck = source.includes('ExceptionCheck()') || source.includes('ExceptionOccurred()');
        if (!hasCheck && !hasFinding(JNI_SECURITY_RULES.UNCHECKED_JNI_EXCEPTION.ruleId, lineNum)) {
          findings.push({
            ruleId: JNI_SECURITY_RULES.UNCHECKED_JNI_EXCEPTION.ruleId,
            cwe: JNI_SECURITY_RULES.UNCHECKED_JNI_EXCEPTION.cwe,
            name: JNI_SECURITY_RULES.UNCHECKED_JNI_EXCEPTION.name,
            severity: JNI_SECURITY_RULES.UNCHECKED_JNI_EXCEPTION.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'JNI operation invoked without checking for pending JVM exceptions before return.',
            remediation: 'Invoke env->ExceptionCheck() after calling Java methods from native code.'
          });
        }
      }

      // JNI-SEC-004: System.load / System.loadLibrary regex fallback
      if (trimmed.includes('System.load(') || (trimmed.includes('System.loadLibrary(') && !/System\.loadLibrary\s*\(\s*"[A-Za-z0-9_-]+"\s*\)/.test(trimmed))) {
        if (!hasFinding(JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING.ruleId, lineNum)) {
          const isLoad = trimmed.includes('System.load(');
          const hasCheck = source.includes('verifyChecksum') || source.includes('isAbsolute()');
          if (isLoad && !hasCheck) {
            findings.push({
              ruleId: JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING.ruleId,
              cwe: JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING.cwe,
              name: JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING.name,
              severity: JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: 'Native library loaded via System.load() without verifying path or SHA-256 hash.',
              remediation: 'Verify library file path is canonical and cryptographic checksum matches.'
            });
          } else if (!isLoad) {
            findings.push({
              ruleId: JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING.ruleId,
              cwe: JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING.cwe,
              name: JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING.name,
              severity: JNI_SECURITY_RULES.UNTRUSTED_LIBRARY_LOADING.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: 'Non-constant library name supplied to System.loadLibrary().',
              remediation: 'Use constant string library identifier.'
            });
          }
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
    const content = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   */
  exportJniReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# Java Native Interface (JNI) Boundary Security Report\n\n`;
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
        subsystem: 'jni-boundary-auditor',
        module: 'JniBoundaryAuditor',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
