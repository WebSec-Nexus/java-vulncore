// Role: JVM Memory Lifecycle & Secret Zeroization Security Verifier
// Flow: Inspect Java/Kotlin AST and source code -> detect immutable String secrets, missing Arrays.fill() zeroization in finally blocks, static secret array persistence, and unsafe stringification/logging -> generate actionable security findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering char[], byte[], ByteBuffer, Panama MemorySegment, and Kotlin CharArray/ByteArray

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const ZERO_SECURITY_RULES = {
  IMMUTABLE_STRING_SECRET: {
    ruleId: 'ZERO-SEC-001',
    cwe: 'CWE-244',
    name: 'Immutable String Usage for Cryptographic Keys & Sensitive Credentials',
    severity: 'HIGH',
    description: 'Detects usage of java.lang.String for sensitive credentials, cryptographic keys, passphrases, or master tokens. String objects are immutable and stored in the JVM heap or String intern pool until garbage collection, leaving sensitive plaintext exposed to JVM heap inspection, core dumps, and native memory scavenging attacks. Use mutable char[] or byte[] arrays or Panama MemorySegment, and explicitly wipe memory immediately after use.'
  },
  MISSING_SECRET_ZEROIZATION: {
    ruleId: 'ZERO-SEC-002',
    cwe: 'CWE-14',
    name: 'Missing Explicit Secret Zeroization in Finally Block or Lifecycle Cleanup',
    severity: 'HIGH',
    description: 'Detects mutable secret containers (char[] passwords, byte[] keys, or native memory segments) that are processed without explicit zeroization (e.g. Arrays.fill(secret, (char) 0) or Arrays.fill(secret, (byte) 0) or Kotlin .fill(\'0\')) in an enclosing finally block or close() method. Without immediate wiping, sensitive secrets linger in JVM heap or native memory until overwritten.'
  },
  PERSISTENT_SECRET_ARRAY: {
    ruleId: 'ZERO-SEC-003',
    cwe: 'CWE-244',
    name: 'Static or Long-Lived Singleton Persistence of Sensitive Secret Arrays',
    severity: 'MEDIUM',
    description: 'Detects mutable secret arrays (char[], byte[]) stored in static fields or singleton class variables. Storing sensitive credentials in static lifetime structures prolongs secret lifespan indefinitely in the JVM tenured generation, creating persistent exposure to heap dumps and native heap scavenging.'
  },
  SECRET_STRINGIFICATION_LEAK: {
    ruleId: 'ZERO-SEC-004',
    cwe: 'CWE-316',
    name: 'Stringification or Unsafe Logging of Zeroizable Secret Arrays',
    severity: 'MEDIUM',
    description: 'Detects converting mutable secret arrays (char[], byte[]) into immutable Strings via new String(), String.valueOf(), Arrays.toString(), or passing them to logging frameworks (e.g., log.info(), System.out.println()). This defeats secret zeroization guarantees by creating untracked, immutable string copies on the JVM heap.'
  }
};

const SENSITIVE_STRING_NAME_REGEX = /(?:password|passwd|passphrase|secretKey|privateKey|apiKey|masterToken|pin|credential)/i;
const SENSITIVE_ARRAY_NAME_REGEX = /(?:password|passwd|passphrase|secretKey|privateKey|apiKey|masterToken|pin|credential|secret|pwd|key)/i;
const NON_SENSITIVE_SUFFIX_REGEX = /(?:id|label|name|hint|regex|pattern|url|path|header|param|field|type|placeholder|length|validator|format|keyname|algorithm|provider|file|property|message|prefix|suffix|count|size|index)$/i;

function isSensitiveStringName(name) {
  if (!name || typeof name !== 'string') return false;
  if (NON_SENSITIVE_SUFFIX_REGEX.test(name)) return false;
  return SENSITIVE_STRING_NAME_REGEX.test(name);
}

function isSensitiveArrayName(name) {
  if (!name || typeof name !== 'string') return false;
  if (NON_SENSITIVE_SUFFIX_REGEX.test(name)) return false;
  return SENSITIVE_ARRAY_NAME_REGEX.test(name);
}

function isStringType(typeStr) {
  if (!typeStr || typeof typeStr !== 'string') return false;
  const clean = typeStr.trim();
  return clean === 'String' || clean === 'java.lang.String';
}

function isMutableSecretType(typeStr) {
  if (!typeStr || typeof typeStr !== 'string') return false;
  const clean = typeStr.replace(/\s+/g, '');
  return clean === 'char[]' ||
         clean === 'byte[]' ||
         clean === 'CharArray' ||
         clean === 'ByteArray' ||
         clean === 'ByteBuffer' ||
         clean === 'MemorySegment' ||
         clean === 'CharBuffer' ||
         clean.endsWith('char[]') ||
         clean.endsWith('byte[]');
}

export class SecretZeroizationVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for secret zeroization and memory scavenging hazards
   * @param {object} ast AST root node
   * @param {string} filename Source file path
   * @param {string} source Source code content
   * @returns {Array<object>} Detected zeroization security findings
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
        line: line || 1,
        col: col || 1,
        snippet: snippet || (line > 0 && line <= lines.length ? lines[line - 1].trim() : ''),
        message,
        remediation
      });
    };

    const collectNodes = (node, predicate, result = []) => {
      if (!node || typeof node !== 'object') return result;
      if (predicate(node)) {
        result.push(node);
      }
      for (const key of Object.keys(node)) {
        if (key === 'parent') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            if (item && typeof item === 'object') collectNodes(item, predicate, result);
          }
        } else if (val && typeof val === 'object') {
          collectNodes(val, predicate, result);
        }
      }
      return result;
    };

    const visitType = (typeDecl) => {
      if (!typeDecl || typeof typeDecl !== 'object') return;

      const fields = typeDecl.fields || [];
      const methods = typeDecl.methods || [];
      const innerTypes = typeDecl.innerTypes || [];

      // 1. Audit fields in TypeDeclaration
      for (const field of fields) {
        const fieldName = field.name || '';
        const fieldType = field.fieldType || field.varType || '';
        const modifiers = field.modifiers || [];
        const fLine = field.line || 1;
        const fCol = field.col || 1;
        const lineStr = lines[fLine - 1]?.trim() || '';

        // ZERO-SEC-001: Immutable String for sensitive secret fields
        if (isSensitiveStringName(fieldName) && isStringType(fieldType)) {
          reportFinding(
            ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET,
            fLine,
            fCol,
            lineStr || `String ${fieldName}`,
            `Sensitive credential field '${fieldName}' declared as immutable java.lang.String. String instances are retained in JVM memory and intern pools until GC, leaving credentials exposed to heap dumps.`,
            `Use mutable char[] or byte[] arrays or Panama MemorySegment instead of String, and wipe memory with Arrays.fill(..., (char) 0) or (byte) 0 immediately after use.`
          );
        }

        // ZERO-SEC-003: Static or long-lived secret array persistence
        const isStatic = modifiers.includes('static') || typeDecl.kind === 'object' || modifiers.includes('companion');
        if (isStatic && isSensitiveArrayName(fieldName) && isMutableSecretType(fieldType)) {
          reportFinding(
            ZERO_SECURITY_RULES.PERSISTENT_SECRET_ARRAY,
            fLine,
            fCol,
            lineStr || `static ${fieldType} ${fieldName}`,
            `Static field '${fieldName}' of type '${fieldType}' holds a sensitive mutable secret array. Persisting sensitive keys or credentials in static state extends their lifetime across the entire JVM execution, creating persistent vulnerability to native heap scavenging.`,
            `Avoid persisting secret keys or passwords in static/singleton variables. Load secrets ephemerally, process within scoped try-finally blocks, and immediately zeroize memory using Arrays.fill().`
          );
        }
      }

      // 2. Audit methods in TypeDeclaration
      for (const method of methods) {
        const methodName = method.name || '';
        const methodLine = method.line || 1;
        const methodCol = method.col || 1;
        const methodSecrets = new Map(); // name -> { type, line, col }
        const zeroizedVars = new Set();

        // 2a. Audit method parameters
        for (const param of method.parameters || []) {
          const pName = param.name || '';
          const pType = param.paramType || param.type || '';
          const pLine = param.line || methodLine;
          const pCol = param.col || 1;
          const lineStr = lines[pLine - 1]?.trim() || '';

          if (isSensitiveStringName(pName) && isStringType(pType)) {
            reportFinding(
              ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET,
              pLine,
              pCol,
              lineStr || `${pType} ${pName}`,
              `Method parameter '${pName}' receives sensitive credential as immutable java.lang.String. Callers pass immutable String references that cannot be safely wiped from memory.`,
              `Change parameter type to mutable char[] or byte[] or MemorySegment to enable immediate zeroization in a finally block.`
            );
          }

          if (isSensitiveArrayName(pName) && isMutableSecretType(pType)) {
            methodSecrets.set(pName, { type: pType, line: pLine, col: pCol });
          }
        }

        // 2b. Audit statements in method body
        const methodBody = method.body || {};
        const stmts = methodBody.statements || [];

        // Collect all variable declarations inside method
        const varDecls = collectNodes(methodBody, node => node.type === 'VariableDeclaration' || node.type === ASTNodeType.VARIABLE_DECLARATION);
        for (const vDecl of varDecls) {
          const vName = vDecl.name || '';
          const vType = vDecl.varType || vDecl.fieldType || '';
          const vLine = vDecl.line || methodLine;
          const vCol = vDecl.col || 1;
          const lineStr = lines[vLine - 1]?.trim() || '';

          if (isSensitiveStringName(vName) && isStringType(vType)) {
            reportFinding(
              ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET,
              vLine,
              vCol,
              lineStr || `${vType} ${vName}`,
              `Local variable '${vName}' declared as immutable java.lang.String for sensitive credentials. Plaintext remains in JVM memory until garbage collection.`,
              `Use mutable char[] or byte[] arrays or Panama MemorySegment, and clear with Arrays.fill(..., (char) 0) or (byte) 0 in a finally block.`
            );
          }

          if (isSensitiveArrayName(vName) && isMutableSecretType(vType)) {
            methodSecrets.set(vName, { type: vType, line: vLine, col: vCol });
          }
        }

        // Collect all try-finally statements inside method
        const tryStmts = collectNodes(methodBody, node => node.type === 'TryStatement' || node.type === ASTNodeType.TRY_STATEMENT);
        for (const tStmt of tryStmts) {
          const finalizer = tStmt.finalizer;
          if (finalizer) {
            const finalizerStr = JSON.stringify(finalizer);
            for (const secretName of methodSecrets.keys()) {
              if (finalizerStr.includes(`"${secretName}"`) && (finalizerStr.includes('fill') || finalizerStr.includes('copy') || finalizerStr.includes('clear'))) {
                zeroizedVars.add(secretName);
              }
            }
          }
        }

        // Contextual source check for zeroization in finally block within method text
        if (source) {
          for (const secretName of methodSecrets.keys()) {
            const finallyPattern = new RegExp(`finally\\s*\\{[^}]*(?:Arrays\\.fill\\s*\\(\\s*${secretName}|${secretName}\\.fill\\s*\\()[^}]*\\}`, 's');
            if (finallyPattern.test(source)) {
              zeroizedVars.add(secretName);
            }
          }
        }

        // Collect stringification and logging calls
        const newClasses = collectNodes(methodBody, node => node.type === 'NewClass' || node.type === ASTNodeType.NEW_CLASS);
        for (const nClass of newClasses) {
          const cName = nClass.className || '';
          if (cName === 'String' || cName === 'java.lang.String') {
            const args = nClass.arguments || [];
            for (const arg of args) {
              const argName = arg.name || '';
              if (methodSecrets.has(argName) || isSensitiveArrayName(argName)) {
                const line = nClass.line || methodLine;
                reportFinding(
                  ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK,
                  line,
                  nClass.col || 1,
                  lines[line - 1]?.trim() || `new String(${argName})`,
                  `Mutable secret array '${argName}' converted to immutable java.lang.String via 'new String(${argName})'. This defeats secret zeroization guarantees by creating untracked, immutable string copies in JVM heap.`,
                  `Avoid converting mutable secret arrays (char[], byte[]) to String. Process secrets directly in raw mutable buffers and wipe them with Arrays.fill().`
                );
              }
            }
          }
        }

        const methodCalls = collectNodes(methodBody, node => node.type === 'MethodInvocation' || node.type === ASTNodeType.METHOD_INVOCATION);
        for (const mCall of methodCalls) {
          const mName = mCall.methodName || mCall.name || '';
          const obj = mCall.object;
          const objName = obj?.name || (typeof obj === 'string' ? obj : '');
          const args = mCall.arguments || [];
          const callLine = mCall.line || methodLine;
          const lineStr = lines[callLine - 1]?.trim() || '';

          // Arrays.toString(secret)
          if ((objName === 'Arrays' || lineStr.includes('Arrays.toString')) && mName === 'toString') {
            for (const arg of args) {
              const argName = arg.name || '';
              if (methodSecrets.has(argName) || isSensitiveArrayName(argName) || isSensitiveStringName(argName)) {
                reportFinding(
                  ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK,
                  callLine,
                  mCall.col || 1,
                  lineStr || `Arrays.toString(${argName})`,
                  `Mutable secret array '${argName}' stringified via 'Arrays.toString(${argName})'. Creates immutable String copies on JVM heap.`,
                  `Do not convert mutable secret arrays to String. Process secrets directly and zeroize with Arrays.fill().`
                );
              }
            }
          }

          // String.valueOf(secret)
          if ((objName === 'String' || lineStr.includes('String.valueOf')) && mName === 'valueOf') {
            for (const arg of args) {
              const argName = arg.name || '';
              if (methodSecrets.has(argName) || isSensitiveArrayName(argName)) {
                reportFinding(
                  ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK,
                  callLine,
                  mCall.col || 1,
                  lineStr || `String.valueOf(${argName})`,
                  `Mutable secret array '${argName}' stringified via 'String.valueOf(${argName})'. Creates immutable String copies on JVM heap.`,
                  `Do not convert mutable secret arrays to String. Process secrets directly and zeroize with Arrays.fill().`
                );
              }
            }
          }

          // Logging or console printing of secret array
          const isLogMethod = ['info', 'debug', 'warn', 'error', 'trace', 'println', 'print', 'printf'].includes(mName);
          const isLogTarget = objName.toLowerCase().includes('log') || objName.includes('System') || lineStr.includes('System.out') || lineStr.includes('System.err') || lineStr.includes('log.');
          if (isLogMethod && isLogTarget) {
            for (const arg of args) {
              const argName = arg.name || '';
              if (methodSecrets.has(argName) || isSensitiveArrayName(argName)) {
                reportFinding(
                  ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK,
                  callLine,
                  mCall.col || 1,
                  lineStr || `${objName}.${mName}(${argName})`,
                  `Sensitive secret array '${argName}' passed to logging/printing output via '${objName}.${mName}(...)'. Plaintext credentials may be leaked to logs and permanent storage.`,
                  `Never log or print sensitive cryptographic keys or passwords. Zeroize arrays with Arrays.fill() immediately after processing.`
                );
              }
            }
          }
        }

        // 2c. Check ZERO-SEC-002: Missing zeroization in finally block
        for (const [secretName, meta] of methodSecrets.entries()) {
          if (!zeroizedVars.has(secretName)) {
            reportFinding(
              ZERO_SECURITY_RULES.MISSING_SECRET_ZEROIZATION,
              meta.line || methodLine,
              meta.col || 1,
              lines[(meta.line || methodLine) - 1]?.trim() || `${methodName}(...)`,
              `Method '${methodName}' handles sensitive mutable secret array '${secretName}' (${meta.type}) without explicit zeroization via Arrays.fill(..., (char) 0) or (byte) 0 in a finally block.`,
              `Wrap secret processing in a try-finally block and invoke Arrays.fill(${secretName}, (char) 0) (or Arrays.fill(${secretName}, (byte) 0)) in the finally block to immediately wipe credentials from memory.`
            );
          }
        }
      }

      for (const inner of innerTypes) {
        visitType(inner);
      }
    };

    for (const type of ast.types || []) {
      visitType(type);
    }

    return findings;
  }

  /**
   * Fast source code scanning with AST parsing and heuristic regex fallback
   * @param {string} source Source code content
   * @param {string} filename Source file path
   * @returns {Array<object>} Detected zeroization security findings
   */
  auditSource(source, filename = 'Source.java') {
    if (!source || typeof source !== 'string') return [];
    try {
      const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      const findings = this.auditAst(ast, filename, source);
      const fallbackFindings = this._fallbackRegexAudit(source, filename);

      for (const ff of fallbackFindings) {
        if (!findings.some(f => f.ruleId === ff.ruleId && Math.abs(f.line - ff.line) <= 2)) {
          findings.push(ff);
        }
      }
      return findings;
    } catch {
      return this._fallbackRegexAudit(source, filename);
    }
  }

  /**
   * Heuristic regex fallback for edge cases, non-standard syntax, or malformed ASTs
   */
  _fallbackRegexAudit(source, filename = 'Source.java') {
    const findings = [];
    const lines = source.split(/\r?\n/);
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*')) return;

      // Rule ZERO-SEC-001: String password / secretKey
      // Java: String password = ... or (String password, ...)
      const javaStringMatch = trimmed.match(/(?:(?:public|private|protected|final)\s+)*(?:java\.lang\.)?String\s+([a-zA-Z0-9_]+)\s*(?:=|;|,|\))/);
      if (javaStringMatch) {
        const id = javaStringMatch[1];
        if (isSensitiveStringName(id)) {
          findings.push({
            ruleId: ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET.ruleId,
            cwe: ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET.cwe,
            name: ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET.name,
            severity: ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Sensitive credential '${id}' declared as immutable java.lang.String. String instances are retained in JVM heap and intern pools until GC.`,
            remediation: `Use mutable char[] or byte[] arrays or Panama MemorySegment instead of String, and wipe memory with Arrays.fill() in a finally block.`
          });
        }
      }

      // Kotlin: val/var password: String or fun login(password: String)
      if (isKotlin) {
        const ktValMatch = trimmed.match(/(?:val|var)\s+([a-zA-Z0-9_]+)\s*:\s*(?:String|java\.lang\.String)/);
        const ktFunMatch = trimmed.match(/fun\s+\w+\s*\([^)]*([a-zA-Z0-9_]+)\s*:\s*String/);
        const ktId = ktValMatch?.[1] || ktFunMatch?.[1];
        if (ktId && isSensitiveStringName(ktId)) {
          findings.push({
            ruleId: ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET.ruleId,
            cwe: ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET.cwe,
            name: ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET.name,
            severity: ZERO_SECURITY_RULES.IMMUTABLE_STRING_SECRET.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Sensitive credential '${ktId}' declared as immutable Kotlin String. String instances cannot be explicitly cleared from memory.`,
            remediation: `Use mutable CharArray or ByteArray instead of String, and wipe memory with .fill('0') in a finally block.`
          });
        }
      }

      // Rule ZERO-SEC-003: static char[] / byte[] / CharArray / ByteArray
      const staticMatch = trimmed.match(/(?:(?:public|private|protected)\s+)?static\s+(?:final\s+)?(?:char\s*\[\s*\]|byte\s*\[\s*\]|CharArray|ByteArray|ByteBuffer|MemorySegment)\s+([a-zA-Z0-9_]+)/);
      if (staticMatch) {
        const id = staticMatch[1];
        if (isSensitiveArrayName(id)) {
          findings.push({
            ruleId: ZERO_SECURITY_RULES.PERSISTENT_SECRET_ARRAY.ruleId,
            cwe: ZERO_SECURITY_RULES.PERSISTENT_SECRET_ARRAY.cwe,
            name: ZERO_SECURITY_RULES.PERSISTENT_SECRET_ARRAY.name,
            severity: ZERO_SECURITY_RULES.PERSISTENT_SECRET_ARRAY.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Static field '${id}' holds sensitive mutable secret array. Persisting sensitive keys in static state retains secrets in JVM tenured memory indefinitely.`,
            remediation: `Avoid static persistence for secret credentials. Store secrets ephemerally and zeroize immediately via Arrays.fill().`
          });
        }
      }

      // Rule ZERO-SEC-004: new String(secret), Arrays.toString(secret), String.valueOf(secret), log.info(secret)
      const newStringMatch = trimmed.match(/new\s+(?:java\.lang\.)?String\s*\(\s*([a-zA-Z0-9_]+)\s*\)/);
      const arraysToStringMatch = trimmed.match(/(?:java\.util\.)?Arrays\.toString\s*\(\s*([a-zA-Z0-9_]+)\s*\)/);
      const stringValueOfMatch = trimmed.match(/(?:java\.lang\.)?String\.valueOf\s*\(\s*([a-zA-Z0-9_]+)\s*\)/);
      const ktStringMatch = isKotlin ? trimmed.match(/(?:^|[^a-zA-Z0-9_])String\s*\(\s*([a-zA-Z0-9_]+)\s*\)/) : null;

      const stringifiedId = newStringMatch?.[1] || arraysToStringMatch?.[1] || stringValueOfMatch?.[1] || ktStringMatch?.[1];
      if (stringifiedId && (isSensitiveArrayName(stringifiedId) || isSensitiveStringName(stringifiedId))) {
        findings.push({
          ruleId: ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK.ruleId,
          cwe: ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK.cwe,
          name: ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK.name,
          severity: ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `Unsafe stringification of mutable secret array '${stringifiedId}'. Converting secret arrays into immutable String objects defeats memory zeroization.`,
          remediation: `Avoid converting mutable secret arrays (char[], byte[]) to String. Process secrets directly in raw mutable buffers and zeroize immediately.`
        });
      }

      const logMatch = trimmed.match(/(?:log|logger|LOGGER|LOG|System\.out|System\.err)\.(?:info|debug|warn|error|trace|println|print)\s*\(\s*([a-zA-Z0-9_]+)\s*\)/);
      if (logMatch) {
        const logId = logMatch[1];
        if (isSensitiveArrayName(logId) || isSensitiveStringName(logId)) {
          findings.push({
            ruleId: ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK.ruleId,
            cwe: ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK.cwe,
            name: ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK.name,
            severity: ZERO_SECURITY_RULES.SECRET_STRINGIFICATION_LEAK.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Logging or printing sensitive secret array '${logId}'. Credentials may be leaked to logs and permanent storage.`,
            remediation: `Never log or print sensitive cryptographic keys or passwords. Zeroize arrays with Arrays.fill() immediately after processing.`
          });
        }
      }
    });

    return findings;
  }

  /**
   * Audit single file on disk
   * @param {string} filePath Absolute or relative path to file
   * @returns {Array<object>} Detected zeroization security findings
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   * @param {Array<object>} findings Security findings array
   * @param {string} outputPath Destination file path
   * @param {string} format 'json' or 'markdown'
   */
  exportZeroizeReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# Static Secret Zeroization & Native Heap Scavenging Security Report\n\n`;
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
        subsystem: 'secret-zeroization-verifier',
        module: 'SecretZeroizationVerifier',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
