// Role: GraalVM Substrate VM Polyglot Context Isolation Auditor
// Flow: Inspect Java/Kotlin AST and Polyglot configuration files -> detect unrestricted host access, excessive privileges (native/process/IO), missing resource limits, and dangerous guest bindings -> generate comprehensive security findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering GraalVM Polyglot Context.Builder, HostAccess, IOAccess, and multi-language guest sandboxing

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const POLYGLOT_SECURITY_RULES = {
  UNRESTRICTED_HOST_ACCESS: {
    ruleId: 'POLY-SEC-001',
    cwe: 'CWE-265',
    name: 'Unrestricted Host Access & Permissive Host Class Filtering (HostAccess.ALL)',
    severity: 'CRITICAL',
    description: 'Detects GraalVM Polyglot Context configurations using HostAccess.ALL or unrestricted allowHostClassLookup predicates. This allows guest code (JS, Python, WASM) to reflectively inspect and invoke any public Java class or method on the host JVM.'
  },
  EXCESSIVE_GUEST_PRIVILEGES: {
    ruleId: 'POLY-SEC-002',
    cwe: 'CWE-250',
    name: 'Excessive Polyglot Guest Privileges (allowAllAccess / Native / Process Execution)',
    severity: 'CRITICAL',
    description: 'Detects GraalVM Polyglot Contexts configured with allowAllAccess(true), allowNativeAccess(true), allowCreateProcess(true), or unrestricted allowIO(true/ALL). Guest scripts obtain full host OS process creation, filesystem read/write, or JNI/FFI native execution rights.'
  },
  MISSING_RESOURCE_LIMITS: {
    ruleId: 'POLY-SEC-003',
    cwe: 'CWE-400',
    name: 'Missing Resource Limits on Polyglot Execution (Timeouts, Memory, Statements)',
    severity: 'HIGH',
    description: 'Detects GraalVM Context instantiation without ResourceLimits, statement iteration bounds, or execution timeouts. Untrusted guest scripts containing infinite loops or recursive allocations can lock worker threads and trigger host JVM Denial-of-Service.'
  },
  DANGEROUS_BINDINGS_INJECTION: {
    ruleId: 'POLY-SEC-004',
    cwe: 'CWE-749',
    name: 'Inter-Language Boundary Privilege Escalation & Unsanitized Bindings Injection',
    severity: 'HIGH',
    description: 'Detects exposing dangerous Java host objects (Runtime, ProcessBuilder, System, ClassLoader, or java.lang.reflect members) into Polyglot guest script bindings via putMember(), permitting guest escape even under restricted host access modes.'
  }
};

const DANGEROUS_BINDING_OBJECTS = /(?:Runtime|ProcessBuilder|System|ClassLoader|Method|Constructor|Field|File|FileInputStream|FileOutputStream)/;

export class PolyglotIsolationAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for GraalVM Polyglot isolation routines
   * @param {object} ast AST root node
   * @param {string} filename Source file path
   * @param {string} source Source code content
   * @returns {Array<object>} Detected Polyglot security findings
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

      // Method Call analysis
      if (node.type === 'MethodInvocation' || node.type === 'MethodCall' || node.type === 'CallExpression') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || 1;
        const col = node.col || 1;

        // Rule POLY-SEC-001: allowHostAccess(HostAccess.ALL)
        if (methodName === 'allowHostAccess') {
          const args = node.arguments || node.args || [];
          const argsStr = JSON.stringify(args);
          if (argsStr.includes('HostAccess.ALL') || argsStr.includes('.ALL')) {
            reportFinding(
              POLYGLOT_SECURITY_RULES.UNRESTRICTED_HOST_ACCESS,
              line,
              col,
              lines[line - 1]?.trim() || `${methodName}(HostAccess.ALL)`,
              'GraalVM Polyglot Context configured with HostAccess.ALL. Guest scripts are granted unrestricted reflective access to all public Java host classes and methods.',
              'Use HostAccess.EXPLICIT (requiring @HostAccess.Export on exposed methods) or define a restrictive custom HostAccess policy.'
            );
          }
        }

        // Permissive class lookup: allowHostClassLookup(c -> true)
        if (methodName === 'allowHostClassLookup') {
          const args = node.arguments || node.args || [];
          const argsStr = JSON.stringify(args);
          if (argsStr.includes('true') || argsStr.includes('any') || argsStr.includes('All')) {
            reportFinding(
              POLYGLOT_SECURITY_RULES.UNRESTRICTED_HOST_ACCESS,
              line,
              col,
              lines[line - 1]?.trim() || `${methodName}(...)`,
              'allowHostClassLookup predicate returns true for arbitrary class lookups, allowing guest scripts to resolve and load arbitrary Java classes.',
              'Enforce a strict whitelist of permitted host class names in the predicate.'
            );
          }
        }

        // Rule POLY-SEC-002: Excessive guest privileges
        if (methodName === 'allowAllAccess') {
          const args = node.arguments || node.args || [];
          const argsStr = JSON.stringify(args);
          if (args.length === 0 || argsStr.includes('true') || argsStr.includes('1')) {
            reportFinding(
              POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES,
              line,
              col,
              lines[line - 1]?.trim() || `${methodName}(true)`,
              'allowAllAccess(true) completely disables GraalVM Polyglot sandboxing. The guest language has full host permissions equivalent to native JVM code.',
              'Remove allowAllAccess(true) and configure fine-grained permissions according to the principle of least privilege.'
            );
          }
        }

        if (methodName === 'allowNativeAccess') {
          const args = node.arguments || node.args || [];
          const argsStr = JSON.stringify(args);
          if (args.length === 0 || argsStr.includes('true')) {
            reportFinding(
              POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES,
              line,
              col,
              lines[line - 1]?.trim() || `${methodName}(true)`,
              'allowNativeAccess(true) enables guest scripts to invoke C/C++ native system libraries and JNI symbols, bypassing managed JVM safety boundaries.',
              'Keep allowNativeAccess set to false when evaluating untrusted or multi-tenant guest code.'
            );
          }
        }

        if (methodName === 'allowCreateProcess') {
          const args = node.arguments || node.args || [];
          const argsStr = JSON.stringify(args);
          if (args.length === 0 || argsStr.includes('true')) {
            reportFinding(
              POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES,
              line,
              col,
              lines[line - 1]?.trim() || `${methodName}(true)`,
              'allowCreateProcess(true) allows guest languages to spawn OS child processes and execute arbitrary shell binaries.',
              'Disable process creation by setting allowCreateProcess(false).'
            );
          }
        }

        if (methodName === 'allowIO') {
          const args = node.arguments || node.args || [];
          const argsStr = JSON.stringify(args);
          if (argsStr.includes('IOAccess.ALL') || argsStr.includes('true')) {
            reportFinding(
              POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES,
              line,
              col,
              lines[line - 1]?.trim() || `${methodName}(IOAccess.ALL)`,
              'allowIO(IOAccess.ALL) grants unrestricted read/write access to host filesystem paths and network sockets.',
              'Use IOAccess.NONE or a restricted virtual filesystem via FileSystems.newFileSystem().'
            );
          }
        }

        // Rule POLY-SEC-004: Dangerous bindings injection
        if (methodName === 'putMember') {
          const args = node.arguments || node.args || [];
          if (args.length >= 2) {
            const valArg = JSON.stringify(args[1]);
            if (DANGEROUS_BINDING_OBJECTS.test(valArg)) {
              reportFinding(
                POLYGLOT_SECURITY_RULES.DANGEROUS_BINDINGS_INJECTION,
                line,
                col,
                lines[line - 1]?.trim() || `${methodName}(...)`,
                `High-privilege Java host object (${valArg.match(DANGEROUS_BINDING_OBJECTS)[0]}) injected into Polyglot guest script bindings via putMember(). Guest scripts can escalate privileges and escape sandbox.`,
                'Do not bind system objects or reflection APIs into guest scope. Pass only immutable DTOs or sanitised data models.'
              );
            }
          }
        }

        // Rule POLY-SEC-003: Check if Context.newBuilder / build is used without resource limits
        if (methodName === 'build') {
          const receiver = JSON.stringify(node.object || node.receiver || node.target || '');
          if (receiver.includes('Context') || receiver.includes('newBuilder')) {
            // Check chain for resourceLimits
            if (!receiver.includes('resourceLimits') && !source.includes('ResourceLimits') && !source.includes('resourceLimits')) {
              reportFinding(
                POLYGLOT_SECURITY_RULES.MISSING_RESOURCE_LIMITS,
                line,
                col,
                lines[line - 1]?.trim() || `Context.newBuilder()...build()`,
                'GraalVM Polyglot Context built without configuring ResourceLimits. Guest scripts can consume unbounded memory or execute infinite CPU loops.',
                'Configure ResourceLimits.newBuilder().statementLimit(...).build() on the Context builder.'
              );
            }
          }
        }
      }

      // Recurse children
      for (const key of Object.keys(node)) {
        if (key === 'parent') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const child of val) {
            if (child && typeof child === 'object') {
              child.parent = node;
              visit(child, node);
            }
          }
        } else if (val && typeof val === 'object') {
          val.parent = node;
          visit(val, node);
        }
      }
    };

    visit(ast);
    return findings;
  }

  /**
   * Audit Polyglot configuration files (e.g. polyglot.properties, application.properties)
   * @param {string} configPath Path to configuration file
   * @param {string} content Content of configuration file
   * @returns {Array<object>} Detected configuration findings
   */
  auditConfig(configPath, content = '') {
    const findings = [];
    const filename = path.basename(configPath);
    const text = content || (fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : '');
    if (!text) return findings;

    const lines = text.split(/\r?\n/);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) return;

      if (/polyglot\.(?:engine\.)?allowAllAccess\s*[=:]\s*true/i.test(trimmed)) {
        findings.push({
          ruleId: POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES.ruleId,
          cwe: POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES.cwe,
          name: POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES.name,
          severity: 'CRITICAL',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'allowAllAccess is enabled via configuration file, granting guest scripts full host JVM and OS permissions.',
          remediation: 'Disable allowAllAccess in production configuration.'
        });
      }

      if (/polyglot\.(?:engine\.)?allowNativeAccess\s*[=:]\s*true/i.test(trimmed)) {
        findings.push({
          ruleId: POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES.ruleId,
          cwe: POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES.cwe,
          name: POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES.name,
          severity: 'CRITICAL',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'allowNativeAccess is enabled via configuration file.',
          remediation: 'Disable native library access for guest engines.'
        });
      }

      if (/polyglot\.(?:engine\.)?WarnInterpreterOnly\s*[=:]\s*false/i.test(trimmed)) {
        findings.push({
          ruleId: POLYGLOT_SECURITY_RULES.MISSING_RESOURCE_LIMITS.ruleId,
          cwe: POLYGLOT_SECURITY_RULES.MISSING_RESOURCE_LIMITS.cwe,
          name: POLYGLOT_SECURITY_RULES.MISSING_RESOURCE_LIMITS.name,
          severity: 'MEDIUM',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'WarnInterpreterOnly disabled; suppresses warnings when JIT compiler acceleration is missing, masking severe performance degradation in guest execution.',
          remediation: 'Keep WarnInterpreterOnly enabled or ensure GraalVM compiler is properly registered.'
        });
      }
    });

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

      if (/allowHostAccess\s*\(\s*HostAccess\.ALL\s*\)/.test(trimmed)) {
        findings.push({
          ruleId: POLYGLOT_SECURITY_RULES.UNRESTRICTED_HOST_ACCESS.ruleId,
          cwe: POLYGLOT_SECURITY_RULES.UNRESTRICTED_HOST_ACCESS.cwe,
          name: POLYGLOT_SECURITY_RULES.UNRESTRICTED_HOST_ACCESS.name,
          severity: 'CRITICAL',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'allowHostAccess(HostAccess.ALL) detected via regex heuristic.',
          remediation: 'Use HostAccess.EXPLICIT.'
        });
      }

      if (/allowAllAccess\s*\(\s*true\s*\)/.test(trimmed)) {
        findings.push({
          ruleId: POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES.ruleId,
          cwe: POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES.cwe,
          name: POLYGLOT_SECURITY_RULES.EXCESSIVE_GUEST_PRIVILEGES.name,
          severity: 'CRITICAL',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'allowAllAccess(true) detected via regex heuristic.',
          remediation: 'Remove allowAllAccess and configure least privilege.'
        });
      }

      if (/putMember\s*\(\s*["'][^"']+["']\s*,\s*(?:Runtime\.getRuntime|new ProcessBuilder|System\.class)/.test(trimmed)) {
        findings.push({
          ruleId: POLYGLOT_SECURITY_RULES.DANGEROUS_BINDINGS_INJECTION.ruleId,
          cwe: POLYGLOT_SECURITY_RULES.DANGEROUS_BINDINGS_INJECTION.cwe,
          name: POLYGLOT_SECURITY_RULES.DANGEROUS_BINDINGS_INJECTION.name,
          severity: 'HIGH',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Dangerous system host object injected into Polyglot bindings.',
          remediation: 'Pass only sanitized data transfers.'
        });
      }
    });

    return findings;
  }

  /**
   * Multi-file project audit
   */
  auditProject(projectDir, options = {}) {
    const findings = [];
    if (!fs.existsSync(projectDir)) return findings;

    // Optional config check
    if (options.polyglotConfig && fs.existsSync(options.polyglotConfig)) {
      findings.push(...this.auditConfig(options.polyglotConfig));
    }

    const scanDir = (dir) => {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (!['node_modules', '.git', 'target', 'build', 'dist'].includes(entry.name)) {
            scanDir(fullPath);
          }
        } else if (entry.isFile()) {
          const lower = entry.name.toLowerCase();
          if (lower.endsWith('.java') || lower.endsWith('.kt') || lower.endsWith('.kts')) {
            try {
              const src = fs.readFileSync(fullPath, 'utf8');
              const relPath = path.relative(projectDir, fullPath).replace(/\\/g, '/');
              findings.push(...this.auditSource(src, relPath));
            } catch {}
          } else if (lower.endsWith('.properties') || lower.endsWith('.yaml') || lower.endsWith('.yml')) {
            if (lower.includes('polyglot') || lower.includes('graal')) {
              try {
                const cfg = fs.readFileSync(fullPath, 'utf8');
                const relPath = path.relative(projectDir, fullPath).replace(/\\/g, '/');
                findings.push(...this.auditConfig(relPath, cfg));
              } catch {}
            }
          }
        }
      }
    };

    scanDir(projectDir);
    return findings;
  }

  /**
   * Export report to JSON or Markdown
   */
  exportPolyglotReport(findings, outputPath, format = 'json') {
    if (!outputPath) return;
    const resolvedPath = path.resolve(process.cwd(), outputPath);
    const parentDir = path.dirname(resolvedPath);
    if (!fs.existsSync(parentDir)) {
      fs.mkdirSync(parentDir, { recursive: true });
    }

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = '# GraalVM Substrate VM Polyglot Context Isolation Audit Report\n\n';
      md += `**Date:** ${new Date().toISOString()}\n`;
      md += `**Total Findings:** ${findings.length}\n\n`;

      if (findings.length === 0) {
        md += 'No GraalVM Polyglot sandbox isolation security issues detected.\n';
      } else {
        md += '| Rule ID | Severity | File | Line | Description |\n';
        md += '|---|---|---|---|---|\n';
        for (const f of findings) {
          md += `| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}\` | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |\n`;
        }
        md += '\n### Detailed Remediation Guidance\n\n';
        for (const f of findings) {
          md += `#### [${f.ruleId}] ${f.name} (${f.filename}:${f.line})\n\n`;
          md += `**Message:** ${f.message}\n\n`;
          if (f.snippet) {
            md += '```java\n' + f.snippet + '\n```\n\n';
          }
          md += `**Remediation:** ${f.remediation}\n\n`;
        }
      }

      fs.writeFileSync(resolvedPath, md, 'utf8');
    } else {
      const jsonReport = {
        subsystem: 'polyglot-isolation-auditor',
        version: '2.7.0',
        timestamp: new Date().toISOString(),
        totalFindings: findings.length,
        findings
      };
      fs.writeFileSync(resolvedPath, JSON.stringify(jsonReport, null, 2), 'utf8');
    }
  }
}
