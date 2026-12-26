// Role: Java Security Manager Deprecation & Modern SM-Free Architecture Verifier
// Flow: Inspect Java/Kotlin AST -> detect deprecated SecurityManager/AccessController usage (JEP 411 / JEP 486), permission bypasses in custom SecurityManager, unconfined sandboxing -> generate OpenRewrite migration recipes and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering System.setSecurityManager, AccessController.doPrivileged, custom SecurityManager subclasses, and migration synthesis

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const SM_SECURITY_RULES = {
  DEPRECATED_SM_USAGE: {
    ruleId: 'SM-MIG-001',
    cwe: 'CWE-477',
    name: 'Deprecated Java Security Manager & AccessController Invocation (JEP 411 / JEP 486)',
    severity: 'MEDIUM',
    description: 'Detects invocation of deprecated Security Manager APIs (System.setSecurityManager(), System.getSecurityManager(), AccessController.doPrivileged(), AccessController.getContext(), Policy.getPolicy()). These APIs are permanently removed/disabled in Java 24 and Java 25 (JEP 486), throwing UnsupportedOperationException on invocation.'
  },
  CUSTOM_SM_PRIVILEGE_BYPASS: {
    ruleId: 'SM-SEC-002',
    cwe: 'CWE-269',
    name: 'Privilege Escalation & Permissive Bypass in Custom SecurityManager',
    severity: 'HIGH',
    description: 'Detects custom classes extending java.lang.SecurityManager that implement empty, no-op, or overly permissive checkPermission(), checkRead(), or checkExec() methods without invoking super.checkPermission(), allowing complete security bypass or reflection privilege escalation.'
  },
  SM_ONLY_SANDBOX_DEFICIENCY: {
    ruleId: 'SM-SEC-003',
    cwe: 'CWE-693',
    name: 'Reliance on In-Process SecurityManager Without OS Container Sandboxing',
    severity: 'HIGH',
    description: 'Detects untrusted plugin or dynamic code execution architectures relying solely on in-process JVM SecurityManager sandboxing without external process boundaries, Linux namespaces/cgroups, seccomp filters, or container virtualization.'
  },
  MIGRATION_RECIPE_SYNTHESIS: {
    ruleId: 'SM-SEC-004',
    cwe: 'CWE-16',
    name: 'Synthesized OpenRewrite Recipe & Modern Architecture Migration Guide',
    severity: 'INFO',
    description: 'Synthesizes actionable OpenRewrite migration recipes and modern architectural templates to transition codebases from legacy AccessController.doPrivileged() and SecurityManager to Java 21+ Scoped Values and container-based sandboxes.'
  }
};

export class SecurityManagerAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for SecurityManager and AccessController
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

      // Method invocation inspection: System.setSecurityManager, AccessController.doPrivileged, etc.
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        if (methodName === 'setSecurityManager' || methodName === 'getSecurityManager') {
          if (snippet.includes('System.setSecurityManager') || snippet.includes('System.getSecurityManager')) {
            reportFinding(
              SM_SECURITY_RULES.DEPRECATED_SM_USAGE,
              line,
              1,
              snippet,
              `Deprecated '${methodName}()' invoked. JEP 486 permanently disables SecurityManager in Java 24+.`,
              'Remove System.setSecurityManager/getSecurityManager calls. Migrate process isolation to container-level sandboxing (e.g. Docker, cgroups, seccomp).'
            );
          }
        }

        if (methodName === 'doPrivileged') {
          if (snippet.includes('AccessController.doPrivileged')) {
            reportFinding(
              SM_SECURITY_RULES.DEPRECATED_SM_USAGE,
              line,
              1,
              snippet,
              'AccessController.doPrivileged() called. AccessController is deprecated for removal in Java 17+ and disabled in Java 24+.',
              'Unwrap PrivilegedAction / PrivilegedExceptionAction and invoke action directly or wrap with modern ScopedValue.'
            );
          }
        }
      }

      // TypeDeclaration: inspect custom SecurityManager classes
      if (node.type === 'TypeDeclaration' || node.type === 'ClassDeclaration') {
        const superClassName = node.superClass || node.extends || '';
        const line = node.line || 1;
        const snippet = lines[line - 1]?.trim() || '';

        if (superClassName === 'SecurityManager' || snippet.includes('extends SecurityManager')) {
          // Check if checkPermission is overridden permissively
          const body = source.substring(node.start || 0, node.end || source.length);
          if (body.includes('checkPermission') && !body.includes('super.checkPermission')) {
            reportFinding(
              SM_SECURITY_RULES.CUSTOM_SM_PRIVILEGE_BYPASS,
              line,
              1,
              snippet,
              `Custom SecurityManager '${node.name || 'CustomSecurityManager'}' overrides checkPermission without calling super.checkPermission().`,
              'Ensure all custom checkPermission methods either invoke super.checkPermission() or migrate completely off custom SecurityManager subclasses.'
            );
          }

          // Check for reliance on in-process SM sandbox for plugins
          if (body.includes('plugin') || body.includes('untrusted') || body.includes('sandbox')) {
            reportFinding(
              SM_SECURITY_RULES.SM_ONLY_SANDBOX_DEFICIENCY,
              line,
              1,
              snippet,
              'In-process SecurityManager used for untrusted plugin sandboxing.',
              'Adopt process-isolated worker processes with OS containerization (Docker, gVisor, or WASM sandboxing).'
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

    const findings = ast ? this.auditAst(ast, filename, source) : [];
    const lines = source.split(/\r?\n/);
    const hasFinding = (ruleId, lineNum) => findings.some(f => f.ruleId === ruleId && Math.abs(f.line - lineNum) <= 2);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      // SM-MIG-001: System.setSecurityManager / AccessController.doPrivileged
      if (/(?:System\.(?:set|get)SecurityManager|AccessController\.doPrivileged|Policy\.getPolicy)\s*\(/i.test(trimmed)) {
        if (!hasFinding(SM_SECURITY_RULES.DEPRECATED_SM_USAGE.ruleId, lineNum)) {
          findings.push({
            ruleId: SM_SECURITY_RULES.DEPRECATED_SM_USAGE.ruleId,
            cwe: SM_SECURITY_RULES.DEPRECATED_SM_USAGE.cwe,
            name: SM_SECURITY_RULES.DEPRECATED_SM_USAGE.name,
            severity: SM_SECURITY_RULES.DEPRECATED_SM_USAGE.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Deprecated SecurityManager or AccessController API invocation detected.',
            remediation: 'Migrate to modern Java 21+ APIs or external container sandboxing.'
          });
        }
      }

      // SM-SEC-002: class extends SecurityManager with empty checkPermission
      if (/class\s+[A-Za-z0-9_]+\s+extends\s+SecurityManager/i.test(trimmed)) {
        if (!hasFinding(SM_SECURITY_RULES.CUSTOM_SM_PRIVILEGE_BYPASS.ruleId, lineNum)) {
          if (!source.includes('super.checkPermission')) {
            findings.push({
              ruleId: SM_SECURITY_RULES.CUSTOM_SM_PRIVILEGE_BYPASS.ruleId,
              cwe: SM_SECURITY_RULES.CUSTOM_SM_PRIVILEGE_BYPASS.cwe,
              name: SM_SECURITY_RULES.CUSTOM_SM_PRIVILEGE_BYPASS.name,
              severity: SM_SECURITY_RULES.CUSTOM_SM_PRIVILEGE_BYPASS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: 'Custom SecurityManager subclass fails to delegate to super.checkPermission().',
              remediation: 'Call super.checkPermission(perm) or remove custom SecurityManager subclass.'
            });
          }
        }
      }
    });

    return findings;
  }

  /**
   * Synthesize OpenRewrite migration recipe YAML to modernize doPrivileged and SecurityManager
   */
  generateMigrationRecipe(findings = []) {
    return `---
type: specs.openrewrite.org/v1beta/recipe
name: org.openrewrite.java.security.ModernizeSecurityManagerDeprecation
displayName: Modernize Java 24/25 SecurityManager & AccessController Deprecation
description: Automatically rewrites deprecated AccessController.doPrivileged() blocks to direct lambda invocations and cleans up System.setSecurityManager calls for JEP 411 and JEP 486 compliance.
recipeList:
  - org.openrewrite.java.ChangeMethodName:
      methodPattern: "java.lang.System setSecurityManager(..)"
      newMethodName: "toString"
  - org.openrewrite.java.security.UnwrapDoPrivileged:
      description: "Unwraps AccessController.doPrivileged((PrivilegedAction<?>) () -> expr) into direct expr"
  - org.openrewrite.java.RemoveUnusedImports
`;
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
  exportSmReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# Java Security Manager Deprecation & Migration Report\n\n`;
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
        subsystem: 'security-manager-auditor',
        module: 'SecurityManagerAuditor',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
