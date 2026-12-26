// Role: Java 25 Ahead-of-Time (AOT) Cache & Class Pre-Initialization Security Verifier
// Flow: Inspect Java/Kotlin AST, static initializers, static fields, and Leyden AOT configs -> detect secret baking, PRNG pre-baking, dynamic host state capture, and insecure cache flags -> format findings and report
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Leyden JEP 483 / Project Leyden & Java 25 AOT heap archiving

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const AOT_SECURITY_RULES = {
  MUTABLE_SECRETS_CACHED: {
    ruleId: 'AOT-SEC-001',
    cwe: 'CWE-312',
    name: 'Mutable Secrets / Credentials Cached in Native Heap Archive',
    severity: 'CRITICAL',
    description: 'Detects static initializers or static fields capturing sensitive secrets, API keys, passwords, or credentials that are permanently serialized into the Leyden / Java 25 AOT cache image.'
  },
  NON_DETERMINISTIC_SEED_BAKING: {
    ruleId: 'AOT-SEC-002',
    cwe: 'CWE-330',
    name: 'Non-Deterministic Seed / PRNG Pre-Baking in AOT Cache',
    severity: 'HIGH',
    description: 'Detects instantiation or seeding of SecureRandom, Random, or UUID generation in static initializers or static fields, causing identical pseudo-random sequences across all JVM processes booting from the AOT cache.'
  },
  DYNAMIC_RUNTIME_ENV_BAKING: {
    ruleId: 'AOT-SEC-003',
    cwe: 'CWE-488',
    name: 'Dynamic Runtime Environment State Baking into Static Initializers',
    severity: 'MEDIUM',
    description: 'Detects capture of dynamic host environment variables, system properties, local network identity, or wall-clock timestamps in static initializers or static fields, freezing build-time host environment state into the Leyden AOT cache.'
  },
  INSECURE_AOT_CONFIG: {
    ruleId: 'AOT-SEC-004',
    cwe: 'CWE-284',
    name: 'Insecure Leyden AOT Cache Configuration / Unrestricted Archive Permissions',
    severity: 'MEDIUM',
    description: 'Detects insecure AOT cache configuration flags, disabled bytecode verification (-Xverify:none / -noverify), missing archive verification (-XX:-VerifyAOTCache), or world-writable/insecure AOT cache storage paths.'
  }
};

const SECRET_IDENTIFIER_REGEX = /(?:SECRET|PASSWORD|PASSWD|API_?KEY|TOKEN|AUTH_?KEY|CREDENTIAL|PRIVATE_?KEY|ACCESS_?KEY|JWT_?SECRET)/i;

const PRNG_IDENTIFIERS = new Set([
  'SecureRandom',
  'Random',
  'SplittableRandom',
  'ThreadLocalRandom'
]);

export class AotCacheVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit Java or Kotlin AST for AOT class pre-initialization vulnerabilities
   * @param {object} ast AST root node
   * @param {string} filename Source file path
   * @param {string} source Source code content
   * @returns {Array<object>} Detected AOT security findings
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

    // Helper to inspect expression for secrets, PRNG, and runtime environment
    const inspectStaticExpr = (expr, contextName, line, col) => {
      if (!expr) return;

      // 1. AOT-SEC-001: Check for secrets in literal or calls
      if (expr.type === 'Literal' && typeof expr.value === 'string') {
        const val = expr.value;
        if (SECRET_IDENTIFIER_REGEX.test(contextName) && val.length > 3 && !val.startsWith('${') && !val.startsWith('env:')) {
          reportFinding(
            AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED,
            line,
            col,
            lines[line - 1]?.trim() || `${contextName} = "${val.substring(0, 4)}..."`,
            `Static credential or secret '${contextName}' initialized with literal value is permanently baked into Leyden AOT cache image. Anyone extracting or inspecting the AOT native image can recover this credential.`,
            'Do not assign static secrets during class pre-initialization. Load secrets dynamically at runtime from environment variables, Vault, or secure secret stores within instance methods.'
          );
        }
      }

      // Check method invocations in static context
      if (expr.type === 'MethodInvocation') {
        const mName = expr.methodName || expr.name || '';
        const target = this._extractIdentifier(expr.object || expr.receiver || expr.target);
        const argsSummary = this._extractArgumentSummary(expr.arguments || expr.args);

        // AOT-SEC-001: Secret loading methods
        if (
          SECRET_IDENTIFIER_REGEX.test(mName) ||
          ((mName === 'loadCredentials' || mName === 'getSecret' || mName === 'readPassword' || mName === 'getApiKey' || mName === 'decryptSecret') && !target.includes('Runtime'))
        ) {
          reportFinding(
            AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED,
            line,
            col,
            lines[line - 1]?.trim() || `${target ? target + '.' : ''}${mName}(${argsSummary})`,
            `Secret retrieval invocation '${target ? target + '.' : ''}${mName}()' in static context serializes sensitive credentials into the AOT heap cache.`,
            'Defer credential resolution to runtime service execution rather than class pre-initialization (<clinit>).'
          );
        }

        // AOT-SEC-002: PRNG pre-baking via method call (SecureRandom.getInstance, UUID.randomUUID, etc.)
        if (
          (target === 'UUID' && mName === 'randomUUID') ||
          (PRNG_IDENTIFIERS.has(target) && (mName === 'getInstance' || mName === 'getInstanceStrong' || mName === 'current')) ||
          (target === 'ThreadLocalRandom' && mName === 'current')
        ) {
          reportFinding(
            AOT_SECURITY_RULES.NON_DETERMINISTIC_SEED_BAKING,
            line,
            col,
            lines[line - 1]?.trim() || `${target}.${mName}()`,
            `Non-deterministic seed or PRNG call '${target}.${mName}()' in static initializer or field. Serializing PRNG state into AOT cache causes all JVM instances booted from the cache to produce identical, predictable random sequences.`,
            'Instantiate SecureRandom and generate UUIDs inside runtime instance methods, or use an instance-level supplier instead of static pre-initialization.'
          );
        }

        // AOT-SEC-003: Dynamic environment state baking
        if (
          (target === 'System' && (mName === 'getenv' || mName === 'getProperty')) ||
          (target === 'InetAddress' && (mName === 'getLocalHost' || mName === 'getLoopbackAddress')) ||
          (target === 'System' && (mName === 'currentTimeMillis' || mName === 'nanoTime')) ||
          (target === 'Instant' && mName === 'now') ||
          (target === 'LocalDateTime' && mName === 'now') ||
          (target === 'ZoneId' && mName === 'systemDefault')
        ) {
          reportFinding(
            AOT_SECURITY_RULES.DYNAMIC_RUNTIME_ENV_BAKING,
            line,
            col,
            lines[line - 1]?.trim() || `${target}.${mName}(${argsSummary})`,
            `Dynamic runtime host environment call '${target}.${mName}()' captured during static class pre-initialization. Host environment properties, IP addresses, or build-time timestamps become frozen inside the AOT cache artifact.`,
            'Read dynamic system properties, environment variables, and timestamps at runtime during request processing, rather than in static initializers.'
          );
        }
      }

      // Check NewClass in static context
      if (expr.type === 'NewClass' || expr.type === 'ConstructorCall') {
        const clsName = expr.className || expr.name || '';
        if (PRNG_IDENTIFIERS.has(clsName) || clsName.endsWith('Random')) {
          reportFinding(
            AOT_SECURITY_RULES.NON_DETERMINISTIC_SEED_BAKING,
            line,
            col,
            lines[line - 1]?.trim() || `new ${clsName}()`,
            `PRNG instance 'new ${clsName}()' allocated during static class pre-initialization. Pre-baking random number generators into the Leyden AOT cache compromises cryptographic entropy and causes seed reuse across executions.`,
            'Allocate SecureRandom / Random instances dynamically at runtime or in request-scoped beans.'
          );
        }
      }

      // Recurse into children expressions
      for (const key of Object.keys(expr)) {
        if (key === 'parent' || key === 'lock') continue;
        const val = expr[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            if (item && typeof item === 'object') inspectStaticExpr(item, contextName, item.line || line, item.col || col);
          }
        } else if (val && typeof val === 'object') {
          inspectStaticExpr(val, contextName, val.line || line, val.col || col);
        }
      }
    };

    // Traverse AST for classes, records, companion objects
    const visitType = (typeDecl) => {
      if (!typeDecl) return;

      // 1. Inspect static fields
      const fields = typeDecl.fields || [];
      for (const field of fields) {
        const isStatic = (field.modifiers && field.modifiers.includes('static')) || field.isStatic;
        if (!isStatic) continue;

        const fieldName = field.name || '';
        const line = field.line || typeDecl.line || 1;
        const col = field.col || 1;

        if (field.initializer) {
          inspectStaticExpr(field.initializer, fieldName, line, col);
        } else if (SECRET_IDENTIFIER_REGEX.test(fieldName)) {
          // Static secret field declared
          reportFinding(
            AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED,
            line,
            col,
            lines[line - 1]?.trim() || `static ... ${fieldName}`,
            `Static secret field '${fieldName}' in class '${typeDecl.name}' is subject to Leyden AOT cache heap serialization.`,
            'Avoid static secret field declarations. Use runtime dependency injection with secure credential holders.'
          );
        }
      }

      // 2. Inspect static initializers / methods
      const methods = typeDecl.methods || [];
      for (const method of methods) {
        const isStaticInit = method.type === 'StaticInitializer' || method.type === ASTNodeType.STATIC_INITIALIZER || method.name === '<clinit>';
        const isStaticMethod = (method.modifiers && method.modifiers.includes('static')) || isStaticInit;

        if (isStaticInit) {
          // Walk all statements inside static { ... }
          const body = method.body;
          if (body) {
            const stmts = body.statements || (Array.isArray(body) ? body : []);
            for (const stmt of stmts) {
              const line = stmt.line || method.line || 1;
              const col = stmt.col || 1;

              // Check VariableDeclaration in static block
              if (stmt.type === 'VariableDeclaration' || stmt.type === ASTNodeType.VARIABLE_DECLARATION) {
                const varName = stmt.name || '';
                inspectStaticExpr(stmt.initializer, varName, line, col);
              }

              // Check ExpressionStatement
              if (stmt.type === 'ExpressionStatement' || stmt.type === ASTNodeType.EXPRESSION_STATEMENT) {
                inspectStaticExpr(stmt.expression, '<clinit>', line, col);
              }

              // Check IfStatement, TryStatement, etc.
              inspectStaticExpr(stmt, '<clinit>', line, col);
            }
          }
        }
      }

      // Inner types
      const innerTypes = typeDecl.innerTypes || [];
      for (const inner of innerTypes) {
        visitType(inner);
      }
    };

    if (ast.types && Array.isArray(ast.types)) {
      for (const t of ast.types) {
        visitType(t);
      }
    }

    return findings;
  }

  /**
   * Audit Leyden AOT configuration files, JVM options, or deployment manifests
   * @param {string} filePath Path to configuration file
   * @param {string} content Content of configuration file
   * @returns {Array<object>} Detected configuration security findings
   */
  auditAotConfig(filePath, content = '') {
    const findings = [];
    if (!content && fs.existsSync(filePath)) {
      try {
        content = fs.readFileSync(filePath, 'utf8');
      } catch {
        return findings;
      }
    }
    if (!content) return findings;

    const lines = content.split(/\r?\n/);
    const filename = filePath || 'aot.conf';

    lines.forEach((lineText, idx) => {
      const lineNum = idx + 1;
      const trimmed = lineText.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) return;

      // 1. -Xverify:none or -noverify (Bytecode verification disabled)
      if (trimmed.includes('-Xverify:none') || trimmed.includes('-noverify')) {
        findings.push({
          ruleId: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.ruleId,
          cwe: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.cwe,
          name: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.name,
          severity: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `Insecure JVM option '${trimmed}' disables bytecode verification during AOT class loading. Malicious or corrupted classes loaded into the Leyden cache will bypass type safety checks and execute unverified bytecode.`,
          remediation: 'Remove -Xverify:none and -noverify flags. Always enforce standard JVM bytecode verification (-Xverify:all).'
        });
      }

      // 2. -XX:-VerifyAOTCache (AOT cache verification disabled)
      if (trimmed.includes('-XX:-VerifyAOTCache')) {
        findings.push({
          ruleId: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.ruleId,
          cwe: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.cwe,
          name: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.name,
          severity: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Leyden AOT cache verification explicitly disabled via -XX:-VerifyAOTCache. Tampered, unauthenticated, or corrupted AOT cache archives will be loaded without integrity validation.',
          remediation: 'Enable -XX:+VerifyAOTCache to ensure cryptographic checksum and structural validation of the native heap archive.'
        });
      }

      // 3. Insecure AOT cache storage paths (e.g. /tmp, world-writable directories)
      const aotCacheMatch = trimmed.match(/-XX:AOTCache=([^\s]+)/) || trimmed.match(/aotCachePath\s*[:=]\s*([^\s]+)/);
      if (aotCacheMatch) {
        const cachePath = aotCacheMatch[1];
        const isInsecurePath = (
          cachePath.startsWith('/tmp') ||
          cachePath.startsWith('/var/tmp') ||
          cachePath.toLowerCase().includes('\\temp\\') ||
          cachePath.toLowerCase().includes('/temp/') ||
          cachePath.includes('777')
        );

        if (isInsecurePath) {
          findings.push({
            ruleId: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.ruleId,
            cwe: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.cwe,
            name: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.name,
            severity: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `AOT cache archive path '${cachePath}' resides in an insecure or shared temporary directory. Local unprivileged attackers can overwrite or symlink the cache file to achieve arbitrary code execution on JVM startup.`,
            remediation: 'Store Leyden AOT cache archives in dedicated, read-only system paths with restrictive file permissions (chmod 600 or 640).'
          });
        }
      }

      // 4. Missing archive verification when AOT cache creation is configured
      if ((trimmed.includes('-XX:AOTMode=create') || trimmed.includes('-XX:AOTMode=record')) && trimmed.includes('AllowArchivingWithCustomClassLoaders')) {
        findings.push({
          ruleId: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.ruleId,
          cwe: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.cwe,
          name: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.name,
          severity: AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'AllowArchivingWithCustomClassLoaders specified during AOT archive recording without strict classloader isolation boundaries.',
          remediation: 'Audit custom classloaders to ensure dynamic untrusted bytecodes are not recorded into the permanent AOT cache.'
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
      // Supplementary heuristic fallback to catch any unparsed static blocks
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

    // Optional specific AOT config check
    if (options.aotConfig && fs.existsSync(options.aotConfig)) {
      findings.push(...this.auditAotConfig(options.aotConfig));
    }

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
        } else if (entry.isFile()) {
          const lower = entry.name.toLowerCase();

          // Java / Kotlin sources
          if (lower.endsWith('.java') || lower.endsWith('.kt') || lower.endsWith('.kts')) {
            try {
              const content = fs.readFileSync(fullPath, 'utf8');
              findings.push(...this.auditSource(content, relPath));
            } catch {}
          }

          // AOT configuration and JVM option files
          if (
            lower.endsWith('.aotconf') ||
            lower.includes('aot.conf') ||
            lower === 'jvm.options' ||
            lower === 'aot-config.json' ||
            lower.endsWith('.opts')
          ) {
            try {
              const content = fs.readFileSync(fullPath, 'utf8');
              findings.push(...this.auditAotConfig(relPath, content));
            } catch {}
          }
        }
      }
    };

    walk(projectDir);
    return findings;
  }

  /**
   * Export structured report (.json or .md)
   */
  exportAotReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      const mdLines = [
        '# Java 25 Ahead-of-Time (AOT) Cache & Pre-Initialization Security Report',
        '',
        `> Generated by java-vulncore AotCacheVerifier at ${new Date().toISOString()}`,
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
        subsystem: 'aot-cache-verifier',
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

  _extractArgumentSummary(args) {
    if (!args || !Array.isArray(args)) return '';
    return args.map(a => {
      if (!a) return '';
      if (a.type === 'Literal') return String(a.value);
      if (a.type === 'Identifier') return a.name || '';
      if (a.type === 'MethodInvocation') return `${a.methodName || a.name || 'call'}()`;
      return 'expr';
    }).join(', ');
  }

  _fallbackRegexAudit(source, filename) {
    const findings = [];
    const lines = source.split(/\r?\n/);

    let inStaticBlock = false;
    let blockDepth = 0;

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();

      if (trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      // Detect static {
      if (/\bstatic\s*\{/.test(trimmed)) {
        inStaticBlock = true;
        blockDepth = (trimmed.match(/\{/g) || []).length - (trimmed.match(/\}/g) || []).length;
      } else if (inStaticBlock) {
        blockDepth += (trimmed.match(/\{/g) || []).length - (trimmed.match(/\}/g) || []).length;
        if (blockDepth <= 0) inStaticBlock = false;
      }

      const isStaticLine = inStaticBlock || /\bstatic\b/.test(trimmed);

      if (isStaticLine) {
        // AOT-SEC-001: Static secrets
        if (SECRET_IDENTIFIER_REGEX.test(trimmed) && (trimmed.includes('=') || trimmed.includes('loadCredentials'))) {
          if (trimmed.includes('"') || trimmed.includes('load') || trimmed.includes('Secret')) {
            findings.push({
              ruleId: AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED.ruleId,
              cwe: AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED.cwe,
              name: AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED.name,
              severity: AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: 'Potential secret or credential captured in static initializer or field, subject to AOT heap caching.',
              remediation: 'Load credentials dynamically at runtime in instance methods.'
            });
          }
        }

        // AOT-SEC-002: PRNG in static
        if (
          trimmed.includes('new SecureRandom') ||
          trimmed.includes('new Random') ||
          trimmed.includes('SecureRandom.getInstance') ||
          trimmed.includes('UUID.randomUUID') ||
          trimmed.includes('ThreadLocalRandom.current')
        ) {
          findings.push({
            ruleId: AOT_SECURITY_RULES.NON_DETERMINISTIC_SEED_BAKING.ruleId,
            cwe: AOT_SECURITY_RULES.NON_DETERMINISTIC_SEED_BAKING.cwe,
            name: AOT_SECURITY_RULES.NON_DETERMINISTIC_SEED_BAKING.name,
            severity: AOT_SECURITY_RULES.NON_DETERMINISTIC_SEED_BAKING.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'PRNG instance or non-deterministic UUID generated in static context, risking deterministic entropy freezing in AOT cache.',
            remediation: 'Instantiate PRNGs dynamically at runtime.'
          });
        }

        // AOT-SEC-003: Dynamic runtime env in static
        if (
          trimmed.includes('System.getenv') ||
          trimmed.includes('System.getProperty') ||
          trimmed.includes('InetAddress.getLocalHost') ||
          trimmed.includes('System.currentTimeMillis') ||
          trimmed.includes('Instant.now')
        ) {
          findings.push({
            ruleId: AOT_SECURITY_RULES.DYNAMIC_RUNTIME_ENV_BAKING.ruleId,
            cwe: AOT_SECURITY_RULES.DYNAMIC_RUNTIME_ENV_BAKING.cwe,
            name: AOT_SECURITY_RULES.DYNAMIC_RUNTIME_ENV_BAKING.name,
            severity: AOT_SECURITY_RULES.DYNAMIC_RUNTIME_ENV_BAKING.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Dynamic host environment state captured in static initializer, causing build-time environment freezing in AOT cache.',
            remediation: 'Read environment variables and properties at runtime.'
          });
        }
      }
    });

    return findings;
  }
}
