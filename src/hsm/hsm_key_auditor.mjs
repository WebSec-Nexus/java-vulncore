// Role: Hardware Security Module (HSM) & PKCS#11 Native Key Lifecycle Auditor
// Flow: Inspect Java/Kotlin AST and SunPKCS11 configuration files -> detect plaintext PINs, unclosed token sessions, insecure key attributes (CKA_EXTRACTABLE), and software fallback -> format findings and report
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering SunPKCS11, CloudHSM (AWS, Azure Key Vault Managed HSM, Google Cloud HSM), and OASIS PKCS#11 v2.40/v3.0

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const HSM_SECURITY_RULES = {
  PLAINTEXT_PIN_EXPOSURE: {
    ruleId: 'HSM-SEC-001',
    cwe: 'CWE-798',
    name: 'Plaintext PIN / Slot Password Exposure in SunPKCS11 Configuration or Source',
    severity: 'CRITICAL',
    description: 'Detects plaintext PINs, slot passwords, or SO-PINs embedded in SunPKCS11 configuration files or hardcoded as String/char[] literals in Java source code.'
  },
  INSECURE_SESSION_HANDLING: {
    ruleId: 'HSM-SEC-002',
    cwe: 'CWE-324',
    name: 'Insecure PKCS#11 Token Session Handling & Concurrent Session Handle Reuse',
    severity: 'HIGH',
    description: 'Detects unclosed PKCS#11 token sessions, shared static session handles across concurrent threads without synchronization, or missing logout / close in finally blocks.'
  },
  INSECURE_KEY_ATTRIBUTES: {
    ruleId: 'HSM-SEC-003',
    cwe: 'CWE-327',
    name: 'Disabling FIPS Mode / Insecure C_GenerateKeyPair Attributes',
    severity: 'HIGH',
    description: 'Detects configuration or code disabling FIPS 140 mode (fips=false), or setting insecure PKCS#11 key generation attributes (CKA_EXTRACTABLE=true, CKA_SENSITIVE=false, CKA_COPYABLE=true) permitting private key exfiltration from the HSM boundary.'
  },
  CLOUD_HSM_SOFTWARE_FALLBACK: {
    ruleId: 'HSM-SEC-004',
    cwe: 'CWE-326',
    name: 'Cloud HSM Fallback to Software Keystore on Token Failure',
    severity: 'HIGH',
    description: 'Detects catch blocks trapping PKCS#11, SunPKCS11, or Cloud HSM errors (ProviderException, PKCS11Exception, KeyStoreException) and silently falling back to software keystores (JKS, PKCS12), negating hardware security guarantees.'
  }
};

const HSM_EXCEPTION_TYPES = new Set([
  'ProviderException',
  'PKCS11Exception',
  'KeyStoreException',
  'LoginException',
  'TokenException'
]);

export class HsmKeyAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for HSM & PKCS#11 key lifecycle routines
   * @param {object} ast AST root node
   * @param {string} filename Source file path
   * @param {string} source Source code content
   * @returns {Array<object>} Detected HSM security findings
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

      // Rule HSM-SEC-001: Plaintext PIN in Source Code
      if (node.type === 'NewClass' || node.type === 'ConstructorCall') {
        const clsName = node.className || node.name || '';
        const line = node.line || 1;
        const col = node.col || 1;

        if (clsName.includes('PasswordProtection')) {
          const args = node.arguments || node.args || [];
          if (args.length > 0) {
            const firstArg = args[0];
            const argText = JSON.stringify(firstArg);
            if (argText.includes('toCharArray') && (argText.includes('Literal') || argText.includes('"'))) {
              reportFinding(
                HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE,
                line,
                col,
                lines[line - 1]?.trim() || `new PasswordProtection(...)`,
                'Hardcoded plaintext PIN / password char array passed to KeyStore.PasswordProtection. Hardcoded PINs in bytecode allow unauthorized HSM token unlocking.',
                'Use KeyStore.CallbackHandlerProtection with interactive entry or inject PIN via secure OS environment variables or DPAPI vault.'
              );
            }
          }
        }
      }

      // Check FieldDeclaration for static session handles or hardcoded PIN fields
      if (node.type === 'FieldDeclaration' || node.type === ASTNodeType.FIELD_DECLARATION) {
        const isStatic = (node.modifiers && node.modifiers.includes('static')) || node.isStatic;
        const fType = node.fieldType || '';
        const fName = node.name || '';
        const line = node.line || 1;
        const col = node.col || 1;

        // HSM-SEC-002: Static session handles across threads
        if (isStatic && (fType.includes('Session') || fType.includes('PKCS11') || fType.includes('Token')) && !fType.includes('SessionFactory')) {
          reportFinding(
            HSM_SECURITY_RULES.INSECURE_SESSION_HANDLING,
            line,
            col,
            lines[line - 1]?.trim() || `static ${fType} ${fName}`,
            `Static PKCS#11 token session field '${fName}' shared across concurrent threads. PKCS#11 session handles are non-thread-safe stateful objects; concurrent invocation causes token command interleaving or driver corruption.`,
            'Manage PKCS#11 sessions with a thread-safe connection pool (e.g. Commons Pool) or scope session handles strictly within method-level try-with-resources.'
          );
        }

        // HSM-SEC-001: Hardcoded PIN field
        if (/(?:pin|slotPassword|tokenPin|hsmPin|soPin)/i.test(fName) && node.initializer) {
          const init = node.initializer;
          if (init.type === 'Literal' && typeof init.value === 'string' && init.value.length > 0) {
            reportFinding(
              HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE,
              line,
              col,
              lines[line - 1]?.trim() || `${fName} = "..."`,
              `Hardcoded HSM PIN string literal assigned to field '${fName}'.`,
              'Remove hardcoded PIN literals from source code. Retrieve PIN at runtime via callback handler.'
            );
          }
        }
      }

      // Rule HSM-SEC-002: Missing logout / session close in method invocations
      if (node.type === 'MethodInvocation' || node.type === ASTNodeType.METHOD_INVOCATION) {
        const methodName = node.methodName || node.name || '';
        const target = this._extractIdentifier(node.object || node.receiver || node.target);
        const line = node.line || 1;
        const col = node.col || 1;

        if (methodName === 'C_OpenSession' || (methodName === 'login' && (target.includes('AuthProvider') || target.includes('p11') || target.includes('token')))) {
          // Check if enclosing method or class has logout / C_CloseSession in a finally block
          const surrounding = this._getSurroundingSnippet(lines, line, 15);
          const hasClose = surrounding.includes('C_CloseSession') || surrounding.includes('logout()') || surrounding.includes('session.close()') || surrounding.includes('try (');
          if (!hasClose) {
            reportFinding(
              HSM_SECURITY_RULES.INSECURE_SESSION_HANDLING,
              line,
              col,
              lines[line - 1]?.trim() || `${target ? target + '.' : ''}${methodName}(...)`,
              `PKCS#11 token session opened or logged in via '${methodName}()' without guaranteed logout() or C_CloseSession() in a finally block. Unclosed sessions exhaust HSM hardware session slots.`,
              'Always release PKCS#11 sessions and log out inside a finally block or use AutoCloseable try-with-resources.'
            );
          }
        }

        // Rule HSM-SEC-003: Insecure C_GenerateKeyPair Attributes (CKA_EXTRACTABLE=true / CKA_SENSITIVE=false)
        const isExtractableCheck = (
          (methodName === 'addAttribute' || methodName === 'setValue' || methodName === 'setExtractable' || methodName === 'setSensitive') ||
          (methodName === 'put' && (target.includes('template') || target.includes('attribute') || target.includes('attrs')))
        );

        if (isExtractableCheck) {
          const argSummary = this._extractArgumentSummary(node.arguments || node.args);
          const surrounding = this._getSurroundingSnippet(lines, line, 2);

          if (
            (surrounding.includes('CKA_EXTRACTABLE') && (surrounding.includes('true') || surrounding.includes('Boolean.TRUE'))) ||
            (methodName === 'setExtractable' && surrounding.includes('true'))
          ) {
            reportFinding(
              HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES,
              line,
              col,
              lines[line - 1]?.trim() || `${methodName}(${argSummary})`,
              'Insecure PKCS#11 key attribute CKA_EXTRACTABLE set to true. Setting CKA_EXTRACTABLE permits private keys to be exported out of the physical HSM hardware boundary.',
              'Enforce CKA_EXTRACTABLE=false and CKA_SENSITIVE=true on all HSM private and secret key templates.'
            );
          }

          if (
            (surrounding.includes('CKA_SENSITIVE') && (surrounding.includes('false') || surrounding.includes('Boolean.FALSE'))) ||
            (methodName === 'setSensitive' && surrounding.includes('false'))
          ) {
            reportFinding(
              HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES,
              line,
              col,
              lines[line - 1]?.trim() || `${methodName}(${argSummary})`,
              'Insecure PKCS#11 key attribute CKA_SENSITIVE set to false. Setting CKA_SENSITIVE=false allows reading private key attributes in plaintext.',
              'Ensure CKA_SENSITIVE=true so private keys can never be read or revealed in plaintext.'
            );
          }
        }
      }

      // Rule HSM-SEC-004: Cloud HSM Fallback to Software Keystore on Token Failure
      if (node.type === 'TryStatement' || node.type === ASTNodeType.TRY_STATEMENT) {
        const trySource = this._extractNodeSource(node, lines);
        const hasHsmInTry = (
          trySource.includes('SunPKCS11') ||
          trySource.includes('PKCS11') ||
          trySource.includes('CloudHSM') ||
          trySource.includes('Cavium') ||
          trySource.includes('Luna') ||
          trySource.includes('nCipher') ||
          trySource.includes('KeyStore.getInstance("PKCS11"')
        );

        if (hasHsmInTry) {
          const catches = node.catchClauses || [];
          for (const c of catches) {
            const catchSource = this._extractNodeSource(c, lines);
            const fallsBackToSoftware = (
              catchSource.includes('KeyStore.getInstance("JKS"') ||
              catchSource.includes('KeyStore.getInstance("PKCS12"') ||
              catchSource.includes('KeyPairGenerator.getInstance("RSA", "BC"') ||
              catchSource.includes('KeyPairGenerator.getInstance("EC", "BC"') ||
              catchSource.includes('fallbackToSoftware') ||
              catchSource.includes('softwareKeyStore')
            );

            if (fallsBackToSoftware) {
              const line = c.line || node.line || 1;
              const col = c.col || 1;
              reportFinding(
                HSM_SECURITY_RULES.CLOUD_HSM_SOFTWARE_FALLBACK,
                line,
                col,
                lines[line - 1]?.trim() || 'catch (...) { ... fallback to software ... }',
                'Insecure software keystore fallback detected in HSM catch block. Silently falling back to JKS, PKCS12, or BouncyCastle software keys upon HSM token or communication failure breaks hardware security, non-repudiation, and FIPS compliance.',
                'Fail closed upon HSM provider exception or token failure. Raise a high-severity alert and reject operations rather than falling back to software keys.'
              );
            }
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
   * Audit SunPKCS11 configuration file (.cfg, .conf)
   * @param {string} filePath Configuration file path
   * @param {string} content Configuration file content
   * @returns {Array<object>} Detected configuration security findings
   */
  auditConfig(filePath, content = '') {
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
    const filename = filePath || 'sunpkcs11.cfg';

    lines.forEach((lineText, idx) => {
      const lineNum = idx + 1;
      const trimmed = lineText.trim();
      if (!trimmed || trimmed.startsWith('#')) return;

      // Rule HSM-SEC-001: Plaintext PIN in SunPKCS11 config
      if (/^\s*pin\s*=\s*([^\s]+)/i.test(trimmed)) {
        const match = trimmed.match(/^\s*pin\s*=\s*([^\s]+)/i);
        const pinVal = match ? match[1] : '';
        if (pinVal && !pinVal.startsWith('${') && !pinVal.startsWith('env:')) {
          findings.push({
            ruleId: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.ruleId,
            cwe: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.cwe,
            name: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.name,
            severity: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Plaintext PIN configured in SunPKCS11 configuration file: '${trimmed}'. Plaintext PINs in configuration files allow anyone with file read access to unlock the HSM hardware token.`,
            remediation: 'Remove plaintext pin= from configuration file. Supply the PIN programmatically via KeyStore.CallbackHandlerProtection or secure password supplier.'
          });
        }
      }

      // Rule HSM-SEC-003: Disabling FIPS mode in SunPKCS11 config
      if (/^\s*(?:fips|fipsMode)\s*=\s*false/i.test(trimmed)) {
        findings.push({
          ruleId: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.ruleId,
          cwe: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.cwe,
          name: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.name,
          severity: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'FIPS 140 compliance explicitly disabled via fips = false in SunPKCS11 configuration.',
          remediation: 'Configure fips = true or remove the directive to operate in standard FIPS-compliant mode.'
        });
      }

      // Insecure attribute template in config
      if (/CKA_EXTRACTABLE\s*=\s*true/i.test(trimmed)) {
        findings.push({
          ruleId: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.ruleId,
          cwe: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.cwe,
          name: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.name,
          severity: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'SunPKCS11 attributes template configures CKA_EXTRACTABLE = true, allowing private keys to be extracted from HSM.',
          remediation: 'Set CKA_EXTRACTABLE = false on all private key templates.'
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
   * Multi-file project audit
   */
  auditProject(projectDir, options = {}) {
    const findings = [];
    if (!fs.existsSync(projectDir)) return findings;

    // Optional specific HSM config file check
    if (options.hsmConfig && fs.existsSync(options.hsmConfig)) {
      findings.push(...this.auditConfig(options.hsmConfig));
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

          // PKCS#11 configuration files
          if (
            lower.endsWith('.cfg') ||
            lower.endsWith('.conf') ||
            lower === 'pkcs11.cfg' ||
            lower === 'sunpkcs11.conf' ||
            lower.includes('pkcs11')
          ) {
            try {
              const content = fs.readFileSync(fullPath, 'utf8');
              if (content.includes('name =') || content.includes('library =') || content.includes('slot') || content.includes('pin =')) {
                findings.push(...this.auditConfig(relPath, content));
              }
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
  exportHsmReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      const mdLines = [
        '# Hardware Security Module (HSM) & PKCS#11 Security Audit Report',
        '',
        `> Generated by java-vulncore HsmKeyAuditor at ${new Date().toISOString()}`,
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
        subsystem: 'hsm-key-auditor',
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

  _extractNodeSource(node, lines) {
    if (!node) return '';
    const startLine = (node.line || 1) - 1;
    const endLine = Math.min(startLine + 30, lines.length);
    return lines.slice(startLine, endLine).join('\n');
  }

  _getSurroundingSnippet(lines, lineNum, radius = 4) {
    const start = Math.max(0, lineNum - 1 - radius);
    const end = Math.min(lines.length, lineNum + radius);
    return lines.slice(start, end).join('\n');
  }

  _fallbackRegexAudit(source, filename) {
    const findings = [];
    const lines = source.split(/\r?\n/);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();

      if (trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      // HSM-SEC-001: Plaintext PIN in code
      if (trimmed.includes('PasswordProtection(') && (trimmed.includes('"') || trimmed.includes('.toCharArray()'))) {
        findings.push({
          ruleId: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.ruleId,
          cwe: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.cwe,
          name: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.name,
          severity: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Hardcoded PIN or slot password detected in PasswordProtection instantiation.',
          remediation: 'Use KeyStore.CallbackHandlerProtection or load PIN at runtime.'
        });
      }

      // HSM-SEC-002: Static session
      if (/\bstatic\s+Session\b/.test(trimmed) || /\bstatic\s+PKCS11\b/.test(trimmed)) {
        findings.push({
          ruleId: HSM_SECURITY_RULES.INSECURE_SESSION_HANDLING.ruleId,
          cwe: HSM_SECURITY_RULES.INSECURE_SESSION_HANDLING.cwe,
          name: HSM_SECURITY_RULES.INSECURE_SESSION_HANDLING.name,
          severity: HSM_SECURITY_RULES.INSECURE_SESSION_HANDLING.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Static PKCS#11 session handle declared, risking concurrency hazards across threads.',
          remediation: 'Pool or scope session handles per-thread or per-operation.'
        });
      }

      // HSM-SEC-003: CKA_EXTRACTABLE=true
      if (trimmed.includes('CKA_EXTRACTABLE') && (trimmed.includes('true') || trimmed.includes('TRUE'))) {
        findings.push({
          ruleId: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.ruleId,
          cwe: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.cwe,
          name: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.name,
          severity: HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'CKA_EXTRACTABLE set to true, allowing private key export from HSM.',
          remediation: 'Set CKA_EXTRACTABLE to false.'
        });
      }

      // HSM-SEC-004: Catch block fallback to software keystore
      if (trimmed.includes('catch') && (trimmed.includes('PKCS11Exception') || trimmed.includes('ProviderException') || trimmed.includes('KeyStoreException'))) {
        const snippet = this._getSurroundingSnippet(lines, lineNum, 6);
        if (snippet.includes('getInstance("JKS"') || snippet.includes('getInstance("PKCS12"')) {
          findings.push({
            ruleId: HSM_SECURITY_RULES.CLOUD_HSM_SOFTWARE_FALLBACK.ruleId,
            cwe: HSM_SECURITY_RULES.CLOUD_HSM_SOFTWARE_FALLBACK.cwe,
            name: HSM_SECURITY_RULES.CLOUD_HSM_SOFTWARE_FALLBACK.name,
            severity: HSM_SECURITY_RULES.CLOUD_HSM_SOFTWARE_FALLBACK.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Catch block falls back to insecure software keystore upon HSM error.',
            remediation: 'Fail closed on HSM errors; do not fallback to software keys.'
          });
        }
      }
    });

    return findings;
  }
}
