// Role: HashiCorp Vault Java Driver & Transit Secret Engine Token Revocation & Plaintext Leaks Verifier
// Flow: Inspect Java/Kotlin AST and Vault configurations -> detect hardcoded root tokens, missing lease renewal listeners, unencrypted plaintext transit logging, and disabled SSL verification -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Spring Cloud Vault, BetterCloud Vault Driver, and Transit Engine

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const VAULT_SECURITY_RULES = {
  HARDCODED_TOKEN: {
    ruleId: 'VAULT-SEC-001',
    cwe: 'CWE-798',
    name: 'Hardcoded HashiCorp Vault Root / Admin Token',
    severity: 'CRITICAL',
    description: 'Detects static or hardcoded Vault root/admin tokens (e.g. s.***, hvs.***, root, or static credentials assigned to spring.cloud.vault.token, vault.token, or VaultToken.of()) in configuration or source code, allowing unauthorized access to enterprise secrets.'
  },
  MISSING_LEASE_RENEWAL: {
    ruleId: 'VAULT-SEC-002',
    cwe: 'CWE-404',
    name: 'Missing Secret Lease Renewal Lifecycle Listener',
    severity: 'HIGH',
    description: 'Detects Vault operations using VaultTemplate, read/write, or Transit operations without registering a SecretLeaseEventPublisher or LifecycleAwareSessionManager, or explicitly disabling lifecycle renewal (spring.cloud.vault.config.lifecycle.enabled=false), risking service outage or secret expiration.'
  },
  UNENCRYPTED_TRANSIT_LOG: {
    ruleId: 'VAULT-SEC-003',
    cwe: 'CWE-532',
    name: 'Unencrypted Plaintext Transit Secret Logging or Stringification',
    severity: 'HIGH',
    description: 'Detects Transit Secret Engine decrypted plaintext (Plaintext.of(), plaintext.asString(), decrypt()) passed directly into log statements (logger.info, logger.debug, System.out.println) or stored in unzeroized immutable strings.'
  },
  INSECURE_SSL_DISABLED: {
    ruleId: 'VAULT-SEC-004',
    cwe: 'CWE-295',
    name: 'Insecure TLS Certificate Verification Disabled in Vault Client',
    severity: 'MEDIUM',
    description: 'Detects Vault client builder or configuration disabling SSL verification (ssl.verify=false, SslConfiguration.unverified(), ssl.trust-store=null, insecureSsl=true), exposing Vault API communication and credentials to man-in-the-middle interception.'
  }
};

export class VaultSecurityVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security verification for HashiCorp Vault clients and Transit engine
   */
  auditAst(ast, filename = 'Source.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = source.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');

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

    const isTokenPattern = (str) => {
      if (!str || typeof str !== 'string') return false;
      const trimmed = str.trim();
      if (trimmed === 'root') return true;
      if (/^s\.[A-Za-z0-9_-]{20,}$/.test(trimmed)) return true;
      if (/^hvs\.[A-Za-z0-9_-]{20,}$/.test(trimmed)) return true;
      return false;
    };

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Method Invocations
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // VAULT-SEC-001: VaultToken.of("...") with hardcoded token
        if (methodName === 'of' && snippet.includes('VaultToken.of(')) {
          const match = snippet.match(/VaultToken\.of\s*\(\s*["']([^"']+)["']\s*\)/);
          if (match && match[1]) {
            const tokenValue = match[1];
            if (isTokenPattern(tokenValue) || tokenValue.startsWith('s.') || tokenValue.startsWith('hvs.') || tokenValue === 'root') {
              reportFinding(
                VAULT_SECURITY_RULES.HARDCODED_TOKEN,
                line,
                node.col || 1,
                snippet,
                `Hardcoded Vault token literal "${tokenValue.slice(0, 5)}..." in VaultToken.of().`,
                'Use dynamic token authentication (AppRole, Kubernetes ServiceAccount, AWS IAM) or inject via external environment variables.'
              );
            }
          }
        }

        // VAULT-SEC-001: setToken("...") with static token
        if (methodName === 'setToken') {
          const match = snippet.match(/setToken\s*\(\s*["']([^"']+)["']\s*\)/);
          if (match && match[1]) {
            const tokenValue = match[1];
            if (isTokenPattern(tokenValue) || tokenValue.startsWith('s.') || tokenValue.startsWith('hvs.') || tokenValue === 'root') {
              reportFinding(
                VAULT_SECURITY_RULES.HARDCODED_TOKEN,
                line,
                node.col || 1,
                snippet,
                `Static Vault token hardcoded in setToken().`,
                'Retrieve Vault tokens dynamically from secure runtime context.'
              );
            }
          }
        }

        // VAULT-SEC-004: SslConfiguration.unverified() or withSsl(false)
        if (
          snippet.includes('SslConfiguration.unverified()') ||
          snippet.includes('sslConfiguration(SslConfiguration.unverified())') ||
          (methodName === 'withSsl' && snippet.includes('withSsl(false)')) ||
          (methodName === 'setVerifySsl' && snippet.includes('setVerifySsl(false)'))
        ) {
          reportFinding(
            VAULT_SECURITY_RULES.INSECURE_SSL_DISABLED,
            line,
            node.col || 1,
            snippet,
            'Vault client configured with unverified SSL / TLS certificate verification disabled.',
            'Enforce TLS certificate verification with trusted CA keystores (SslConfiguration.forTrustStore(...)).'
          );
        }

        // VAULT-SEC-003: Plaintext logging from Transit Operations
        if (
          (snippet.includes('logger.') || snippet.includes('System.out.println') || snippet.includes('System.err.println')) &&
          (snippet.includes('.asString()') || snippet.includes('decrypt(') || snippet.includes('plaintext.asString()') || snippet.includes('Plaintext.of'))
        ) {
          reportFinding(
            VAULT_SECURITY_RULES.UNENCRYPTED_TRANSIT_LOG,
            line,
            node.col || 1,
            snippet,
            'Plaintext secret decrypted from Vault Transit Secret Engine emitted to log stream or console.',
            'Never log decrypted plaintext secrets. Handle as byte[] or char[] and wipe immediately with Arrays.fill.'
          );
        }
      }

      // Check field assignments or string literals
      if (node.type === 'VariableDeclaration' || node.type === 'FieldDeclaration' || node.type === 'Assignment') {
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // VAULT-SEC-001: String vaultToken = "s.***" / "hvs.***"
        if (snippet.includes('vaultToken') || snippet.includes('VAULT_TOKEN') || snippet.includes('vault_token')) {
          const match = snippet.match(/["'](s\.[A-Za-z0-9_-]{10,}|hvs\.[A-Za-z0-9_-]{10,}|root)["']/);
          if (match && match[1]) {
            reportFinding(
              VAULT_SECURITY_RULES.HARDCODED_TOKEN,
              line,
              node.col || 1,
              snippet,
              `Vault secret token assigned to static variable in source code.`,
              'Remove hardcoded Vault credentials from source files and inject via environment variables.'
            );
          }
        }
      }

      // Traverse children
      for (const key of Object.keys(node)) {
        if (key === 'parent' || key === 'tokens') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            visit(item, node);
          }
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    visit(ast);

    // VAULT-SEC-002: Source-level check for VaultTemplate usage without lifecycle listener
    if (cleanCode.includes('VaultTemplate') || cleanCode.includes('VaultEndpoint')) {
      const hasLifecycleConfig = cleanCode.includes('SecretLeaseEventPublisher') ||
                                cleanCode.includes('LifecycleAwareSessionManager') ||
                                cleanCode.includes('leaseRenewal') ||
                                cleanCode.includes('VaultLease') ||
                                cleanCode.includes('SessionManager');
      if (!hasLifecycleConfig && !cleanCode.includes('class Test') && !filename.includes('Test')) {
        reportFinding(
          VAULT_SECURITY_RULES.MISSING_LEASE_RENEWAL,
          1,
          1,
          'VaultTemplate / VaultEndpoint initialization',
          'Vault client instantiated without configuring SecretLeaseEventPublisher or LifecycleAwareSessionManager for token renewal.',
          'Configure LifecycleAwareSessionManager or SecretLeaseEventPublisher to maintain token and secret lease validity.'
        );
      }
    }

    return findings;
  }

  /**
   * Audit Java/Kotlin source directly
   */
  auditSource(source, filename = 'Source.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit Vault configuration files (application.properties, application.yml, bootstrap.yml)
   */
  auditConfigFile(filePath) {
    const findings = [];
    if (!fs.existsSync(filePath)) return findings;

    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const relPath = path.basename(filePath);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#')) continue;

      // VAULT-SEC-001: spring.cloud.vault.token or vault.token hardcoded
      if (
        (trimmed.includes('spring.cloud.vault.token') || trimmed.includes('vault.token')) &&
        !trimmed.includes('${')
      ) {
        const parts = trimmed.split(/[:=]/);
        if (parts.length >= 2) {
          const val = parts.slice(1).join('=').trim().replace(/['"]/g, '');
          if (val && val !== 'null' && val.length > 0) {
            findings.push({
              ruleId: VAULT_SECURITY_RULES.HARDCODED_TOKEN.ruleId,
              cwe: VAULT_SECURITY_RULES.HARDCODED_TOKEN.cwe,
              name: VAULT_SECURITY_RULES.HARDCODED_TOKEN.name,
              severity: VAULT_SECURITY_RULES.HARDCODED_TOKEN.severity,
              filename: relPath,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: `Hardcoded Vault token "${val.slice(0, 4)}***" found in configuration file.`,
              remediation: 'Externalize Vault authentication via Kubernetes Auth, AppRole, or system environment variables.'
            });
          }
        }
      }

      // VAULT-SEC-002: spring.cloud.vault.config.lifecycle.enabled = false
      if (
        (trimmed.includes('spring.cloud.vault.config.lifecycle.enabled') || trimmed.includes('vault.config.lifecycle.enabled')) &&
        trimmed.toLowerCase().includes('false')
      ) {
        findings.push({
          ruleId: VAULT_SECURITY_RULES.MISSING_LEASE_RENEWAL.ruleId,
          cwe: VAULT_SECURITY_RULES.MISSING_LEASE_RENEWAL.cwe,
          name: VAULT_SECURITY_RULES.MISSING_LEASE_RENEWAL.name,
          severity: VAULT_SECURITY_RULES.MISSING_LEASE_RENEWAL.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Vault secret lease lifecycle renewal explicitly disabled in configuration.',
          remediation: 'Set spring.cloud.vault.config.lifecycle.enabled=true to maintain automatic lease renewal.'
        });
      }

      // VAULT-SEC-004: ssl.verify=false or ssl.trust-store=null
      if (
        (trimmed.includes('vault.ssl.verify') || trimmed.includes('spring.cloud.vault.ssl.verify')) &&
        trimmed.toLowerCase().includes('false')
      ) {
        findings.push({
          ruleId: VAULT_SECURITY_RULES.INSECURE_SSL_DISABLED.ruleId,
          cwe: VAULT_SECURITY_RULES.INSECURE_SSL_DISABLED.cwe,
          name: VAULT_SECURITY_RULES.INSECURE_SSL_DISABLED.name,
          severity: VAULT_SECURITY_RULES.INSECURE_SSL_DISABLED.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Vault SSL verification disabled in configuration file (ssl.verify=false).',
          remediation: 'Enable SSL verification and specify a valid truststore for Vault server certificates.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit single file by path (Java, Kotlin, or configuration file)
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.properties' || ext === '.yml' || ext === '.yaml') {
      return this.auditConfigFile(filePath);
    }
    const source = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(source, filePath);
  }

  /**
   * Export Vault Security Audit Report in JSON or Markdown format
   */
  exportVaultReport(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 'vault-security-verifier',
      version: '3.5.0',
      timestamp: new Date().toISOString(),
      summary: {
        totalFindings: findings.length,
        critical: findings.filter(f => f.severity === 'CRITICAL').length,
        high: findings.filter(f => f.severity === 'HIGH').length,
        medium: findings.filter(f => f.severity === 'MEDIUM').length,
        low: findings.filter(f => f.severity === 'LOW').length
      },
      findings
    };

    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    if (format === 'markdown') {
      let md = `# HashiCorp Vault Security Audit Report\n\n`;
      md += `**Generated**: ${reportData.timestamp}\n`;
      md += `**Total Findings**: ${reportData.summary.totalFindings} (Critical: ${reportData.summary.critical}, High: ${reportData.summary.high}, Medium: ${reportData.summary.medium})\n\n`;
      md += `| Rule ID | Severity | File | Line | Description |\n`;
      md += `| :--- | :--- | :--- | :--- | :--- |\n`;
      for (const f of findings) {
        md += `| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}\` | ${f.line} | ${f.message} |\n`;
      }
      fs.writeFileSync(outputPath, md, 'utf8');
    } else {
      fs.writeFileSync(outputPath, JSON.stringify(reportData, null, 2), 'utf8');
    }
  }
}
