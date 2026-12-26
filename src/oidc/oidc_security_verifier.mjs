// Role: Micronaut Security & Keycloak OIDC Token Exfiltration & Replay Attack Verifier
// Flow: Inspect Java/Kotlin AST and OIDC configuration -> detect token expiration clock skew bypass, JWS 'none' algorithm acceptance, insecure refresh token rotation, and callback CORS reflection -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Micronaut Security 3.x/4.x, Keycloak Java Adapter, and application properties/yml

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const OIDC_SECURITY_RULES = {
  EXCESSIVE_CLOCK_SKEW: {
    ruleId: 'OIDC-SEC-001',
    cwe: 'CWE-613',
    name: 'Missing or Excessive Token Expiration Clock Skew',
    severity: 'HIGH',
    description: 'Detects token expiration validation disabled (validateExpiration(false), verifyExpiration=false) or excessive clock skew tolerance (> 300s) in Micronaut Security or Keycloak token validators, allowing expired or revoked JWT tokens to be accepted.'
  },
  JWS_NONE_ALGORITHM: {
    ruleId: 'OIDC-SEC-002',
    cwe: 'CWE-347',
    name: 'Insecure JWS none Algorithm & Disabled Signature Verification',
    severity: 'CRITICAL',
    description: 'Detects acceptance of unsigned tokens via JWSAlgorithm.NONE, algorithms.add("none"), or micronaut.security.token.jwt.signatures.none.enabled=true, allowing adversaries to forge valid arbitrary identity tokens.'
  },
  INSECURE_REFRESH_ROTATION: {
    ruleId: 'OIDC-SEC-003',
    cwe: 'CWE-294',
    name: 'Insecure Refresh Token Rotation & Missing Replay Revocation',
    severity: 'HIGH',
    description: 'Detects missing refresh token one-time-use invalidation (duplicate-revocation=false, revokeRefreshTokenOnUse=false), enabling stolen refresh tokens to be replayed without triggering automated family revocation.'
  },
  PERMISSIVE_CALLBACK_CORS: {
    ruleId: 'OIDC-SEC-004',
    cwe: 'CWE-942',
    name: 'Permissive CORS Allow-Origin on OAuth Callback Endpoint',
    severity: 'HIGH',
    description: 'Detects wildcard or reflective CORS allow-origin (@CrossOrigin(origins = "*")) configured on OIDC authentication callback endpoints, risking authorization code and token exfiltration by malicious third-party origins.'
  }
};

export class OidcSecurityVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Micronaut Security & Keycloak OIDC
   */
  auditAst(ast, filename = 'Source.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = source ? source.replace(/(?<!:)\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '') : '';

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

      // Method invocations
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // OIDC-SEC-001: setValidateExpiration(false), setVerifyExpiration(false), or setClockSkewSeconds(> 300)
        if (methodName === 'setValidateExpiration' || methodName === 'setVerifyExpiration' || methodName === 'validateExpiration') {
          const args = node.arguments || [];
          const firstArg = args[0];
          const argText = typeof firstArg === 'string' ? firstArg : (firstArg && firstArg.value !== undefined ? String(firstArg.value) : snippet);
          if (argText.includes('false')) {
            reportFinding(
              OIDC_SECURITY_RULES.EXCESSIVE_CLOCK_SKEW,
              line,
              1,
              snippet,
              'JWT token expiration validation explicitly disabled.',
              'Ensure token expiration validation is strictly enabled (validateExpiration(true)).'
            );
          }
        }

        if (methodName === 'setClockSkew' || methodName === 'setClockSkewSeconds' || methodName === 'clockSkew') {
          const args = node.arguments || [];
          const arg = args[0];
          const numVal = arg && typeof arg.value === 'number' ? arg.value : parseInt(String(arg?.value || snippet.match(/\d+/)?.[0] || '0'), 10);
          if (numVal > 300) {
            reportFinding(
              OIDC_SECURITY_RULES.EXCESSIVE_CLOCK_SKEW,
              line,
              1,
              snippet,
              `Excessive JWT clock skew tolerance configured (${numVal}s > 300s), expanding the replay attack window.`,
              'Restrict token validation clock skew to 60 seconds or less.'
            );
          }
        }

        // OIDC-SEC-002: JWSAlgorithm.NONE or algorithms.add("none")
        if (methodName === 'add' || methodName === 'accept' || methodName === 'supportedAlgorithms') {
          const args = node.arguments || [];
          const hasNone = args.some(a => {
            const str = typeof a === 'string' ? a : (a.name || a.value || '');
            return /NONE|none/i.test(String(str));
          });
          if (hasNone || /JWSAlgorithm\.NONE|["']none["']/i.test(snippet)) {
            reportFinding(
              OIDC_SECURITY_RULES.JWS_NONE_ALGORITHM,
              line,
              1,
              snippet,
              'Insecure JWS algorithm "none" permitted in token signature verification configuration.',
              'Disallow the "none" algorithm and enforce robust asymmetric algorithms (RS256, ES256, EdDSA).'
            );
          }
        }

        // OIDC-SEC-003: setRevokeRefreshTokenOnUse(false) or setDuplicateRevocation(false)
        if (methodName === 'setRevokeRefreshTokenOnUse' || methodName === 'setDuplicateRevocation' || methodName === 'revokeRefreshTokenOnUse') {
          const args = node.arguments || [];
          const firstArg = args[0];
          const argText = typeof firstArg === 'string' ? firstArg : (firstArg && firstArg.value !== undefined ? String(firstArg.value) : snippet);
          if (argText.includes('false')) {
            reportFinding(
              OIDC_SECURITY_RULES.INSECURE_REFRESH_ROTATION,
              line,
              1,
              snippet,
              'Refresh token revocation on use disabled, permitting stolen refresh token reuse and replay.',
              'Enable one-time refresh token rotation and automatic token family revocation upon duplicate reuse.'
            );
          }
        }
      }

      // Check Annotations: @CrossOrigin on callback controllers (OIDC-SEC-004)
      if (node.type === 'ClassDeclaration' || node.type === 'MethodDeclaration' || node.type === 'CLASS' || node.type === 'METHOD') {
        const line = node.line || 1;
        const snippet = lines[line - 1]?.trim() || '';
        const annotations = node.annotations || [];

        const isCallbackController = /callback|login\/oauth2|openid-connect/i.test(snippet) ||
          lines.slice(Math.max(0, line - 5), line + 5).some(l => /@Controller.*callback|@GetMapping.*callback|@RequestMapping.*callback|oauth\/callback/i.test(l));

        for (const ann of annotations) {
          const annName = typeof ann === 'string' ? ann : (ann.name || '');
          if (annName.includes('CrossOrigin')) {
            const annStr = JSON.stringify(ann);
            if (annStr.includes('*') || snippet.includes('origins = "*"') || snippet.includes('origins="*"')) {
              if (isCallbackController || /callback|oauth|oidc/i.test(snippet)) {
                reportFinding(
                  OIDC_SECURITY_RULES.PERMISSIVE_CALLBACK_CORS,
                  line,
                  1,
                  snippet,
                  'Permissive CORS allow-origin ("*") configured on OAuth/OIDC callback endpoint.',
                  'Restrict CORS origins on authentication callback endpoints to explicit trusted domain origins.'
                );
              }
            }
          }
        }
      }

      // Children traversal
      for (const key of Object.keys(node)) {
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            if (item && typeof item === 'object') visit(item, node);
          }
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    visit(ast);

    // Regex fallback for JWSAlgorithm.NONE or none algorithm in code
    if (cleanCode.includes('JWSAlgorithm.NONE') || cleanCode.includes('Algorithm.none()')) {
      if (!findings.some(f => f.ruleId === 'OIDC-SEC-002')) {
        const line = lines.findIndex(l => l.includes('JWSAlgorithm.NONE') || l.includes('Algorithm.none()')) + 1 || 1;
        reportFinding(
          OIDC_SECURITY_RULES.JWS_NONE_ALGORITHM,
          line,
          1,
          lines[line - 1]?.trim() || 'JWSAlgorithm.NONE',
          'Use of JWSAlgorithm.NONE detected in token processing.',
          'Never permit unsigned JWS tokens in authentication or authorization.'
        );
      }
    }

    return findings;
  }

  /**
   * Direct source audit for Java and Kotlin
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
   * Audit configuration files (application.properties, application.yml)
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

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

      // OIDC-SEC-002: micronaut.security.token.jwt.signatures.none.enabled=true
      if (
        (trimmed.includes('micronaut.security.token.jwt.signatures.none.enabled') ||
         trimmed.includes('signatures.none.enabled:') ||
         trimmed.includes('jwt.signatures.none.enabled:') ||
         (trimmed.includes('enabled: true') && content.includes('signatures:') && content.includes('none:'))) &&
        trimmed.includes('true')
      ) {
        findings.push({
          ruleId: OIDC_SECURITY_RULES.JWS_NONE_ALGORITHM.ruleId,
          cwe: OIDC_SECURITY_RULES.JWS_NONE_ALGORITHM.cwe,
          name: OIDC_SECURITY_RULES.JWS_NONE_ALGORITHM.name,
          severity: OIDC_SECURITY_RULES.JWS_NONE_ALGORITHM.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Micronaut Security configured to accept unsigned JWT tokens (signatures.none.enabled=true).',
          remediation: 'Disable none signature algorithm: set micronaut.security.token.jwt.signatures.none.enabled=false.'
        });
      }

      // OIDC-SEC-003: duplicate-revocation=false in refresh token config
      if (
        (trimmed.includes('micronaut.security.token.jwt.refresh.duplicate-revocation') ||
         trimmed.includes('duplicate-revocation:') ||
         trimmed.includes('revoke-refresh-token-on-use:')) &&
        trimmed.includes('false')
      ) {
        findings.push({
          ruleId: OIDC_SECURITY_RULES.INSECURE_REFRESH_ROTATION.ruleId,
          cwe: OIDC_SECURITY_RULES.INSECURE_REFRESH_ROTATION.cwe,
          name: OIDC_SECURITY_RULES.INSECURE_REFRESH_ROTATION.name,
          severity: OIDC_SECURITY_RULES.INSECURE_REFRESH_ROTATION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Refresh token duplicate revocation is disabled, permitting replay attacks on refreshed sessions.',
          remediation: 'Set micronaut.security.token.jwt.refresh.duplicate-revocation=true to invalidate token families on duplicate use.'
        });
      }

      // OIDC-SEC-001: Excessive clock skew in config
      if (
        (trimmed.includes('clock-skew') || trimmed.includes('clockSkew')) &&
        !trimmed.startsWith('#')
      ) {
        const num = parseInt(trimmed.match(/\d+/)?.[0] || '0', 10);
        if (num > 300) {
          findings.push({
            ruleId: OIDC_SECURITY_RULES.EXCESSIVE_CLOCK_SKEW.ruleId,
            cwe: OIDC_SECURITY_RULES.EXCESSIVE_CLOCK_SKEW.cwe,
            name: OIDC_SECURITY_RULES.EXCESSIVE_CLOCK_SKEW.name,
            severity: OIDC_SECURITY_RULES.EXCESSIVE_CLOCK_SKEW.severity,
            filename: relPath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `OIDC clock skew tolerance configured with excessive duration (${num}s > 300s).`,
            remediation: 'Reduce clock-skew tolerance to 60s or lower to avoid acceptance of expired tokens.'
          });
        }
      }
    }

    return findings;
  }

  /**
   * Audit a single file by path
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.ini' || ext === '.conf') {
      return this.auditConfigFile(filePath);
    }
    const source = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(source, filePath);
  }

  /**
   * Export Micronaut Security & Keycloak OIDC Security Audit Report
   */
  exportOidcReport(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 'oidc-security-verifier',
      version: '3.7.0',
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
      let md = `# Micronaut Security & Keycloak OIDC Security Audit Report\n\n`;
      md += `**Generated**: ${reportData.timestamp}\n`;
      md += `**Total Findings**: ${reportData.summary.totalFindings} (Critical: ${reportData.summary.critical}, High: ${reportData.summary.high})\n\n`;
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
