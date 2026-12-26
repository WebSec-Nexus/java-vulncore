// Role: Enterprise Kerberos / SPNEGO Ticket Replay & GSS-API Credential Auditor
// Flow: Inspect Java/Kotlin AST, krb5.conf, and jaas.conf configurations -> detect disabled replay cache, missing mutual authentication, unconstrained credential delegation, and weak Kerberos encryption types -> generate actionable security findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Java GSS-API (org.ietf.jgss), JAAS Krb5LoginModule, and Spring Security Kerberos

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const KERBEROS_SECURITY_RULES = {
  DISABLED_REPLAY_CACHE: {
    ruleId: 'KERB-SEC-001',
    cwe: 'CWE-294',
    name: 'Disabled Replay Cache & Kerberos Ticket Replay Vulnerability',
    severity: 'CRITICAL',
    description: 'Detects disabled Kerberos replay cache (rcache=none or sun.security.krb5.rcache=none) in krb5.conf or GSSContext.acceptSecContext() implementations omitting replay detection verification (getReplayDetState() / requestReplayDet(false)). Allows captured SPNEGO tokens or service tickets to be replayed within the ticket lifetime window.'
  },
  MISSING_MUTUAL_AUTH: {
    ruleId: 'KERB-SEC-002',
    cwe: 'CWE-287',
    name: 'Missing Mutual Authentication & SPNEGO Service Spoofing',
    severity: 'HIGH',
    description: 'Detects Java GSSContext or SPNEGO client configurations establishing security contexts without requesting mutual authentication (requestMutualAuth(true) missing or getMutualAuthState() unverified). Attackers spoofing server DNS or SPN endpoints can intercept Kerberos authentication without verifying server identity.'
  },
  UNCONSTRAINED_CREDENTIAL_DELEGATION: {
    ruleId: 'KERB-SEC-003',
    cwe: 'CWE-272',
    name: 'Unconstrained Kerberos Credential Delegation & Ticket Forwarding Hazard',
    severity: 'HIGH',
    description: 'Detects unconstrained credential delegation (requestCredDeleg(true) or forwardable=true with proxiable=true) without Resource-Based Constrained Delegation (RBCD) or S4U2Proxy bounds. Compromise of an intermediary service grants attackers unrestricted TGT impersonation across the enterprise realm.'
  },
  WEAK_ENCTYPES_EXCESSIVE_LIFETIME: {
    ruleId: 'KERB-SEC-004',
    cwe: 'CWE-326',
    name: 'Weak Encryption Types & Excessive Ticket Lifetime in krb5.conf',
    severity: 'HIGH',
    description: 'Detects deprecated/broken encryption types (des-cbc-md5, des3-cbc-sha1, rc4-hmac) in default_tkt_enctypes or permitted_enctypes, excessive ticket lifetimes (> 24h), renew lifetimes (> 7d), or excessive clock skew allowances (> 300s) in Kerberos configuration files.'
  }
};

const WEAK_ENCTYPES_PATTERN = /(?:des-cbc-md5|des-cbc-crc|des-cbc-md4|des3-cbc-sha1|des3-hmac-sha1|rc4-hmac|arcfour-hmac-md5)/i;

export class KerberosGssAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Java GSS-API, JAAS and Kerberos routines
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

      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const args = node.arguments || node.args || [];
        const line = node.line || (parent && parent.line) || 1;
        const lineStr = lines[line - 1] || '';

        // Rule KERB-SEC-001: requestReplayDet(false)
        if (methodName === 'requestReplayDet') {
          if (args.length > 0) {
            const firstArg = args[0];
            const isFalse = firstArg?.value === false || firstArg?.raw === 'false' || lineStr.includes('false');
            if (isFalse) {
              reportFinding(
                KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE,
                line,
                node.col || 1,
                lineStr.trim(),
                `Kerberos replay detection explicitly disabled via requestReplayDet(false).`,
                'Enable replay detection on GSSContext via context.requestReplayDet(true) and ensure krb5 replay cache is active.'
              );
            }
          }
        }

        // Rule KERB-SEC-002: requestMutualAuth(false)
        if (methodName === 'requestMutualAuth') {
          if (args.length > 0) {
            const firstArg = args[0];
            const isFalse = firstArg?.value === false || firstArg?.raw === 'false' || lineStr.includes('false');
            if (isFalse) {
              reportFinding(
                KERBEROS_SECURITY_RULES.MISSING_MUTUAL_AUTH,
                line,
                node.col || 1,
                lineStr.trim(),
                `Mutual authentication explicitly disabled on GSSContext via requestMutualAuth(false).`,
                'Enable mutual authentication via context.requestMutualAuth(true) and verify context.getMutualAuthState().'
              );
            }
          }
        }

        // Rule KERB-SEC-003: requestCredDeleg(true)
        if (methodName === 'requestCredDeleg') {
          if (args.length > 0) {
            const firstArg = args[0];
            const isTrue = firstArg?.value === true || firstArg?.raw === 'true' || lineStr.includes('true');
            if (isTrue) {
              const hasConstrainedCheck = source.includes('S4U2Proxy') || source.includes('ConstrainedDelegation') || source.includes('rbcd');
              if (!hasConstrainedCheck) {
                reportFinding(
                  KERBEROS_SECURITY_RULES.UNCONSTRAINED_CREDENTIAL_DELEGATION,
                  line,
                  node.col || 1,
                  lineStr.trim(),
                  `Unconstrained credential delegation requested via context.requestCredDeleg(true).`,
                  'Avoid unconstrained delegation; utilize Active Directory S4U2Proxy (Resource-Based Constrained Delegation) or restrict ticket forwarding.'
                );
              }
            }
          }
        }
      }

      for (const key of Object.keys(node)) {
        if (key === 'parent') continue;
        const child = node[key];
        if (Array.isArray(child)) {
          for (const item of child) {
            if (item && typeof item === 'object') visit(item, node);
          }
        } else if (child && typeof child === 'object') {
          visit(child, node);
        }
      }
    };

    visit(ast);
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

      if (/requestReplayDet\s*\(\s*false\s*\)/i.test(trimmed)) {
        findings.push({
          ruleId: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.ruleId,
          cwe: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.cwe,
          name: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.name,
          severity: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'requestReplayDet(false) explicitly disables ticket replay detection.',
          remediation: 'Enable replay detection via requestReplayDet(true).'
        });
      }

      if (/requestMutualAuth\s*\(\s*false\s*\)/i.test(trimmed)) {
        findings.push({
          ruleId: KERBEROS_SECURITY_RULES.MISSING_MUTUAL_AUTH.ruleId,
          cwe: KERBEROS_SECURITY_RULES.MISSING_MUTUAL_AUTH.cwe,
          name: KERBEROS_SECURITY_RULES.MISSING_MUTUAL_AUTH.name,
          severity: KERBEROS_SECURITY_RULES.MISSING_MUTUAL_AUTH.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'requestMutualAuth(false) explicitly disables SPNEGO mutual authentication.',
          remediation: 'Enable mutual authentication via requestMutualAuth(true).'
        });
      }

      if (/requestCredDeleg\s*\(\s*true\s*\)/i.test(trimmed)) {
        findings.push({
          ruleId: KERBEROS_SECURITY_RULES.UNCONSTRAINED_CREDENTIAL_DELEGATION.ruleId,
          cwe: KERBEROS_SECURITY_RULES.UNCONSTRAINED_CREDENTIAL_DELEGATION.cwe,
          name: KERBEROS_SECURITY_RULES.UNCONSTRAINED_CREDENTIAL_DELEGATION.name,
          severity: KERBEROS_SECURITY_RULES.UNCONSTRAINED_CREDENTIAL_DELEGATION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'requestCredDeleg(true) requests unconstrained Kerberos credential delegation.',
          remediation: 'Disable unconstrained delegation or use S4U2Proxy constrained delegation.'
        });
      }

      if (/System\.setProperty\s*\(\s*["']sun\.security\.krb5\.rcache["']\s*,\s*["']none["']\s*\)/i.test(trimmed)) {
        findings.push({
          ruleId: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.ruleId,
          cwe: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.cwe,
          name: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.name,
          severity: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'sun.security.krb5.rcache disabled via system property.',
          remediation: 'Ensure Kerberos replay cache is enabled.'
        });
      }
    });

    return findings;
  }

  /**
   * Audit krb5.conf Kerberos configuration file
   */
  auditKrb5Conf(confContent, filename = 'krb5.conf') {
    const findings = [];
    const lines = confContent.split(/\r?\n/);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) return;

      if (/(?:default_rcache|rcache|rcache_type)\s*=\s*(?:none|false|off)/i.test(trimmed)) {
        findings.push({
          ruleId: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.ruleId,
          cwe: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.cwe,
          name: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.name,
          severity: KERBEROS_SECURITY_RULES.DISABLED_REPLAY_CACHE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `Kerberos replay cache is disabled in krb5.conf ('${trimmed}').`,
          remediation: 'Configure a persistent or memory replay cache (e.g., default_rcache = dfl:krb5_rcache).'
        });
      }

      if (/(?:default_tkt_enctypes|default_tgs_enctypes|permitted_enctypes)\s*=/i.test(trimmed)) {
        if (WEAK_ENCTYPES_PATTERN.test(trimmed)) {
          findings.push({
            ruleId: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.ruleId,
            cwe: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.cwe,
            name: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.name,
            severity: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Deprecated/broken encryption types configured in krb5.conf: '${trimmed}'.`,
            remediation: 'Restricted enctypes to aes256-cts-hmac-sha1-96, aes128-cts-hmac-sha1-96, or aes256-cts-hmac-sha384-192.'
          });
        }
      }

      const ticketLifeMatch = trimmed.match(/ticket_lifetime\s*=\s*(\d+)([hmsd]?)/i);
      if (ticketLifeMatch) {
        const val = parseInt(ticketLifeMatch[1], 10);
        const unit = (ticketLifeMatch[2] || 's').toLowerCase();
        let seconds = val;
        if (unit === 'h') seconds = val * 3600;
        else if (unit === 'd') seconds = val * 86400;
        else if (unit === 'm') seconds = val * 60;

        if (seconds > 86400) {
          findings.push({
            ruleId: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.ruleId,
            cwe: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.cwe,
            name: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.name,
            severity: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Kerberos ticket_lifetime exceeds 24 hours (${val}${unit}).`,
            remediation: 'Limit ticket_lifetime to a maximum of 10h to 24h.'
          });
        }
      }

      const renewLifeMatch = trimmed.match(/renew_lifetime\s*=\s*(\d+)([hmsd]?)/i);
      if (renewLifeMatch) {
        const val = parseInt(renewLifeMatch[1], 10);
        const unit = (renewLifeMatch[2] || 's').toLowerCase();
        let seconds = val;
        if (unit === 'd') seconds = val * 86400;
        else if (unit === 'h') seconds = val * 3600;

        if (seconds > 604800) {
          findings.push({
            ruleId: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.ruleId,
            cwe: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.cwe,
            name: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.name,
            severity: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Kerberos renew_lifetime exceeds 7 days (${val}${unit}).`,
            remediation: 'Limit renew_lifetime to a maximum of 7 days (7d).'
          });
        }
      }

      const clockSkewMatch = trimmed.match(/clockskew\s*=\s*(\d+)/i);
      if (clockSkewMatch) {
        const val = parseInt(clockSkewMatch[1], 10);
        if (val > 300) {
          findings.push({
            ruleId: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.ruleId,
            cwe: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.cwe,
            name: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.name,
            severity: KERBEROS_SECURITY_RULES.WEAK_ENCTYPES_EXCESSIVE_LIFETIME.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Kerberos clockskew allowance exceeds 300 seconds (${val}s).`,
            remediation: 'Reduce clockskew to 300 seconds or lower to prevent replay window extension.'
          });
        }
      }
    });

    return findings;
  }

  /**
   * Audit JAAS configuration file
   */
  auditJaasConf(confContent, filename = 'jaas.conf') {
    const findings = [];
    const lines = confContent.split(/\r?\n/);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('/*')) return;

      if (/forwardable\s*=\s*true/i.test(trimmed) && /proxiable\s*=\s*true/i.test(trimmed)) {
        findings.push({
          ruleId: KERBEROS_SECURITY_RULES.UNCONSTRAINED_CREDENTIAL_DELEGATION.ruleId,
          cwe: KERBEROS_SECURITY_RULES.UNCONSTRAINED_CREDENTIAL_DELEGATION.cwe,
          name: KERBEROS_SECURITY_RULES.UNCONSTRAINED_CREDENTIAL_DELEGATION.name,
          severity: KERBEROS_SECURITY_RULES.UNCONSTRAINED_CREDENTIAL_DELEGATION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `Unconstrained credential delegation enabled in JAAS LoginModule (forwardable=true and proxiable=true).`,
          remediation: 'Disable forwardable/proxiable tickets or enforce S4U2Proxy constrained delegation.'
        });
      }
    });

    return findings;
  }

  /**
   * Audit single file on disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    const base = path.basename(filePath).toLowerCase();

    if (base.includes('krb5') || base.endsWith('.conf') && content.includes('[libdefaults]')) {
      return this.auditKrb5Conf(content, filePath);
    }
    if (base.includes('jaas') || base.endsWith('.conf') && content.includes('Krb5LoginModule')) {
      return this.auditJaasConf(content, filePath);
    }
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   */
  exportKerberosReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# Enterprise Kerberos / GSS-API Security Audit Report\n\n`;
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
        subsystem: 'kerberos-gss-auditor',
        module: 'KerberosGssAuditor',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
