// Role: Zero-Trust SPIFFE/SPIRE Workload Identity & mTLS SAN Verifier
// Flow: Inspect Java/Kotlin AST and SPIRE/mTLS configuration files -> detect missing SPIFFE ID checks, wildcard SAN acceptance, stale trust bundle rotation, JWT-SVID audience bypass, and plaintext channel fallbacks -> generate actionable security findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering SPIFFE X.509 SVID, JWT SVID, SPIRE Agent Workload API, and Spring / gRPC mTLS integrations

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const SPIFFE_SECURITY_RULES = {
  MISSING_SPIFFE_ID_VALIDATION: {
    ruleId: 'SPIFFE-SEC-001',
    cwe: 'CWE-295',
    name: 'Missing / Insecure SPIFFE Workload Identity Validation & Wildcard SAN Acceptance',
    severity: 'CRITICAL',
    description: 'Detects mTLS or SSLContext trust managers that fail to validate client/server SPIFFE IDs, accept wildcard Subject Alternative Names (SANs), or accept arbitrary peer identities without trust domain or path verification.'
  },
  STALE_TRUST_BUNDLE_ROTATION: {
    ruleId: 'SPIFFE-SEC-002',
    cwe: 'CWE-297',
    name: 'Static / Missing SPIRE Trust Bundle Rotation & Stale Workload SVID Caching',
    severity: 'HIGH',
    description: 'Detects hardcoded X.509 SVID credentials or static KeyManager/TrustManager initialization lacking dynamic SPIRE Agent Workload API integration (watchX509Context / X509Source), preventing automated certificate and trust bundle rotation.'
  },
  JWT_SVID_AUDIENCE_BYPASS: {
    ruleId: 'SPIFFE-SEC-003',
    cwe: 'CWE-287',
    name: 'JWT-SVID Audience Constraint Bypass & Missing Claims Verification',
    severity: 'HIGH',
    description: 'Detects JWT-SVID token validation routines that omit audience (aud) constraint checking, accept unconstrained wildcards, or skip token expiration and trust domain verification.'
  },
  PLAINTEXT_CHANNEL_FALLBACK: {
    ruleId: 'SPIFFE-SEC-004',
    cwe: 'CWE-300',
    name: 'Plaintext Fallback on SPIFFE Workload API Channel Failure',
    severity: 'HIGH',
    description: 'Detects exception handling routines where failure in SPIFFE Workload API or mTLS negotiation silently degrades communication to insecure plaintext channels or unauthenticated fallbacks.'
  }
};

const SPIFFE_URI_REGEX = /^spiffe:\/\/([a-zA-Z0-9._-]+)(\/[a-zA-Z0-9._\-\/]+)?$/;
const PERMISSIVE_SAN_PATTERN = /(?:spiffe:\/\/\*|spiffe:\/\/[^/]+\/\*|\.\*|\*\.[a-zA-Z0-9.-]+)/i;

export class SpiffeWorkloadVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for SPIFFE/SPIRE workload identity routines
   * @param {object} ast AST root node
   * @param {string} filename Source file path
   * @param {string} source Source code content
   * @returns {Array<object>} Detected SPIFFE security findings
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

      // Rule SPIFFE-SEC-001: Missing SPIFFE ID validation in TrustManager / Endpoint check
      if (node.type === 'TypeDeclaration' || node.type === 'ClassDeclaration' || node.type === 'ClassDef' || node.type === ASTNodeType.CLASS_DECLARATION) {
        const implementsList = node.implements || node.interfaces || [];
        const isTrustManager = implementsList.some(i => 
          typeof i === 'string' && (i.includes('X509TrustManager') || i.includes('X509ExtendedTrustManager'))
        );

        const methodList = Array.isArray(node.methods) ? node.methods : (Array.isArray(node.body) ? node.body : []);
        if (isTrustManager && methodList.length > 0) {
          for (const member of methodList) {
            if ((member.type === 'MethodDeclaration' || member.name) && (member.name === 'checkServerTrusted' || member.name === 'checkClientTrusted')) {
              const bodyStmts = member.body?.statements || member.body || [];
              const bodyStr = JSON.stringify(bodyStmts);
              // Check if body is empty or returns without inspecting SAN / SpiffeId
              const hasSpiffeCheck = bodyStr.includes('SpiffeId') || bodyStr.includes('getSubjectAlternativeNames') || bodyStr.includes('spiffe:');
              if (!hasSpiffeCheck && (Array.isArray(bodyStmts) && bodyStmts.length <= 1)) {
                const line = member.line || node.line || 1;
                reportFinding(
                  SPIFFE_SECURITY_RULES.MISSING_SPIFFE_ID_VALIDATION,
                  line,
                  member.col || 1,
                  lines[line - 1]?.trim() || `${member.name}(...)`,
                  `Custom TrustManager '${member.name}' accepts peer certificates without validating SPIFFE ID or Subject Alternative Name (SAN).`,
                  'Implement SpiffeId.parse() and verify that the peer SAN matches the expected SPIFFE Trust Domain and workload path.'
                );
              }
            }
          }
        }
      }

      // Rule SPIFFE-SEC-001: Wildcard SAN Acceptance in SpiffeIdMatcher / SSLParameters
      if (node.type === 'MethodInvocation' || node.type === 'MethodCall' || node.type === 'CallExpression') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || 1;
        const col = node.col || 1;

        if (methodName.includes('setEndpointIdentificationAlgorithm') || methodName === 'setEndpointIdentificationAlgorithm') {
          const args = node.arguments || node.args || [];
          if (args.length > 0) {
            const firstArg = args[0];
            const argText = JSON.stringify(firstArg);
            if (argText === 'null' || firstArg.value === null || firstArg.raw === 'null') {
              reportFinding(
                SPIFFE_SECURITY_RULES.MISSING_SPIFFE_ID_VALIDATION,
                line,
                col,
                lines[line - 1]?.trim() || `${methodName}(null)`,
                'SSLParameters.setEndpointIdentificationAlgorithm(null) disables standard hostname and SAN endpoint identification, leaving mTLS vulnerable to impersonation.',
                'Specify "HTTPS" or configure a dedicated SpiffeIdEndpointIdentificationAlgorithm validator.'
              );
            }
          }
        }

        // SpiffeId pattern check
        if (methodName.includes('of') || methodName.includes('parse') || methodName.includes('validate') || methodName.includes('matches')) {
          const args = node.arguments || node.args || [];
          for (const arg of args) {
            const strVal = arg.value || arg.raw || '';
            if (typeof strVal === 'string' && (strVal.includes('spiffe://*') || strVal.includes('spiffe://.*') || strVal === 'spiffe://')) {
              reportFinding(
                SPIFFE_SECURITY_RULES.MISSING_SPIFFE_ID_VALIDATION,
                line,
                col,
                lines[line - 1]?.trim() || `${methodName}(${strVal})`,
                `Permissive wildcard SPIFFE ID pattern '${strVal}' accepted. Arbitrary workloads in any trust domain can pass authentication.`,
                'Enforce strict Trust Domain verification (e.g. TrustDomain.of("example.org")) and specific workload paths.'
              );
            }
          }
        }

        // Rule SPIFFE-SEC-003: JWT-SVID Audience constraint bypass
        if (methodName === 'fetchJwtSvid' || methodName === 'parseJwtSvid' || methodName === 'validateJwtSvid' || methodName === 'parseToken') {
          const args = node.arguments || node.args || [];
          const argsStr = JSON.stringify(args);
          // If audience parameter is omitted or passed as null/empty
          if (args.length === 1 && !argsStr.includes('audience') && !argsStr.includes('aud')) {
            reportFinding(
              SPIFFE_SECURITY_RULES.JWT_SVID_AUDIENCE_BYPASS,
              line,
              col,
              lines[line - 1]?.trim() || `${methodName}(...)`,
              `JWT-SVID token validation via '${methodName}' called without mandatory audience constraint parameter.`,
              'Always provide target audience strings (e.g. fetchJwtSvid(source, "backend-service")) to prevent cross-service token replay attacks.'
            );
          }
        }

        // Rule SPIFFE-SEC-004: Plaintext Fallback
        if (methodName === 'usePlaintext' || methodName === 'insecure' || methodName === 'fallbackToInsecure') {
          reportFinding(
            SPIFFE_SECURITY_RULES.PLAINTEXT_CHANNEL_FALLBACK,
            line,
            col,
            lines[line - 1]?.trim() || `${methodName}()`,
            `Invocation of '${methodName}' configures unencrypted plaintext transport. If SPIFFE/mTLS negotiation fails or is bypassed, sensitive data travels in the clear.`,
            'Enforce TLS with mTLS credentials; do not provide automatic fallback to plaintext channels.'
          );
        }
      }

      // Rule SPIFFE-SEC-002: Static KeyStore or static certificate loading for SVID
      if (node.type === 'FieldDeclaration' || node.type === ASTNodeType.FIELD_DECLARATION) {
        const isStatic = (node.modifiers && node.modifiers.includes('static')) || node.isStatic;
        const fType = node.fieldType || '';
        const fName = node.name || '';
        const line = node.line || 1;
        const col = node.col || 1;

        if (isStatic && (fType.includes('X509Certificate') || fType.includes('KeyStore') || fType.includes('SslContext')) &&
            !fType.includes('Source') && !fType.includes('Watcher') && !fType.includes('Supplier')) {
          const initStr = JSON.stringify(node.initializer || node.value || '');
          if (initStr.includes('.crt') || initStr.includes('.pem') || initStr.includes('.p12') || initStr.includes('svid')) {
            reportFinding(
              SPIFFE_SECURITY_RULES.STALE_TRUST_BUNDLE_ROTATION,
              line,
              col,
              lines[line - 1]?.trim() || `static ${fType} ${fName}`,
              `Static SVID certificate/keystore field '${fName}' loaded from static file. Static caching prevents automated SVID rotation and leads to outage or vulnerability upon certificate expiry.`,
              'Connect to the SPIRE Workload API using SpiffeWorkloadApiClient / X509Source to dynamically receive rotating SVIDs and trust bundles.'
            );
          }
        }
      }

      // Check CatchClause for silent fallback to plaintext
      if (node.type === 'CatchClause' || node.type === 'TryStatement') {
        const catchBlocks = node.catchClauses || (node.handler ? [node.handler] : []);
        for (const cb of catchBlocks) {
          const paramType = cb.param?.paramType || cb.param?.type || cb.exceptionType || '';
          const cbStr = JSON.stringify(cb.body || '');
          if ((paramType.includes('Spiffe') || paramType.includes('Svid') || paramType.includes('SSL') || paramType.includes('Cert')) &&
              (cbStr.includes('usePlaintext') || cbStr.includes('setTrustAll') || cbStr.includes('ALLOW_ALL') || cbStr.includes('fallback'))) {
            const line = cb.line || node.line || 1;
            reportFinding(
              SPIFFE_SECURITY_RULES.PLAINTEXT_CHANNEL_FALLBACK,
              line,
              cb.col || 1,
              lines[line - 1]?.trim() || `catch (${paramType})`,
              `Catch block traps SPIFFE/mTLS exception '${paramType}' and degrades security to plaintext or unverified transport.`,
              'Fail closed upon SPIFFE workload authentication errors; do not fallback to insecure communication.'
            );
          }
        }
      }

      // Recurse children
      for (const key of Object.keys(node)) {
        if (key === 'parent') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const child of val) {
            visit(child, node);
          }
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    visit(ast);
    return findings;
  }

  /**
   * Audit SPIRE Agent / Server configuration files (e.g. agent.conf, server.conf, spiffe.conf, yaml)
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

      // Check for hardcoded join token in config
      if (/join_token\s*=\s*["'][a-zA-Z0-9_\-]+["']/i.test(trimmed)) {
        findings.push({
          ruleId: SPIFFE_SECURITY_RULES.MISSING_SPIFFE_ID_VALIDATION.ruleId,
          cwe: SPIFFE_SECURITY_RULES.MISSING_SPIFFE_ID_VALIDATION.cwe,
          name: SPIFFE_SECURITY_RULES.MISSING_SPIFFE_ID_VALIDATION.name,
          severity: 'HIGH',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Static join_token hardcoded in SPIRE agent configuration file. Exposes node attestation secret.',
          remediation: 'Use dynamic one-time join tokens or automated NodeAttestors (e.g. AWS IID, GCP IIT, K8s PSAT).'
        });
      }

      // Check for insecure socket permissions (e.g. 0777 or world-writable)
      if (/socket_path\s*=.*(?:tmp|world)/i.test(trimmed) && /0777/i.test(trimmed)) {
        findings.push({
          ruleId: SPIFFE_SECURITY_RULES.MISSING_SPIFFE_ID_VALIDATION.ruleId,
          cwe: 'CWE-276',
          name: 'Insecure SPIRE Agent Socket Permissions',
          severity: 'CRITICAL',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'SPIRE Agent Workload API socket configured with world-accessible permissions (0777). Any local OS process can impersonate workloads.',
          remediation: 'Restrict socket permissions to 0700 or dedicated service group (e.g. 0770).'
        });
      }

      // Check for disabled trust bundle rotation or infinite bundle lifetime
      if (/bundle_ttl\s*=\s*["']0[smhd]?["']/i.test(trimmed) || /allow_stale\s*=\s*true/i.test(trimmed)) {
        findings.push({
          ruleId: SPIFFE_SECURITY_RULES.STALE_TRUST_BUNDLE_ROTATION.ruleId,
          cwe: SPIFFE_SECURITY_RULES.STALE_TRUST_BUNDLE_ROTATION.cwe,
          name: SPIFFE_SECURITY_RULES.STALE_TRUST_BUNDLE_ROTATION.name,
          severity: 'HIGH',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Trust bundle TTL disabled or allow_stale set to true. Prevents proactive certificate rotation and revocation enforcement.',
          remediation: 'Set bundle_ttl to a finite window (e.g. "24h") and disable allow_stale.'
        });
      }

      // Check for permissive audience in JWT config
      if (/audience\s*=\s*\[?\s*["']\*["']\s*\]?/i.test(trimmed) || /skip_audience_check\s*=\s*true/i.test(trimmed)) {
        findings.push({
          ruleId: SPIFFE_SECURITY_RULES.JWT_SVID_AUDIENCE_BYPASS.ruleId,
          cwe: SPIFFE_SECURITY_RULES.JWT_SVID_AUDIENCE_BYPASS.cwe,
          name: SPIFFE_SECURITY_RULES.JWT_SVID_AUDIENCE_BYPASS.name,
          severity: 'CRITICAL',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'JWT-SVID validation configured with wildcard audience (*) or skip_audience_check=true.',
          remediation: 'Explicitly configure expected audience strings matching consuming services.'
        });
      }

      // Check for plaintext fallback in gRPC / proxy config
      if (/insecure\s*:\s*true/i.test(trimmed) || /fallback_plaintext\s*=\s*true/i.test(trimmed)) {
        findings.push({
          ruleId: SPIFFE_SECURITY_RULES.PLAINTEXT_CHANNEL_FALLBACK.ruleId,
          cwe: SPIFFE_SECURITY_RULES.PLAINTEXT_CHANNEL_FALLBACK.cwe,
          name: SPIFFE_SECURITY_RULES.PLAINTEXT_CHANNEL_FALLBACK.name,
          severity: 'HIGH',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'SPIRE/mTLS proxy configures fallback_plaintext or insecure mode.',
          remediation: 'Remove insecure fallback; enforce strict mTLS encryption.'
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
   * Heuristic regex scanner
   */
  _fallbackRegexAudit(source, filename = 'Source.java') {
    const findings = [];
    const lines = source.split(/\r?\n/);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      if (/setEndpointIdentificationAlgorithm\s*\(\s*null\s*\)/.test(trimmed)) {
        findings.push({
          ruleId: SPIFFE_SECURITY_RULES.MISSING_SPIFFE_ID_VALIDATION.ruleId,
          cwe: SPIFFE_SECURITY_RULES.MISSING_SPIFFE_ID_VALIDATION.cwe,
          name: SPIFFE_SECURITY_RULES.MISSING_SPIFFE_ID_VALIDATION.name,
          severity: 'CRITICAL',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'SSLParameters.setEndpointIdentificationAlgorithm(null) disables endpoint identification and SPIFFE SAN checks.',
          remediation: 'Configure proper endpoint validation with SpiffeId verification.'
        });
      }

      if (/fetchJwtSvid\s*\([^,)]+\)/.test(trimmed) && !trimmed.includes('audience')) {
        findings.push({
          ruleId: SPIFFE_SECURITY_RULES.JWT_SVID_AUDIENCE_BYPASS.ruleId,
          cwe: SPIFFE_SECURITY_RULES.JWT_SVID_AUDIENCE_BYPASS.cwe,
          name: SPIFFE_SECURITY_RULES.JWT_SVID_AUDIENCE_BYPASS.name,
          severity: 'HIGH',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'fetchJwtSvid called without target audience parameter.',
          remediation: 'Supply explicit audience string to prevent token forwarding attacks.'
        });
      }

      if (/usePlaintext\s*\(\s*\)/.test(trimmed) && (source.includes('spiffe') || source.includes('mTLS') || source.includes('Spiffe'))) {
        findings.push({
          ruleId: SPIFFE_SECURITY_RULES.PLAINTEXT_CHANNEL_FALLBACK.ruleId,
          cwe: SPIFFE_SECURITY_RULES.PLAINTEXT_CHANNEL_FALLBACK.cwe,
          name: SPIFFE_SECURITY_RULES.PLAINTEXT_CHANNEL_FALLBACK.name,
          severity: 'HIGH',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'gRPC or HTTP channel configured with usePlaintext() in a SPIFFE/mTLS context.',
          remediation: 'Enforce mTLS using SpiffeChannelCredentials.'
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
    if (options.spiffeConfig && fs.existsSync(options.spiffeConfig)) {
      findings.push(...this.auditConfig(options.spiffeConfig));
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
          } else if (lower.endsWith('.conf') || lower.endsWith('.yaml') || lower.endsWith('.yml')) {
            if (lower.includes('spire') || lower.includes('spiffe') || lower.includes('agent') || lower.includes('server')) {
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
  exportSpiffeReport(findings, outputPath, format = 'json') {
    if (!outputPath) return;
    const resolvedPath = path.resolve(process.cwd(), outputPath);
    const parentDir = path.dirname(resolvedPath);
    if (!fs.existsSync(parentDir)) {
      fs.mkdirSync(parentDir, { recursive: true });
    }

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = '# Zero-Trust SPIFFE/SPIRE Workload Identity & mTLS Audit Report\n\n';
      md += `**Date:** ${new Date().toISOString()}\n`;
      md += `**Total Findings:** ${findings.length}\n\n`;

      if (findings.length === 0) {
        md += 'No SPIFFE/SPIRE workload identity or mTLS security issues detected.\n';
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
        subsystem: 'spiffe-workload-verifier',
        version: '2.7.0',
        timestamp: new Date().toISOString(),
        totalFindings: findings.length,
        findings
      };
      fs.writeFileSync(resolvedPath, JSON.stringify(jsonReport, null, 2), 'utf8');
    }
  }
}
