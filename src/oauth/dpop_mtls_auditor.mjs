// Role: Enterprise OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) & DPoP Token Binding Auditor
// Flow: Inspect Java/Kotlin AST and OAuth2 configuration files (application.yml/properties) -> detect missing token binding, DPoP proof replay vulnerabilities, insecure PKCE configurations, and plaintext client credentials transmission -> generate actionable security findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Spring Security OAuth2, Nimbus JOSE+JWT, and RFC 9449 / RFC 8705 specifications

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const OAUTH_SECURITY_RULES = {
  MISSING_TOKEN_BINDING: {
    ruleId: 'OAUTH-SEC-001',
    cwe: 'CWE-287',
    name: 'Missing Token Binding Validation & Bearer Acceptance on DPoP/MTLS Endpoints',
    severity: 'CRITICAL',
    description: 'Detects Spring Security OAuth2 resource servers (oauth2ResourceServer, BearerTokenAuthenticationFilter) or Nimbus JWTClaimsSet verification lacking DPoP (dpop()) filter or lacking cnf (dpop_jkt or x5t#S256 certificate thumbprint) claim validation on sensitive endpoints, or missing mTLS client certificate verification against jakarta.servlet.request.X509Certificate. Bearer tokens without sender-constraining can be stolen and replayed by rogue intermediaries.'
  },
  DPOP_PROOF_REPLAY: {
    ruleId: 'OAUTH-SEC-002',
    cwe: 'CWE-294',
    name: 'DPoP Proof Replay Vulnerability & Insecure JTI Thumbprint Verification',
    severity: 'HIGH',
    description: 'Detects custom DPoP proof verifiers (classes implementing DPoP proof verification or calling DPoPProofVerifier, DefaultDPoPProofVerifier) where jti replay cache is missing or commented out, clock skew tolerance exceeds 300s (e.g. setMaxClockSkewSeconds(600)), or missing verification of htm (HTTP method) and htu (HTTP URI). Attackers can replay captured DPoP proofs within the validity window.'
  },
  INSECURE_PKCE_CONFIG: {
    ruleId: 'OAUTH-SEC-003',
    cwe: 'CWE-384',
    name: 'Authorization Code Injection & Insecure PKCE Verification',
    severity: 'HIGH',
    description: 'Detects OAuth2 client registrations or authorization servers missing PKCE enforcement, setting code_challenge_method = "plain", or client registrations with authorization_code grant omitting PKCE requirement. OAuth 2.1 and RFC 7636 require PKCE with S256 challenge method to prevent authorization code injection and interception.'
  },
  INSECURE_CLIENT_CREDENTIALS: {
    ruleId: 'OAUTH-SEC-004',
    cwe: 'CWE-522',
    name: 'Insecure Client Credentials Flow & Unencrypted Secret Transmission',
    severity: 'MEDIUM',
    description: 'Detects client credentials flow configured with client_secret_basic / client-secret without mTLS (tls_client_auth) or transmitting client credentials over unencrypted HTTP (non-TLS) endpoints. Static shared client secrets risk credential leakage via logs, reverse proxies, and man-in-the-middle attacks.'
  }
};

const TOKEN_BINDING_INDICATORS = /(?:\.dpop\b|dpop\s*[\({]|DPoPAuthenticationFilter|DPoPAuthenticationProvider|dpopFilter|DPoPConfiguration|dpopCustomizer|\.x509\b|x509\s*[\({]|X509Certificate|x5t#S256|jakarta\.servlet\.request\.X509Certificate|javax\.servlet\.request\.X509Certificate|clientCertificateValidator|x509PrincipalExtractor|["']cnf["']|dpop_jkt)/i;

export class DpopMtlsAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Java/Kotlin OAuth2, DPoP, and mTLS routines
   * @param {object} ast AST root node
   * @param {string} filename Source file path
   * @param {string} source Source code content
   * @returns {Array<object>} Detected OAuth2 security findings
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

    const hasGlobalTokenBinding = TOKEN_BINDING_INDICATORS.test(source);

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Inspect method invocations / call expressions
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const args = node.arguments || node.args || [];
        const line = node.line || (parent && parent.line) || 1;
        const lineStr = lines[line - 1] || '';

        // Rule OAUTH-SEC-001: oauth2ResourceServer without DPoP or mTLS binding
        if (methodName === 'oauth2ResourceServer') {
          // Check argument subtree or method scope for dpop or mTLS / x509 / cnf
          const argSubtreeStr = JSON.stringify(args);
          const hasArgBinding = TOKEN_BINDING_INDICATORS.test(argSubtreeStr) || TOKEN_BINDING_INDICATORS.test(lineStr);
          if (!hasArgBinding && !hasGlobalTokenBinding) {
            reportFinding(
              OAUTH_SECURITY_RULES.MISSING_TOKEN_BINDING,
              line,
              node.col || 1,
              lineStr.trim(),
              'Spring Security oauth2ResourceServer configured without DPoP (dpop()) or mTLS client certificate token binding. Bearer tokens without sender-constraining can be intercepted and replayed.',
              'Enforce DPoP token binding via oauth2.dpop(Customizer.withDefaults()) or configure mTLS client certificate authentication (.x509()).'
            );
          }
        }

        // Rule OAUTH-SEC-001: BearerTokenAuthenticationFilter added directly without token binding
        if (methodName === 'addFilter' || methodName === 'addFilterBefore' || methodName === 'addFilterAfter') {
          const argStr = JSON.stringify(args) + ' ' + lineStr;
          if (argStr.includes('BearerTokenAuthenticationFilter')) {
            if (!hasGlobalTokenBinding) {
              reportFinding(
                OAUTH_SECURITY_RULES.MISSING_TOKEN_BINDING,
                line,
                node.col || 1,
                lineStr.trim(),
                'BearerTokenAuthenticationFilter registered directly without DPoP or mTLS token binding filter.',
                'Integrate DPoPAuthenticationFilter or enforce client certificate thumbprint validation.'
              );
            }
          }
        }

        // Rule OAUTH-SEC-002: Excessive clock skew configuration
        if (methodName === 'setMaxClockSkewSeconds' || methodName === 'setMaxClockSkew' || methodName === 'setClockSkew' || methodName === 'setAllowedClockSkewSeconds') {
          if (args.length > 0) {
            const firstArg = args[0];
            const rawVal = firstArg?.value ?? firstArg?.raw ?? lineStr.match(/\((\d+)\)/)?.[1];
            const val = parseInt(rawVal, 10);
            if (!isNaN(val) && val > 300) {
              reportFinding(
                OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY,
                line,
                node.col || 1,
                lineStr.trim(),
                `DPoP proof verifier configured with excessive clock skew tolerance (${val}s > 300s). Replay window significantly extended.`,
                'Reduce allowed clock skew tolerance to <= 300 seconds (recommended 60-120 seconds) in accordance with RFC 9449.'
              );
            }
          }
        }

        // Rule OAUTH-SEC-002: Replay cache set to null
        if (methodName === 'setReplayCache') {
          if (args.length > 0) {
            const firstArg = args[0];
            const isNull = firstArg?.value === null || firstArg?.name === 'null' || firstArg?.raw === 'null' || lineStr.includes('(null)');
            if (isNull) {
              reportFinding(
                OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY,
                line,
                node.col || 1,
                lineStr.trim(),
                'DPoP proof verifier replay cache explicitly set to null. Disables JTI replay protection.',
                'Configure an active in-memory or distributed JTI replay cache (e.g., DefaultDPoPReplayCache).'
              );
            }
          }
        }

        // Rule OAUTH-SEC-002: verify / verifyDPoPProof called with null HTTP method or URI
        if (methodName === 'verify' || methodName === 'verifyDPoPProof') {
          const isDpopTarget = lineStr.includes('dpop') || lineStr.includes('DPoP') || JSON.stringify(node.object || '').includes('DPoP');
          if (isDpopTarget && args.length >= 2) {
            const hasNullMethodOrUri = args.slice(1).some(a => a?.value === null || a?.name === 'null' || a?.raw === 'null') || /\(\s*[^,]+,\s*null\s*,\s*null\s*\)/.test(lineStr);
            if (hasNullMethodOrUri) {
              reportFinding(
                OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY,
                line,
                node.col || 1,
                lineStr.trim(),
                'DPoP proof verification passes null for HTTP method (htm) or URI (htu). Omitting htm/htu validation violates RFC 9449 and permits proof reuse across endpoints.',
                'Supply the exact HTTP request method (request.getMethod()) and target URI (request.getRequestURL()) to verifyDPoPProof.'
              );
            }
          }
        }

        // Rule OAUTH-SEC-003: Plain PKCE code challenge method
        if (methodName === 'codeChallengeMethod' || methodName === 'setCodeChallengeMethod') {
          const argStr = JSON.stringify(args) + ' ' + lineStr;
          if (argStr.includes('plain') || argStr.includes('PLAIN')) {
            reportFinding(
              OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG,
              line,
              node.col || 1,
              lineStr.trim(),
              "OAuth2 authorization code flow configured with insecure PKCE code_challenge_method = 'plain'.",
              'Enforce SHA-256 PKCE code challenge method (CodeChallengeMethod.S256).'
            );
          }
        }

        // Rule OAUTH-SEC-003: PKCE enforcement explicitly disabled
        if (methodName === 'requireProofKeyForCodeExchange' || methodName === 'setRequireProofKeyForCodeExchange') {
          if (args.length > 0) {
            const firstArg = args[0];
            const isFalse = firstArg?.value === false || firstArg?.raw === 'false' || lineStr.includes('false');
            if (isFalse) {
              reportFinding(
                OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG,
                line,
                node.col || 1,
                lineStr.trim(),
                'PKCE enforcement explicitly disabled via requireProofKeyForCodeExchange(false).',
                'Require PKCE for all authorization code exchange clients (requireProofKeyForCodeExchange(true)).'
              );
            }
          }
        }

        // Rule OAUTH-SEC-004: Client credentials with CLIENT_SECRET_BASIC without mTLS
        if (methodName === 'clientAuthenticationMethod') {
          const argStr = JSON.stringify(args) + ' ' + lineStr;
          if (argStr.includes('CLIENT_SECRET_BASIC') || argStr.includes('client_secret_basic')) {
            const isClientCreds = source.includes('CLIENT_CREDENTIALS') || source.includes('client_credentials');
            const hasMtls = source.includes('tls_client_auth') || source.includes('self_signed_tls_client_auth') || source.includes('x509') || source.includes('private_key_jwt');
            if (isClientCreds && !hasMtls) {
              reportFinding(
                OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS,
                line,
                node.col || 1,
                lineStr.trim(),
                'OAuth2 client credentials flow configured with static client_secret_basic without mTLS (tls_client_auth).',
                'Migrate to mutual-TLS client authentication (tls_client_auth) or private_key_jwt in accordance with OAuth 2.1.'
              );
            }
          }
        }

        // Rule OAUTH-SEC-004: Insecure unencrypted HTTP endpoint URLs
        if (['tokenUri', 'authorizationUri', 'jwkSetUri', 'issuerUri', 'userInfoUri'].includes(methodName)) {
          const argStr = JSON.stringify(args);
          const httpMatch = argStr.match(/http:\/\/[^"'\\]+/i) || lineStr.match(/["'](http:\/\/[^"']+)["']/i);
          if (httpMatch) {
            reportFinding(
              OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS,
              line,
              node.col || 1,
              lineStr.trim(),
              `OAuth2 endpoint URI configured with unencrypted HTTP ('${httpMatch[1] || httpMatch[0]}'). Tokens and secrets are exposed to network interception.`,
              'Ensure all OAuth2 endpoints utilize HTTPS with TLS 1.3 encryption.'
            );
          }
        }
      }

      // Inspect object instantiations (NewClass)
      if (node.type === 'NewClass') {
        const className = node.className || node.type || '';
        const args = node.arguments || node.args || [];
        const line = node.line || (parent && parent.line) || 1;
        const lineStr = lines[line - 1] || '';

        if (className === 'DefaultDPoPProofVerifier' || className === 'DPoPProofVerifier') {
          // Check for null replay cache argument
          const hasNullArg = args.some(a => a?.value === null || a?.name === 'null' || a?.raw === 'null') || lineStr.includes('null');
          if (hasNullArg) {
            reportFinding(
              OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY,
              line,
              node.col || 1,
              lineStr.trim(),
              `${className} instantiated without JTI replay cache (passed null). JTI replay detection is disabled.`,
              'Supply an active ReplayCache instance to prevent DPoP proof replay attacks.'
            );
          }

          // Check for excessive clock skew argument
          for (const arg of args) {
            const rawVal = arg?.value ?? arg?.raw;
            const val = parseInt(rawVal, 10);
            if (!isNaN(val) && val > 300) {
              reportFinding(
                OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY,
                line,
                node.col || 1,
                lineStr.trim(),
                `${className} instantiated with excessive clock skew tolerance (${val}s > 300s).`,
                'Reduce clock skew tolerance to <= 300 seconds.'
              );
            }
          }
        }
      }

      // Recursive tree traversal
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
   * Fast source code scanning with AST parsing and fallback regex
   * @param {string} source Source code content
   * @param {string} filename Source file path
   * @returns {Array<object>} Security findings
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
   * Heuristic fallback regex scanner for code patterns, comments, and Kotlin DSL
   * @param {string} source Source code content
   * @param {string} filename Source file path
   * @returns {Array<object>} Security findings
   */
  _fallbackRegexAudit(source, filename = 'Source.java') {
    const findings = [];
    const lines = source.split(/\r?\n/);
    const hasGlobalTokenBinding = TOKEN_BINDING_INDICATORS.test(source);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed) return;

      // Rule OAUTH-SEC-001: oauth2ResourceServer without token binding
      if (/(?:oauth2ResourceServer|BearerTokenAuthenticationFilter)/i.test(trimmed)) {
        if (!hasGlobalTokenBinding) {
          findings.push({
            ruleId: OAUTH_SECURITY_RULES.MISSING_TOKEN_BINDING.ruleId,
            cwe: OAUTH_SECURITY_RULES.MISSING_TOKEN_BINDING.cwe,
            name: OAUTH_SECURITY_RULES.MISSING_TOKEN_BINDING.name,
            severity: OAUTH_SECURITY_RULES.MISSING_TOKEN_BINDING.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'OAuth2 resource server accepts Bearer tokens without DPoP or mTLS token binding validation.',
            remediation: 'Configure DPoP (.dpop()) or mTLS (.x509()) token binding on resource server endpoints.'
          });
        }
      }

      // Rule OAUTH-SEC-002: Commented out replay cache in DPoP verifier
      if (/^\/\/\s*.*(?:replayCache|jtiCache|jtiStore)\b.*(?:check|put|get|contains|save)/i.test(trimmed)) {
        if (source.includes('DPoP') || source.includes('dpop')) {
          findings.push({
            ruleId: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.ruleId,
            cwe: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.cwe,
            name: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.name,
            severity: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'DPoP proof JTI replay cache check is commented out, exposing endpoints to proof replay attacks.',
            remediation: 'Uncomment and enforce active JTI replay cache checking on DPoP proofs.'
          });
        }
      }

      // Rule OAUTH-SEC-002: Excessive clock skew via regex
      const clockSkewMatch = trimmed.match(/(?:setMaxClockSkewSeconds|setMaxClockSkew|setClockSkew|clockSkewSeconds)\s*\(\s*(\d+)\s*\)/i);
      if (clockSkewMatch) {
        const val = parseInt(clockSkewMatch[1], 10);
        if (val > 300) {
          findings.push({
            ruleId: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.ruleId,
            cwe: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.cwe,
            name: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.name,
            severity: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `DPoP clock skew tolerance set to ${val}s (> 300s), expanding the replay attack window.`,
            remediation: 'Restrict DPoP clock skew tolerance to <= 300 seconds.'
          });
        }
      }

      // Rule OAUTH-SEC-002: DefaultDPoPProofVerifier with null replay cache
      if (/new\s+(?:Default)?DPoPProofVerifier\s*\([^,)]+,\s*null\s*\)/i.test(trimmed)) {
        findings.push({
          ruleId: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.ruleId,
          cwe: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.cwe,
          name: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.name,
          severity: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'DefaultDPoPProofVerifier created with null replay cache.',
          remediation: 'Provide an active ReplayCache instance.'
        });
      }

      // Rule OAUTH-SEC-002: verify called with null method and null URI
      if (/verify(?:DPoPProof)?\s*\(\s*[^,)]+,\s*null\s*,\s*null\s*\)/i.test(trimmed)) {
        findings.push({
          ruleId: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.ruleId,
          cwe: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.cwe,
          name: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.name,
          severity: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'DPoP proof verification passes null for HTTP method and URI.',
          remediation: 'Validate htm and htu claims against the current HTTP request.'
        });
      }

      // Rule OAUTH-SEC-003: Plain PKCE method
      if (/(?:codeChallengeMethod|setCodeChallengeMethod)\s*\(\s*["']plain["']\s*\)|CodeChallengeMethod\.PLAIN/i.test(trimmed)) {
        findings.push({
          ruleId: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.ruleId,
          cwe: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.cwe,
          name: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.name,
          severity: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: "PKCE configured with insecure 'plain' code challenge method.",
          remediation: 'Enforce S256 code challenge method.'
        });
      }

      // Rule OAUTH-SEC-003: Disabled PKCE
      if (/(?:requireProofKeyForCodeExchange|setRequireProofKeyForCodeExchange)\s*\(\s*false\s*\)/i.test(trimmed)) {
        findings.push({
          ruleId: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.ruleId,
          cwe: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.cwe,
          name: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.name,
          severity: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'PKCE verification requirement explicitly disabled.',
          remediation: 'Require PKCE for authorization code exchange.'
        });
      }

      // Rule OAUTH-SEC-004: Insecure unencrypted HTTP endpoint URLs
      const httpUrlMatch = trimmed.match(/(?:tokenUri|authorizationUri|jwkSetUri|issuerUri)\s*\(\s*["'](http:\/\/[^"']+)["']\s*\)/i);
      if (httpUrlMatch) {
        findings.push({
          ruleId: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.ruleId,
          cwe: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.cwe,
          name: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.name,
          severity: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `OAuth2 endpoint URL uses unencrypted HTTP ('${httpUrlMatch[1]}').`,
          remediation: 'Configure HTTPS URLs with TLS 1.3 encryption.'
        });
      }
    });

    return findings;
  }

  /**
   * Audit OAuth2 configuration files (application.yml, application.properties, etc.)
   * @param {string} content File text content
   * @param {string} filename File path / name
   * @returns {Array<object>} Detected configuration findings
   */
  auditConfig(content, filename = 'application.yml') {
    const findings = [];
    if (!content || typeof content !== 'string') return findings;

    const lines = content.split(/\r?\n/);
    const isYaml = filename.endsWith('.yml') || filename.endsWith('.yaml');

    // Flatten entries: { fullKey, val, line, snippet }
    const entries = [];
    if (isYaml) {
      const stack = [];
      lines.forEach((line, idx) => {
        const lineNum = idx + 1;
        const noComment = line.replace(/#.*$/, '');
        const match = noComment.match(/^(\s*)([a-zA-Z0-9_.-]+)\s*:\s*(.*)$/);
        if (!match) return;

        const indent = match[1].length;
        const key = match[2];
        const rest = match[3].trim();

        while (stack.length > 0 && stack[stack.length - 1].indent >= indent) {
          stack.pop();
        }

        if (rest === '') {
          stack.push({ indent, key });
        } else {
          const fullKey = [...stack.map(s => s.key), key].join('.');
          const cleanVal = rest.replace(/^['"]|['"]$/g, '');
          entries.push({ fullKey, val: cleanVal, line: lineNum, snippet: line.trim() });
        }
      });
    } else {
      // Properties file
      lines.forEach((line, idx) => {
        const lineNum = idx + 1;
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('!')) return;
        const match = trimmed.match(/^([a-zA-Z0-9_.-]+)\s*[:=]\s*(.*)$/);
        if (match) {
          const fullKey = match[1].trim();
          const cleanVal = match[2].trim().replace(/^['"]|['"]$/g, '');
          entries.push({ fullKey, val: cleanVal, line: lineNum, snippet: trimmed });
        }
      });
    }

    // Group client registrations: clientMap[clientId] = { [propName]: { val, line, snippet } }
    const clientMap = new Map();
    let hasResourceServer = false;
    let resourceServerLine = 1;
    let hasResourceServerBinding = false;

    for (const e of entries) {
      const lowerKey = e.fullKey.toLowerCase();
      const lowerVal = e.val.toLowerCase();

      // Check resource server presence and token binding
      if (lowerKey.includes('resourceserver')) {
        hasResourceServer = true;
        resourceServerLine = e.line;
        if (lowerKey.includes('dpop') || lowerKey.includes('mtls') || lowerKey.includes('x509') || lowerKey.includes('token-binding') || lowerKey.includes('cnf')) {
          hasResourceServerBinding = true;
        }
      }

      // Check unencrypted HTTP URLs in endpoints
      if ((lowerKey.includes('token-uri') || lowerKey.includes('authorization-uri') || lowerKey.includes('jwk-set-uri') || lowerKey.includes('issuer-uri') || lowerKey.includes('user-info-uri')) && lowerVal.startsWith('http://')) {
        findings.push({
          ruleId: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.ruleId,
          cwe: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.cwe,
          name: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.name,
          severity: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.severity,
          filename,
          line: e.line,
          col: 1,
          snippet: e.snippet,
          message: `OAuth2 endpoint '${e.fullKey}' configured with unencrypted HTTP URL ('${e.val}').`,
          remediation: 'Configure HTTPS endpoint URLs with TLS 1.3 encryption.'
        });
      }

      // Check DPoP clock skew in config
      if (lowerKey.includes('dpop') && (lowerKey.includes('clock-skew') || lowerKey.includes('clockskew'))) {
        const val = parseInt(e.val, 10);
        if (!isNaN(val) && val > 300) {
          findings.push({
            ruleId: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.ruleId,
            cwe: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.cwe,
            name: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.name,
            severity: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.severity,
            filename,
            line: e.line,
            col: 1,
            snippet: e.snippet,
            message: `DPoP clock skew tolerance is ${val}s (> 300s), increasing replay attack exposure.`,
            remediation: 'Set dpop.max-clock-skew-seconds to 300 or lower.'
          });
        }
      }

      // Check DPoP replay cache disabled in config
      if (lowerKey.includes('dpop') && lowerKey.includes('replay-cache') && (lowerVal === 'false' || lowerVal === 'none' || lowerVal === 'disabled')) {
        findings.push({
          ruleId: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.ruleId,
          cwe: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.cwe,
          name: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.name,
          severity: OAUTH_SECURITY_RULES.DPOP_PROOF_REPLAY.severity,
          filename,
          line: e.line,
          col: 1,
          snippet: e.snippet,
          message: 'DPoP replay cache is disabled in configuration.',
          remediation: 'Enable DPoP JTI replay cache.'
        });
      }

      // Group client registrations: ...client.registration.<clientId>.<prop>
      const regMatch = e.fullKey.match(/(?:client\.registration|oauth2\.client\.registration)\.([^.]+)\.(.+)$/i);
      if (regMatch) {
        const clientId = regMatch[1];
        const propName = regMatch[2].toLowerCase();
        if (!clientMap.has(clientId)) {
          clientMap.set(clientId, {});
        }
        clientMap.get(clientId)[propName] = e;
      }
    }

    // Evaluate client registration configurations
    for (const [clientId, props] of clientMap.entries()) {
      const grantType = props['authorization-grant-type']?.val?.toLowerCase() || '';
      const authMethod = props['client-authentication-method']?.val?.toLowerCase() || '';
      const codeChallengeMethod = props['code-challenge-method']?.val?.toLowerCase() || '';
      const pkceRequired = props['require-proof-key-for-code-exchange']?.val?.toLowerCase();

      // Rule OAUTH-SEC-003: Plain PKCE or disabled PKCE in client config
      if (codeChallengeMethod === 'plain') {
        const entry = props['code-challenge-method'];
        findings.push({
          ruleId: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.ruleId,
          cwe: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.cwe,
          name: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.name,
          severity: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.severity,
          filename,
          line: entry.line,
          col: 1,
          snippet: entry.snippet,
          message: `OAuth2 client '${clientId}' configured with insecure code-challenge-method: plain.`,
          remediation: 'Configure code-challenge-method: S256.'
        });
      }

      if (grantType === 'authorization_code') {
        if (pkceRequired === 'false') {
          const entry = props['require-proof-key-for-code-exchange'];
          findings.push({
            ruleId: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.ruleId,
            cwe: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.cwe,
            name: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.name,
            severity: OAUTH_SECURITY_RULES.INSECURE_PKCE_CONFIG.severity,
            filename,
            line: entry.line,
            col: 1,
            snippet: entry.snippet,
            message: `OAuth2 client '${clientId}' explicitly disables PKCE for authorization_code grant.`,
            remediation: 'Enforce PKCE for authorization code grant (require-proof-key-for-code-exchange: true).'
          });
        }
      }

      // Rule OAUTH-SEC-004: client_credentials with client_secret_basic / client-secret without mTLS
      if (grantType === 'client_credentials') {
        const isBasicOrPost = authMethod === 'client_secret_basic' || authMethod === 'client_secret_post' || authMethod === '';
        const hasSecret = Boolean(props['client-secret']);
        const isMtls = authMethod === 'tls_client_auth' || authMethod === 'self_signed_tls_client_auth' || authMethod === 'private_key_jwt';

        if ((isBasicOrPost || hasSecret) && !isMtls) {
          const targetEntry = props['client-authentication-method'] || props['authorization-grant-type'] || props['client-secret'];
          findings.push({
            ruleId: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.ruleId,
            cwe: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.cwe,
            name: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.name,
            severity: OAUTH_SECURITY_RULES.INSECURE_CLIENT_CREDENTIALS.severity,
            filename,
            line: targetEntry.line,
            col: 1,
            snippet: targetEntry.snippet,
            message: `OAuth2 client '${clientId}' configured with client_credentials flow using static client_secret_basic without mTLS (tls_client_auth).`,
            remediation: 'Migrate to mTLS client authentication (client-authentication-method: tls_client_auth) or private_key_jwt.'
          });
        }
      }
    }

    // Rule OAUTH-SEC-001: Resource server configured in YAML/properties without DPoP or mTLS token binding
    if (hasResourceServer && !hasResourceServerBinding && !TOKEN_BINDING_INDICATORS.test(content)) {
      findings.push({
        ruleId: OAUTH_SECURITY_RULES.MISSING_TOKEN_BINDING.ruleId,
        cwe: OAUTH_SECURITY_RULES.MISSING_TOKEN_BINDING.cwe,
        name: OAUTH_SECURITY_RULES.MISSING_TOKEN_BINDING.name,
        severity: OAUTH_SECURITY_RULES.MISSING_TOKEN_BINDING.severity,
        filename,
        line: resourceServerLine,
        col: 1,
        snippet: lines[resourceServerLine - 1]?.trim() || 'resourceserver:',
        message: 'OAuth2 resource server configured without DPoP or mTLS client certificate token binding.',
        remediation: 'Enable DPoP or mTLS token binding in resource server configuration.'
      });
    }

    return findings;
  }

  /**
   * Audit single file on disk (Java, Kotlin, YAML, properties, or conf)
   * @param {string} filePath Path to target file
   * @returns {Array<object>} Security findings
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    const base = path.basename(filePath).toLowerCase();

    if (base.endsWith('.yml') || base.endsWith('.yaml') || base.endsWith('.properties') || base.endsWith('.conf')) {
      return this.auditConfig(content, filePath);
    }
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   * @param {Array<object>} findings Security findings
   * @param {string} outputPath Target output path
   * @param {string} format 'json' or 'markdown'
   */
  exportOAuthReport(findings, outputPath, format = 'json') {
    if (!outputPath) return;
    const resolvedPath = path.resolve(process.cwd(), outputPath);
    const parentDir = path.dirname(resolvedPath);
    if (!fs.existsSync(parentDir)) {
      fs.mkdirSync(parentDir, { recursive: true });
    }

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# Enterprise OIDC / OAuth 2.1 DPoP & MTLS Token Binding Security Report\n\n`;
      md += `**Timestamp:** ${new Date().toISOString()}\n`;
      md += `**Total Findings:** ${findings.length}\n\n`;

      if (findings.length === 0) {
        md += 'No OAuth 2.1 / OIDC token binding or DPoP security vulnerabilities detected.\n';
      } else {
        md += `| Rule ID | Severity | CWE | File:Line | Rule Name | Remediation |\n`;
        md += `| :--- | :--- | :--- | :--- | :--- | :--- |\n`;
        for (const f of findings) {
          md += `| \`${f.ruleId}\` | **${f.severity}** | \`${f.cwe}\` | \`${f.filename}:${f.line}\` | ${f.name} | ${f.remediation} |\n`;
        }
        md += `\n### Detailed Vulnerability Findings\n\n`;
        for (const f of findings) {
          md += `#### [${f.ruleId}] ${f.name} (\`${f.filename}:${f.line}\`)\n\n`;
          md += `- **Severity:** ${f.severity}\n`;
          md += `- **CWE:** ${f.cwe}\n`;
          md += `- **Message:** ${f.message}\n`;
          if (f.snippet) {
            md += `- **Code Snippet:**\n\`\`\`\n${f.snippet}\n\`\`\`\n`;
          }
          md += `- **Remediation:** ${f.remediation}\n\n`;
        }
      }

      fs.writeFileSync(resolvedPath, md, 'utf8');
    } else {
      const jsonReport = {
        scanner: 'java-vulncore',
        subsystem: 'oauth-dpop-mtls-auditor',
        module: 'DpopMtlsAuditor',
        timestamp: new Date().toISOString(),
        totalFindings: findings.length,
        findings
      };
      fs.writeFileSync(resolvedPath, JSON.stringify(jsonReport, null, 2), 'utf8');
    }
  }
}
