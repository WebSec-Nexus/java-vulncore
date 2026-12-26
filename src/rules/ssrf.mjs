// Role: JAVA-SEC-006 - Server-Side Request Forgery (SSRF) Detector
// Flow: Detect HttpURLConnection, HttpClient, RestTemplate, WebClient with user-controlled or dynamic URLs
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';
import { TaintEngine } from '../core/taint_engine.mjs';

export class SsrfRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-006',
      name: 'Server-Side Request Forgery (SSRF)',
      description: 'Making outbound HTTP/network requests to arbitrary or user-supplied URLs can expose cloud metadata or internal services.',
      severity: 'HIGH',
      cwe: 'CWE-918',
      owasp: 'A01:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
      remediation: 'Validate target hosts against a strict domain whitelist and block RFC 1918 private/loopback IP address ranges.'
    });
  }

  check(ast, context = {}) {
    const findings = [];
    const taint = new TaintEngine(ast);
    taint.analyzeAll();

    const HTTP_CLIENT_METHODS = new Set([
      'getForObject', 'getForEntity', 'postForObject', 'postForEntity',
      'exchange', 'openConnection', 'openStream', 'send'
    ]);

    for (const type of ast.types || []) {
      for (const method of type.methods || []) {
        if (!method.body) continue;
        const taintedVars = taint.taintedSymbols.get(method.name) || new Set();
        const sanitizedVars = taint.sanitizedSymbols.get(method.name) || new Set();

        JavaParser.walk(method.body, node => {
          // 1. new URL(tainted)
          if (node.type === ASTNodeType.NEW_CLASS && node.className === 'URL') {
            const arg = node.arguments?.[0];
            if (arg) {
              const isTainted = taint.isExpressionTainted(arg, taintedVars);
              const isSanitized = taint.isExpressionSanitized(arg, sanitizedVars);
              if (isTainted && !isSanitized) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Outbound HTTP URL constructed directly from untrusted user input without host validation',
                  snippet: 'new URL(...)',
                  confidence: 'HIGH'
                }));
              }
            }
          }

          // 2. RestTemplate / WebClient / HttpClient calls
          if (node.type === ASTNodeType.METHOD_INVOCATION && HTTP_CLIENT_METHODS.has(node.methodName)) {
            const arg = node.arguments?.[0];
            if (arg) {
              const isTainted = taint.isExpressionTainted(arg, taintedVars);
              const isSanitized = taint.isExpressionSanitized(arg, sanitizedVars);
              if (isTainted && !isSanitized) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: `Potential SSRF via ${node.methodName}() request to user-controlled destination`,
                  snippet: `${node.object?.name || ''}.${node.methodName}(...)`,
                  confidence: 'HIGH'
                }));
              }
            }
          }
        });
      }
    }

    return findings;
  }
}
