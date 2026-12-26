// Role: JAVA-SEC-012 - Open Redirection Detector
// Flow: Detect HttpServletResponse.sendRedirect, RedirectView, and Spring "redirect:" returns with tainted URLs
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';
import { TaintEngine } from '../core/taint_engine.mjs';

export class OpenRedirectRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-012',
      name: 'Open Redirection',
      description: 'Redirecting users to untrusted, parameter-controlled URLs can facilitate phishing and session-hijacking attacks.',
      severity: 'MEDIUM',
      cwe: 'CWE-601',
      owasp: 'A01:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
      remediation: 'Validate redirect target against an allowed domain whitelist or strictly restrict to relative paths starting with a single forward slash (/).'
    });
  }

  check(ast, context = {}) {
    const findings = [];
    const taint = new TaintEngine(ast);
    taint.analyzeAll();

    for (const type of ast.types || []) {
      for (const method of type.methods || []) {
        if (!method.body) continue;
        const taintedVars = taint.taintedSymbols.get(method.name) || new Set();
        const sanitizedVars = taint.sanitizedSymbols.get(method.name) || new Set();

        JavaParser.walk(method.body, node => {
          // 1. HttpServletResponse.sendRedirect(...)
          if (node.type === ASTNodeType.METHOD_INVOCATION && node.methodName === 'sendRedirect') {
            const arg = node.arguments?.[0];
            if (arg) {
              const isTainted = taint.isExpressionTainted(arg, taintedVars);
              const isSanitized = taint.isExpressionSanitized(arg, sanitizedVars);
              if (isTainted && !isSanitized) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Untrusted URL passed to HttpServletResponse.sendRedirect() without whitelist validation',
                  snippet: 'response.sendRedirect(...)',
                  confidence: 'HIGH'
                }));
              }
            }
          }

          // 2. new RedirectView(...)
          if (node.type === ASTNodeType.NEW_CLASS && node.className === 'RedirectView') {
            const arg = node.arguments?.[0];
            if (arg) {
              const isTainted = taint.isExpressionTainted(arg, taintedVars);
              const isSanitized = taint.isExpressionSanitized(arg, sanitizedVars);
              if (isTainted && !isSanitized) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Spring RedirectView instantiated with untrusted destination URL',
                  snippet: 'new RedirectView(...)',
                  confidence: 'HIGH'
                }));
              }
            }
          }

          // 3. return "redirect:" + tainted
          if (node.type === ASTNodeType.RETURN_STATEMENT && node.argument) {
            if (node.argument.type === ASTNodeType.BINARY_EXPRESSION && node.argument.operator === '+') {
              const left = node.argument.left;
              const right = node.argument.right;
              if (left?.type === ASTNodeType.LITERAL && typeof left.value === 'string' && left.value.startsWith('redirect:')) {
                const isTainted = taint.isExpressionTainted(right, taintedVars);
                const isSanitized = taint.isExpressionSanitized(right, sanitizedVars);
                if (isTainted && !isSanitized) {
                  findings.push(this.createFinding({
                    file: ast.file,
                    line: node.line,
                    col: node.col,
                    message: 'Spring controller method returns unvalidated dynamic "redirect:" target',
                    snippet: 'return "redirect:" + ...',
                    confidence: 'HIGH'
                  }));
                }
              }
            }
          }
        });
      }
    }

    return findings;
  }
}
