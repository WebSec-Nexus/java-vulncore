// Role: JAVA-SEC-005 - SpEL & OGNL Injection Detector
// Flow: Detect SpelExpressionParser, ExpressionParser, Ognl.getValue with dynamic or tainted expressions
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';
import { TaintEngine } from '../core/taint_engine.mjs';

export class SpelInjectionRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-005',
      name: 'SpEL & OGNL Injection',
      description: 'Evaluating dynamic or untrusted Spring Expression Language (SpEL) or OGNL expressions can result in arbitrary method execution and RCE.',
      severity: 'HIGH',
      cwe: 'CWE-917',
      owasp: 'A05:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L',
      remediation: 'Use SimpleEvaluationContext instead of StandardEvaluationContext to disallow Java type instantiation and reflection.'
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

        let usesSimpleEvaluationContext = false;
        JavaParser.walk(method.body, node => {
          if (node.type === ASTNodeType.METHOD_INVOCATION && node.methodName === 'forReadOnlyDataBinding') {
            usesSimpleEvaluationContext = true;
          }
        });

        JavaParser.walk(method.body, node => {
          if (node.type === ASTNodeType.METHOD_INVOCATION) {
            // SpEL: parseExpression
            if (node.methodName === 'parseExpression') {
              const arg = node.arguments?.[0];
              if (!arg) return;

              const isLiteral = arg.type === ASTNodeType.LITERAL;
              const isTainted = taint.isExpressionTainted(arg, taintedVars);

              if (!usesSimpleEvaluationContext && (isTainted || !isLiteral)) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Dynamic SpEL expression evaluation without SimpleEvaluationContext sandbox',
                  snippet: `${node.object?.name || 'parser'}.parseExpression(...)`,
                  confidence: isTainted ? 'HIGH' : 'MEDIUM'
                }));
              }
            }

            // OGNL: Ognl.getValue
            if (node.methodName === 'getValue' && (node.object?.name === 'Ognl' || node.object?.name === 'OgnlUtil')) {
              const arg = node.arguments?.[0];
              if (arg && (taint.isExpressionTainted(arg, taintedVars) || arg.type !== ASTNodeType.LITERAL)) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Untrusted OGNL expression evaluation via Ognl.getValue()',
                  snippet: `${node.object.name}.getValue(...)`,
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
