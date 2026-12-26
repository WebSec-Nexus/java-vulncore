// Role: JAVA-SEC-003 - Command Injection Detector
// Flow: Detect Runtime.getRuntime().exec and ProcessBuilder with tainted user input or concatenated command strings
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';
import { TaintEngine } from '../core/taint_engine.mjs';

export class CommandInjectionRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-003',
      name: 'Command Injection',
      description: 'Passing dynamically constructed or untrusted input to system command execution APIs can result in arbitrary OS command execution.',
      severity: 'CRITICAL',
      cwe: 'CWE-78',
      owasp: 'A05:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      remediation: 'Avoid invoking OS shells; use ProcessBuilder with a hardcoded argument array and strictly whitelist inputs.'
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

        JavaParser.walk(method.body, node => {
          // 1. Runtime.getRuntime().exec(...) or Runtime.exec(...)
          if (node.type === ASTNodeType.METHOD_INVOCATION && node.methodName === 'exec') {
            for (const arg of node.arguments || []) {
              const isTainted = taint.isExpressionTainted(arg, taintedVars);
              const isConcat = arg.type === ASTNodeType.BINARY_EXPRESSION && arg.operator === '+';

              if (isTainted || isConcat) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Potential OS Command Injection via Runtime.exec() with concatenated or tainted input',
                  snippet: 'Runtime.getRuntime().exec(...)',
                  confidence: isTainted ? 'HIGH' : 'MEDIUM'
                }));
                break;
              }
            }
          }

          // 2. new ProcessBuilder(...)
          if (node.type === ASTNodeType.NEW_CLASS && node.className === 'ProcessBuilder') {
            for (const arg of node.arguments || []) {
              const isTainted = taint.isExpressionTainted(arg, taintedVars);
              const isConcat = arg.type === ASTNodeType.BINARY_EXPRESSION && arg.operator === '+';

              if (isTainted || isConcat) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Potential OS Command Injection via ProcessBuilder with untrusted or concatenated arguments',
                  snippet: 'new ProcessBuilder(...)',
                  confidence: isTainted ? 'HIGH' : 'MEDIUM'
                }));
                break;
              }
            }
          }

          // 3. processBuilder.command(...)
          if (node.type === ASTNodeType.METHOD_INVOCATION && node.methodName === 'command') {
            for (const arg of node.arguments || []) {
              const isTainted = taint.isExpressionTainted(arg, taintedVars);
              if (isTainted) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'ProcessBuilder.command() called with tainted arguments',
                  snippet: 'processBuilder.command(...)',
                  confidence: 'HIGH'
                }));
                break;
              }
            }
          }
        });
      }
    }

    return findings;
  }
}
