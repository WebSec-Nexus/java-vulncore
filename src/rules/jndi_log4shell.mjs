// Role: JAVA-SEC-001 - JNDI & Log4Shell Injection Detector
// Flow: Detect InitialContext.lookup / DirContext / Log4j JNDI expressions with tainted or dynamic input
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';
import { TaintEngine } from '../core/taint_engine.mjs';

export class JndiLog4shellRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-001',
      name: 'JNDI & Log4Shell Injection',
      description: 'Untrusted input evaluated in JNDI lookup or Log4j logging statements can lead to remote code execution (RCE).',
      severity: 'CRITICAL',
      cwe: 'CWE-917',
      owasp: 'A05:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
      remediation: 'Avoid dynamic JNDI lookups with untrusted input; restrict lookups to hardcoded "java:comp/env/" prefixes; upgrade Log4j to >=2.17.1.'
    });
  }

  check(ast, context = {}) {
    const findings = [];
    const taint = new TaintEngine(ast);
    taint.analyzeAll();

    for (const type of ast.types || []) {
      for (const method of type.methods || []) {
        if (!method.body) continue;

        JavaParser.walk(method.body, node => {
          if (node.type === ASTNodeType.METHOD_INVOCATION) {
            // Check InitialContext.lookup or Context.lookup
            if (node.methodName === 'lookup') {
              const arg = node.arguments?.[0];
              if (arg) {
                // If argument is a literal string starting with safe prefix "java:comp/env/", ignore
                if (arg.type === ASTNodeType.LITERAL && typeof arg.value === 'string' && arg.value.startsWith('java:comp/env/')) {
                  return;
                }

                // If argument is tainted or dynamically constructed
                const isTainted = taint.isExpressionTainted(arg, taint.taintedSymbols.get(method.name) || new Set());
                const isDynamic = arg.type !== ASTNodeType.LITERAL;

                if (isTainted || (isDynamic && !taint.isExpressionSanitized(arg, taint.sanitizedSymbols.get(method.name) || new Set()))) {
                  findings.push(this.createFinding({
                    file: ast.file,
                    line: node.line,
                    col: node.col,
                    message: 'Potential JNDI injection via unvalidated InitialContext.lookup()',
                    snippet: `${node.object?.name || ''}.lookup(...)`,
                    confidence: isTainted ? 'HIGH' : 'MEDIUM'
                  }));
                }
              }
            }

            // Check Log4j logging with ${jndi:...} payload
            if (['info', 'warn', 'error', 'debug', 'trace', 'fatal'].includes(node.methodName)) {
              for (const arg of node.arguments || []) {
                if (arg.type === ASTNodeType.LITERAL && typeof arg.value === 'string' && arg.value.includes('${jndi:')) {
                  findings.push(this.createFinding({
                    file: ast.file,
                    line: node.line,
                    col: node.col,
                    message: 'Log4Shell JNDI injection payload detected in logging call',
                    snippet: `${node.methodName}("${arg.value}")`,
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
