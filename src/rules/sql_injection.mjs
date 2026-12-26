// Role: JAVA-SEC-004 - SQL Injection Detector
// Flow: Detect Statement.executeQuery, JdbcTemplate, JPA/Hibernate queries with concatenated or tainted strings
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';
import { TaintEngine } from '../core/taint_engine.mjs';

export class SqlInjectionRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-004',
      name: 'SQL Injection',
      description: 'Concatenating unescaped or tainted input into JDBC statements, Hibernate HQL, or JPA queries allows database compromise.',
      severity: 'HIGH',
      cwe: 'CWE-89',
      owasp: 'A05:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
      remediation: 'Always use PreparedStatement with positional (?) or named (:name) placeholders; never concatenate SQL fragments.'
    });
  }

  check(ast, context = {}) {
    const findings = [];
    const taint = new TaintEngine(ast);
    taint.analyzeAll();

    const SQL_SINK_METHODS = new Set([
      'executeQuery', 'executeUpdate', 'execute', 'addBatch',
      'query', 'queryForObject', 'queryForList', 'update',
      'createQuery', 'createNativeQuery'
    ]);

    for (const type of ast.types || []) {
      for (const method of type.methods || []) {
        if (!method.body) continue;
        const taintedVars = taint.taintedSymbols.get(method.name) || new Set();

        JavaParser.walk(method.body, node => {
          if (node.type === ASTNodeType.METHOD_INVOCATION && SQL_SINK_METHODS.has(node.methodName)) {
            const firstArg = node.arguments?.[0];
            if (!firstArg) return;

            const isTainted = taint.isExpressionTainted(firstArg, taintedVars);
            const isConcat = firstArg.type === ASTNodeType.BINARY_EXPRESSION && firstArg.operator === '+';

            // Also check if firstArg is a variable that was defined with string concatenation
            let varIsConcat = false;
            if (firstArg.type === ASTNodeType.IDENTIFIER) {
              const def = taint.variableDefinitions.get(method.name)?.get(firstArg.name);
              if (def && def.type === ASTNodeType.BINARY_EXPRESSION && def.operator === '+') {
                varIsConcat = true;
              }
            }

            if (isTainted || isConcat || varIsConcat) {
              findings.push(this.createFinding({
                file: ast.file,
                line: node.line,
                col: node.col,
                message: `Potential SQL Injection via dynamically concatenated query in ${node.methodName}()`,
                snippet: `${node.object?.name || ''}.${node.methodName}(...)`,
                confidence: isTainted ? 'HIGH' : 'MEDIUM'
              }));
            }
          }
        });
      }
    }

    return findings;
  }
}
