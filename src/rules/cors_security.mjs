// Role: JAVA-SEC-011 - Insecure CORS & Security Misconfiguration Detector
// Flow: Detect @CrossOrigin wildcard with credentials and csrf().disable() in Spring Security configs
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';

export class CorsSecurityRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-011',
      name: 'Insecure CORS & Security Misconfiguration',
      description: 'Permissive Cross-Origin Resource Sharing (CORS) with credentials or disabling CSRF protections can allow cross-site data theft and session riding.',
      severity: 'MEDIUM',
      cwe: 'CWE-942',
      owasp: 'A05:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
      remediation: 'Specify explicit trusted origins in @CrossOrigin without wildcards (*), and leave CSRF protection enabled.'
    });
  }

  check(ast, context = {}) {
    const findings = [];

    // 1. Inspect Type & Method Annotations for @CrossOrigin
    const checkAnnotation = (anno) => {
      if (anno.name === 'CrossOrigin') {
        let hasWildcardOrigin = false;
        let allowsCredentials = false;

        // In case of bare @CrossOrigin or @CrossOrigin("*")
        if (anno.arguments.length === 0) {
          hasWildcardOrigin = true;
        }

        for (const arg of anno.arguments) {
          if (arg.type === ASTNodeType.LITERAL && arg.value === '*') {
            hasWildcardOrigin = true;
          }
          if (arg.type === ASTNodeType.ASSIGNMENT_EXPRESSION) {
            const paramName = arg.left?.name;
            const paramVal = arg.right?.value;

            if (paramName === 'origins' || paramName === 'value') {
              if (paramVal === '*' || (arg.right?.type === ASTNodeType.LITERAL && arg.right.value === '*')) {
                hasWildcardOrigin = true;
              }
            }
            if (paramName === 'allowCredentials' && paramVal === true) {
              allowsCredentials = true;
            }
          }
        }

        if (hasWildcardOrigin) {
          findings.push(this.createFinding({
            file: ast.file,
            line: anno.line,
            col: anno.col,
            message: allowsCredentials
              ? 'Insecure CORS policy: wildcard origin (*) combined with allowCredentials=true allows credentialed requests from any site'
              : 'Overly permissive CORS configuration allowing requests from any origin (*)',
            snippet: '@CrossOrigin(...)',
            confidence: 'HIGH'
          }));
        }
      }
    };

    for (const type of ast.types || []) {
      for (const anno of type.annotations || []) {
        checkAnnotation(anno);
      }
      for (const method of type.methods || []) {
        for (const anno of method.annotations || []) {
          checkAnnotation(anno);
        }

        // 2. Check csrf().disable() or permitAll() in method body
        if (method.body) {
          JavaParser.walk(method.body, node => {
            if (node.type === ASTNodeType.METHOD_INVOCATION) {
              if (node.methodName === 'disable' && node.object?.methodName === 'csrf') {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Spring Security CSRF protection explicitly disabled via csrf().disable()',
                  snippet: 'http.csrf().disable()',
                  confidence: 'HIGH'
                }));
              }

              if (node.methodName === 'permitAll' && node.object?.methodName === 'anyRequest') {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Spring Security configured with anyRequest().permitAll() (unauthenticated endpoint exposure)',
                  snippet: 'anyRequest().permitAll()',
                  confidence: 'HIGH'
                }));
              }
            }
          });
        }
      }
    }

    return findings;
  }
}
