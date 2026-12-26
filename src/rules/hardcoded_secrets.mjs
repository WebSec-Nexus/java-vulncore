// Role: JAVA-SEC-009 - Hardcoded Secrets & Keystore Password Detector
// Flow: Detect hardcoded API keys, JWT secrets, AWS tokens, private keys, and KeyStore passwords in fields/variables
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';

export class HardcodedSecretsRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-009',
      name: 'Hardcoded Secrets & Keystore Passwords',
      description: 'Hardcoding passwords, cryptographic keys, AWS tokens, or KeyStore credentials in source code exposes assets to source leaks.',
      severity: 'HIGH',
      cwe: 'CWE-798',
      owasp: 'A07:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
      remediation: 'Inject secrets via environment variables (System.getenv), Spring Cloud Vault, or encrypted configuration stores.'
    });
  }

  check(ast, context = {}) {
    const findings = [];

    const SECRET_NAME_REGEX = /(password|passwd|secret|apikey|api_key|token|jwt_secret|private_key|keystore_pass)/i;
    const AWS_KEY_REGEX = /^AKIA[0-9A-Z]{16}$/;
    const PRIVATE_KEY_REGEX = /-----BEGIN (RSA|EC|OPENSSH)? ?PRIVATE KEY-----/;

    // 1. Check Fields
    for (const type of ast.types || []) {
      for (const field of type.fields || []) {
        if (!field.initializer || field.initializer.type !== ASTNodeType.LITERAL) continue;
        const val = field.initializer.value;
        if (typeof val !== 'string') continue;

        if (SECRET_NAME_REGEX.test(field.name) && val.length > 5 && !val.includes('${')) {
          findings.push(this.createFinding({
            file: ast.file,
            line: field.line,
            col: 1,
            message: `Hardcoded credential identified in field '${field.name}'`,
            snippet: `${field.fieldType} ${field.name} = "******"`,
            confidence: 'HIGH'
          }));
        } else if (AWS_KEY_REGEX.test(val) || PRIVATE_KEY_REGEX.test(val)) {
          findings.push(this.createFinding({
            file: ast.file,
            line: field.line,
            col: 1,
            message: `High-confidence secret token pattern identified in field '${field.name}'`,
            snippet: `${field.name} = "******"`,
            confidence: 'HIGH'
          }));
        }
      }

      // 2. Check Local Variables inside Methods
      for (const method of type.methods || []) {
        if (!method.body) continue;

        JavaParser.walk(method.body, node => {
          if (node.type === ASTNodeType.VARIABLE_DECLARATION) {
            if (node.initializer && node.initializer.type === ASTNodeType.LITERAL && typeof node.initializer.value === 'string') {
              const val = node.initializer.value;
              if (SECRET_NAME_REGEX.test(node.name) && val.length > 5 && !val.includes('${')) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: `Hardcoded credential identified in local variable '${node.name}'`,
                  snippet: `${node.varType} ${node.name} = "******"`,
                  confidence: 'HIGH'
                }));
              } else if (AWS_KEY_REGEX.test(val) || PRIVATE_KEY_REGEX.test(val)) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: `High-confidence secret token pattern identified in local variable '${node.name}'`,
                  snippet: `${node.name} = "******"`,
                  confidence: 'HIGH'
                }));
              }
            }
          }

          // Check KeyStore.load with hardcoded string password
          if (node.type === ASTNodeType.METHOD_INVOCATION && node.methodName === 'load' && node.object?.name?.toLowerCase().includes('keystore')) {
            const passArg = node.arguments?.[1];
            if (passArg && passArg.type === ASTNodeType.METHOD_INVOCATION && passArg.methodName === 'toCharArray') {
              if (passArg.object?.type === ASTNodeType.LITERAL) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Hardcoded password string passed to KeyStore.load()',
                  snippet: 'keyStore.load(stream, "******".toCharArray())',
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
