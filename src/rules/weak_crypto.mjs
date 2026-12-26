// Role: JAVA-SEC-010 - Weak Cryptography & Insecure PRNG Detector
// Flow: Detect broken ciphers (DES, RC4, ECB mode), weak hashes (MD5, SHA-1), and java.util.Random in security contexts
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';

export class WeakCryptoRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-010',
      name: 'Weak Cryptography & Insecure PRNG',
      description: 'Using broken cryptographic algorithms (DES, RC4, MD5, SHA-1, ECB mode) or predictable PRNGs compromises confidentiality and integrity.',
      severity: 'MEDIUM',
      cwe: 'CWE-327',
      owasp: 'A02:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
      remediation: 'Use AES-GCM (AES/GCM/NoPadding), SHA-256/SHA-512, and java.security.SecureRandom for cryptographic randomness.'
    });
  }

  check(ast, context = {}) {
    const findings = [];

    const WEAK_CIPHERS = new Set(['DES', 'DESede', 'RC4', 'RC2', 'Blowfish']);
    const WEAK_HASHES = new Set(['MD5', 'MD2', 'MD4', 'SHA-1', 'SHA1']);

    for (const type of ast.types || []) {
      for (const method of type.methods || []) {
        if (!method.body) continue;

        JavaParser.walk(method.body, node => {
          // 1. Cipher.getInstance("...") or MessageDigest.getInstance("...")
          if (node.type === ASTNodeType.METHOD_INVOCATION && node.methodName === 'getInstance') {
            const arg = node.arguments?.[0];
            if (arg?.type === ASTNodeType.LITERAL && typeof arg.value === 'string') {
              const algo = arg.value.toUpperCase();

              // Check broken ciphers
              for (const wc of WEAK_CIPHERS) {
                if (algo.startsWith(wc)) {
                  findings.push(this.createFinding({
                    file: ast.file,
                    line: node.line,
                    col: node.col,
                    message: `Weak or broken symmetric cipher algorithm used: ${arg.value}`,
                    snippet: `Cipher.getInstance("${arg.value}")`,
                    confidence: 'HIGH'
                  }));
                  break;
                }
              }

              // Check ECB mode: e.g. "AES/ECB/PKCS5Padding"
              if (algo.includes('/ECB/')) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Insecure ECB block cipher mode used (does not provide semantic security)',
                  snippet: `Cipher.getInstance("${arg.value}")`,
                  confidence: 'HIGH'
                }));
              }

              // Check weak hashes
              for (const wh of WEAK_HASHES) {
                if (algo === wh) {
                  findings.push(this.createFinding({
                    file: ast.file,
                    line: node.line,
                    col: node.col,
                    message: `Cryptographically broken hash function used: ${arg.value}`,
                    snippet: `MessageDigest.getInstance("${arg.value}")`,
                    confidence: 'HIGH'
                  }));
                  break;
                }
              }
            }
          }

          // 2. new Random() used in security contexts
          if (node.type === ASTNodeType.NEW_CLASS && node.className === 'Random') {
            findings.push(this.createFinding({
              file: ast.file,
              line: node.line,
              col: node.col,
              message: 'Predictable pseudo-random number generator java.util.Random instantiated (use SecureRandom)',
              snippet: 'new Random()',
              confidence: 'HIGH'
            }));
          }
        });
      }
    }

    return findings;
  }
}
