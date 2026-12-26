// Role: JAVA-SEC-007 - Path Traversal & Zip Slip Detector
// Flow: Detect File, FileInputStream, Paths.get, and ZipEntry.getName() extraction without canonical prefix checks
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';
import { TaintEngine } from '../core/taint_engine.mjs';

export class PathTraversalRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-007',
      name: 'Path Traversal & Zip Slip',
      description: 'Accessing or writing filesystem paths constructed with unvalidated input or Zip archive entry names can allow reading or overwriting arbitrary files.',
      severity: 'HIGH',
      cwe: 'CWE-22',
      owasp: 'A01:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L',
      remediation: 'Resolve canonical paths via file.getCanonicalFile() and verify that the destination starts with the intended base directory path.'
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

        const canonicalValidatedVars = new Set();
        const canonicalToSourceVar = new Map();

        // Pass 1: Identify canonical/normalized variables and boundary startsWith checks
        JavaParser.walk(method.body, node => {
          if (node.type === ASTNodeType.VARIABLE_DECLARATION && node.initializer) {
            if (node.initializer.type === ASTNodeType.METHOD_INVOCATION) {
              if (['getCanonicalPath', 'getCanonicalFile', 'toRealPath', 'normalize'].includes(node.initializer.methodName)) {
                const root = taint.getRootIdentifier(node.initializer);
                if (root) {
                  canonicalToSourceVar.set(node.name, root);
                }
              }
            }
          }
          if (node.type === ASTNodeType.METHOD_INVOCATION && node.methodName === 'startsWith') {
            const root = taint.getRootIdentifier(node.object);
            if (root) {
              canonicalValidatedVars.add(root);
              if (canonicalToSourceVar.has(root)) {
                canonicalValidatedVars.add(canonicalToSourceVar.get(root));
              }
            }
          }
        });

        // Pass 2: Mark safe declarations
        JavaParser.walk(method.body, node => {
          if (node.type === ASTNodeType.VARIABLE_DECLARATION && node.initializer) {
            if (canonicalValidatedVars.has(node.name)) {
              node.initializer._canonicalSafe = true;
            }
          }
        });

        // Pass 3: Detect vulnerable sinks
        JavaParser.walk(method.body, node => {
          // 1. new File(...) / new FileInputStream(...)
          if (node.type === ASTNodeType.NEW_CLASS &&
              ['File', 'FileInputStream', 'FileOutputStream', 'FileReader', 'FileWriter'].includes(node.className)) {
            if (node._canonicalSafe) return;

            for (const arg of node.arguments || []) {
              if (arg.type === ASTNodeType.IDENTIFIER && canonicalValidatedVars.has(arg.name)) continue;

              const isTainted = taint.isExpressionTainted(arg, taintedVars);
              const isZipEntry = arg.type === ASTNodeType.METHOD_INVOCATION && arg.methodName === 'getName';

              if ((isTainted || isZipEntry) && !taint.isExpressionSanitized(arg, sanitizedVars)) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: isZipEntry
                    ? 'Zip Slip vulnerability: archive entry name used directly in file destination without canonical path boundary check'
                    : 'Potential Path Traversal in file operation using unsanitized user-controlled path',
                  snippet: `new ${node.className}(...)`,
                  confidence: 'HIGH'
                }));
                break;
              }
            }
          }

          // 2. Paths.get(...) or Path.of(...)
          if (node.type === ASTNodeType.METHOD_INVOCATION &&
              (node.methodName === 'get' && node.object?.name === 'Paths' ||
               node.methodName === 'of' && node.object?.name === 'Path')) {
            if (node._canonicalSafe) return;

            for (const arg of node.arguments || []) {
              if (arg.type === ASTNodeType.IDENTIFIER && canonicalValidatedVars.has(arg.name)) continue;

              const isTainted = taint.isExpressionTainted(arg, taintedVars);
              if (isTainted && !taint.isExpressionSanitized(arg, sanitizedVars)) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Paths.get()/Path.of() called with tainted path without canonical normalization check',
                  snippet: `${node.object.name}.${node.methodName}(...)`,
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
