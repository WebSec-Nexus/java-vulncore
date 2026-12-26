// Role: JAVA-SEC-002 - Insecure Deserialization Detector
// Flow: Detect ObjectInputStream.readObject, Jackson polymorphic typing, and Fastjson AutoType RCE vectors
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';
import { TaintEngine } from '../core/taint_engine.mjs';
import { GadgetChainAnalyzer } from '../core/gadget_chain_analyzer.mjs';

export class DeserializationRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-002',
      name: 'Insecure Deserialization & Gadget Chain Risk',
      description: 'Deserializing untrusted byte streams or enabling polymorphic type handling can allow remote code execution via gadget chains.',
      severity: 'CRITICAL',
      cwe: 'CWE-502',
      owasp: 'A08:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      remediation: 'Avoid Java native serialization; enforce ObjectInputFilter / ValidatingObjectInputStream; disable Jackson default typing and use SafeConstructor in YAML.'
    });
    this.gadgetAnalyzer = new GadgetChainAnalyzer();
  }

  check(ast, context = {}) {
    const findings = [];
    const taint = new TaintEngine(ast);
    taint.analyzeAll();

    // 0. Detect custom application gadget implementations
    const customGadgets = this.gadgetAnalyzer.analyzeCustomGadgets(ast);
    for (const cg of customGadgets) {
      findings.push(this.createFinding(cg));
    }

    const matchedImports = this.gadgetAnalyzer.matchKnownGadgetImports(ast);
    const reachableDeps = this.gadgetAnalyzer.correlateDependencies(context.dependencies || []);
    const gadgetNotice = [...matchedImports.map(m => `${m.family} (${m.cve})`), ...reachableDeps.map(d => `${d.family} (${d.cve})`)];
    const gadgetSuffix = gadgetNotice.length > 0 ? ` [Active Gadget Chains on Path: ${gadgetNotice.join(', ')}]` : '';

    for (const type of ast.types || []) {
      for (const method of type.methods || []) {
        if (!method.body) continue;

        let hasFilterSet = false;
        // Check if ObjectInputFilter or safe filter is configured in method
        JavaParser.walk(method.body, node => {
          if (node.type === ASTNodeType.METHOD_INVOCATION) {
            if (node.methodName === 'setObjectInputFilter' || node.methodName === 'accept' || node.methodName === 'reject') {
              hasFilterSet = true;
            }
          }
        });

        JavaParser.walk(method.body, node => {
          if (node.type === ASTNodeType.METHOD_INVOCATION) {
            // 1. ObjectInputStream.readObject()
            if (['readObject', 'readUnshared'].includes(node.methodName)) {
              if (!hasFilterSet) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: `Native Java deserialization call without active ObjectInputFilter validation${gadgetSuffix}`,
                  snippet: `${node.object?.name || 'ois'}.${node.methodName}()`,
                  confidence: 'HIGH'
                }));
              }
            }

            // 2. Jackson polymorphic typing
            if (['enableDefaultTyping', 'activateDefaultTyping'].includes(node.methodName)) {
              findings.push(this.createFinding({
                file: ast.file,
                line: node.line,
                col: node.col,
                message: 'Insecure Jackson polymorphic typing enabled (enables arbitrary gadget instantiations)',
                snippet: `${node.object?.name || 'mapper'}.${node.methodName}(...)`,
                confidence: 'HIGH'
              }));
            }

            // 3. Fastjson parseObject without SafeMode or tainted input
            if (node.methodName === 'parseObject' && node.object?.name === 'JSON') {
              const arg = node.arguments?.[0];
              const isTainted = taint.isExpressionTainted(arg, taint.taintedSymbols.get(method.name) || new Set());
              if (isTainted || arg?.type !== ASTNodeType.LITERAL) {
                findings.push(this.createFinding({
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  message: 'Fastjson parseObject() with dynamic untrusted input is vulnerable to AutoType bypass RCE',
                  snippet: 'JSON.parseObject(...)',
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
