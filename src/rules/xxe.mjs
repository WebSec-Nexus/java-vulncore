// Role: JAVA-SEC-008 - XML External Entity (XXE) Detector
// Flow: Detect XML parsers (DocumentBuilderFactory, SAXParserFactory, XMLInputFactory) configured without disabling DTDs or external entities
// Boundary: Pure JavaScript ESM, zero external dependencies

import { BaseRule } from './base_rule.mjs';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';

export class XxeRule extends BaseRule {
  constructor() {
    super({
      id: 'JAVA-SEC-008',
      name: 'XML External Entity (XXE)',
      description: 'Parsing XML documents without disabling DOCTYPE declarations or external entity resolution can lead to local file disclosure and SSRF.',
      severity: 'HIGH',
      cwe: 'CWE-611',
      owasp: 'A05:2026',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
      remediation: 'Disable DTDs via setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) on parser factories.'
    });
  }

  check(ast, context = {}) {
    const findings = [];

    for (const type of ast.types || []) {
      for (const method of type.methods || []) {
        if (!method.body) continue;

        let hasDisallowDocType = false;
        let hasSafeEntities = false;
        let parserParseNode = null;
        let factoryInitNode = null;

        JavaParser.walk(method.body, node => {
          // Check factory creation
          if (node.type === ASTNodeType.METHOD_INVOCATION &&
              node.methodName === 'newInstance' &&
              ['DocumentBuilderFactory', 'SAXParserFactory', 'XMLInputFactory', 'TransformerFactory'].includes(node.object?.name)) {
            factoryInitNode = node;
          }

          // Check feature setting
          if (node.type === ASTNodeType.METHOD_INVOCATION &&
              (node.methodName === 'setFeature' || node.methodName === 'setProperty')) {
            const featureArg = node.arguments?.[0];
            const valArg = node.arguments?.[1];

            if (featureArg?.type === ASTNodeType.LITERAL && typeof featureArg.value === 'string') {
              if (featureArg.value.includes('disallow-doctype-decl') && valArg?.value === true) {
                hasDisallowDocType = true;
              }
              if (featureArg.value.includes('external-general-entities') && valArg?.value === false) {
                hasSafeEntities = true;
              }
            }
          }

          // Check parse call
          if (node.type === ASTNodeType.METHOD_INVOCATION &&
              ['parse', 'createXMLStreamReader', 'transform'].includes(node.methodName)) {
            parserParseNode = node;
          }
        });

        // If XML parsing happens without safe features configured
        if ((factoryInitNode || parserParseNode) && !hasDisallowDocType && !hasSafeEntities) {
          const reportNode = parserParseNode || factoryInitNode;
          findings.push(this.createFinding({
            file: ast.file,
            line: reportNode.line,
            col: reportNode.col,
            message: 'XML parser instantiated or executed without disabling external DTD entities (disallow-doctype-decl)',
            snippet: `${reportNode.object?.name || 'parser'}.${reportNode.methodName}(...)`,
            confidence: 'HIGH'
          }));
        }
      }
    }

    return findings;
  }
}
