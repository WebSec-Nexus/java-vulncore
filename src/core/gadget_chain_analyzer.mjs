// Role: Extended Java Deserialization Gadget Chain Mapping Engine
// Flow: Map known gadget families (Beanutils, ROME, Groovy, Spring, Collections) -> audit custom readObject callbacks -> calculate gadget reachability
// Boundary: Pure JavaScript ESM, zero external dependencies

import { ASTNodeType, JavaParser } from './java_ast_parser.mjs';

export const KNOWN_GADGET_LIBRARIES = [
  {
    family: 'Commons-Beanutils',
    classes: ['BeanComparator', 'PropertyUtils'],
    cve: 'CVE-2019-10086',
    risk: 'CRITICAL',
    trigger: 'BeanComparator.compare() calls PropertyUtils.getProperty() during PriorityQueue.readObject()',
    remediation: 'Upgrade commons-beanutils to >= 1.9.4 or set BeanComparator.suppressProperties'
  },
  {
    family: 'ROME Tools',
    classes: ['ToStringBean', 'EqualsBean', 'ObjectBean'],
    cve: 'CVE-2015-5254',
    risk: 'CRITICAL',
    trigger: 'ToStringBean.toString() triggers getter reflection via BadAttributeValueExpException.readObject()',
    remediation: 'Upgrade rome to >= 1.7.0 or avoid native deserialization of untrusted XML/feeds'
  },
  {
    family: 'Groovy',
    classes: ['ConvertedClosure', 'MethodClosure', 'Expando'],
    cve: 'CVE-2015-3253',
    risk: 'CRITICAL',
    trigger: 'ConvertedClosure dynamic invocation dispatches to MethodClosure.call() invoking Runtime.exec',
    remediation: 'Upgrade groovy to >= 2.4.4 and configure secure AST transformations'
  },
  {
    family: 'Spring Framework',
    classes: ['PropertyPathFactoryBean', 'TypeConverter'],
    cve: 'CVE-2016-1000027',
    risk: 'HIGH',
    trigger: 'PropertyPathFactoryBean evaluates arbitrary bean property getters during initialization',
    remediation: 'Upgrade spring-core and configure ValidatingObjectInputStream or ObjectInputFilter'
  },
  {
    family: 'Commons-Collections',
    classes: ['InvokerTransformer', 'InstantiateTransformer', 'CloneTransformer', 'LazyMap', 'TiedMapEntry'],
    cve: 'CVE-2015-7501',
    risk: 'CRITICAL',
    trigger: 'InvokerTransformer reflection chain executed via LazyMap.get() or TiedMapEntry.hashCode()',
    remediation: 'Upgrade commons-collections to >= 3.2.2 or 4.1; remove InvokerTransformer serialization support'
  }
];

export class GadgetChainAnalyzer {
  constructor() {
    this.knownLibraries = KNOWN_GADGET_LIBRARIES;
  }

  // Detect custom serializable classes with dangerous readObject / readResolve implementations
  analyzeCustomGadgets(ast) {
    const findings = [];
    if (!ast || !ast.types) return findings;

    for (const type of ast.types) {
      const implementsList = type.implements || [];
      const isSerializable = implementsList.includes('Serializable') ||
        implementsList.includes('Externalizable') ||
        type.extends === 'Serializable';

      if (!isSerializable) continue;

      for (const method of type.methods || []) {
        if (!['readObject', 'readResolve', 'writeReplace'].includes(method.name)) {
          continue;
        }

        let hasReflectionOrExec = false;
        let dangerousCallSnippet = '';

        if (method.body) {
          JavaParser.walk(method.body, node => {
            if (node.type === ASTNodeType.METHOD_INVOCATION) {
              const name = node.methodName;
              if (['invoke', 'exec', 'lookup', 'forName', 'newInstance', 'loadClass'].includes(name)) {
                hasReflectionOrExec = true;
                dangerousCallSnippet = `${node.object?.name || ''}.${name}()`;
              }
            }
          });
        }

        if (hasReflectionOrExec) {
          findings.push({
            ruleId: 'JAVA-SEC-002',
            file: ast.file,
            line: method.line || type.line,
            severity: 'CRITICAL',
            cwe: 'CWE-502',
            title: 'Custom Insecure Deserialization Gadget in readObject()',
            message: `Class ${type.name} implements Serializable and executes dangerous operation ${dangerousCallSnippet} in ${method.name}() callback`,
            snippet: `${type.name}.${method.name}()`,
            confidence: 'HIGH'
          });
        }
      }
    }

    return findings;
  }

  // Scan import statements and class usages for known gadget chain classes
  matchKnownGadgetImports(ast) {
    const matched = [];
    const imports = ast.imports || [];

    for (const imp of imports) {
      const impPath = typeof imp === 'string' ? imp : (imp.name || imp.path || '');
      for (const lib of this.knownLibraries) {
        for (const cls of lib.classes) {
          if (impPath.includes(cls)) {
            matched.push({
              family: lib.family,
              matchedClass: cls,
              cve: lib.cve,
              risk: lib.risk,
              trigger: lib.trigger,
              file: ast.file,
              line: imp.line || 1
            });
          }
        }
      }
    }

    return matched;
  }

  // Correlate with project dependencies from Maven/Gradle manifests
  correlateDependencies(dependencies = []) {
    const reachableFamilies = [];

    for (const dep of dependencies) {
      const art = (dep.artifactId || '').toLowerCase();
      const grp = (dep.groupId || '').toLowerCase();

      if (art.includes('commons-beanutils') || (grp.includes('commons-beanutils'))) {
        reachableFamilies.push(this.knownLibraries.find(l => l.family === 'Commons-Beanutils'));
      }
      if (art.includes('rome') || grp.includes('com.rometools') || grp.includes('rome')) {
        reachableFamilies.push(this.knownLibraries.find(l => l.family === 'ROME Tools'));
      }
      if (art.includes('groovy') || grp.includes('org.codehaus.groovy')) {
        reachableFamilies.push(this.knownLibraries.find(l => l.family === 'Groovy'));
      }
      if (art.includes('commons-collections') || grp.includes('commons-collections')) {
        reachableFamilies.push(this.knownLibraries.find(l => l.family === 'Commons-Collections'));
      }
    }

    return reachableFamilies.filter(Boolean);
  }
}
