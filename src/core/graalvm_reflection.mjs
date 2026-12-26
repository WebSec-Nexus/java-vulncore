// Role: GraalVM Native Image Reflection Configuration Auditor
// Flow: Inspect reflect-config.json files -> match unsafe classes & reflective methods -> generate security findings
// Boundary: Pure JavaScript ESM, zero external dependencies

export const DANGEROUS_REFLECTION_CLASSES = [
  {
    pattern: /^java\.lang\.(Runtime|ProcessBuilder|ProcessImpl)$/,
    category: 'COMMAND_EXECUTION',
    severity: 'CRITICAL',
    cwe: 'CWE-470',
    title: 'Arbitrary Command Execution via Native Reflection',
    description: 'Registering process execution classes in GraalVM reflection configuration enables runtime RCE bypass.'
  },
  {
    pattern: /^javax\.naming\.(InitialContext|directory\.InitialDirContext)$/,
    category: 'JNDI_INJECTION',
    severity: 'CRITICAL',
    cwe: 'CWE-470',
    title: 'JNDI Lookup via Native Reflection',
    description: 'Enabling reflection on JNDI InitialContext facilitates Log4Shell and remote JNDI injection.'
  },
  {
    pattern: /^java\.io\.(ObjectInputStream|ObjectInput)$/,
    category: 'DESERIALIZATION',
    severity: 'HIGH',
    cwe: 'CWE-502',
    title: 'Insecure Deserialization via Native Reflection',
    description: 'Enabling reflection on ObjectInputStream allows unconstrained deserialization gadget instantiation.'
  },
  {
    pattern: /^(sun\.misc|jdk\.internal\.misc)\.Unsafe$/,
    category: 'UNSAFE_MEMORY',
    severity: 'CRITICAL',
    cwe: 'CWE-470',
    title: 'Direct Memory Manipulation via Native Reflection',
    description: 'Exposing sun.misc.Unsafe to native image reflection breaks JVM memory safety guarantees.'
  },
  {
    pattern: /^java\.lang\.ClassLoader$/,
    category: 'CLASS_LOADING',
    severity: 'HIGH',
    cwe: 'CWE-470',
    title: 'Dynamic ClassLoader via Native Reflection',
    description: 'Allowing reflective access to ClassLoader enables runtime injection of arbitrary bytecode.'
  },
  {
    pattern: /^org\.apache\.commons\.(collections\.functors\..*|beanutils\.BeanComparator)$/,
    category: 'GADGET_CHAIN',
    severity: 'HIGH',
    cwe: 'CWE-502',
    title: 'Known Gadget Chain Class Exposed in Native Reflection',
    description: 'Exposing Commons Collections or BeanUtils gadget classes in GraalVM native image permits gadget exploitation.'
  }
];

export class GraalvmReflectionScanner {
  constructor() {
    this.ruleId = 'JAVA-SEC-013';
  }

  scanReflectConfigJson(jsonContent, filePath = 'reflect-config.json') {
    const findings = [];
    let parsed = null;

    try {
      parsed = typeof jsonContent === 'string' ? JSON.parse(jsonContent) : jsonContent;
    } catch (err) {
      return [{
        ruleId: this.ruleId,
        file: filePath,
        line: 1,
        severity: 'LOW',
        cwe: 'CWE-20',
        message: `Malformed GraalVM reflection configuration JSON: ${err.message}`
      }];
    }

    if (!Array.isArray(parsed)) {
      return findings;
    }

    for (let index = 0; index < parsed.length; index++) {
      const entry = parsed[index];
      const className = entry.name;
      if (!className) continue;

      const hasReflectiveAccess = entry.allPublicConstructors ||
        entry.allDeclaredConstructors ||
        entry.allPublicMethods ||
        entry.allDeclaredMethods ||
        entry.unsafeAllocated ||
        (Array.isArray(entry.methods) && entry.methods.length > 0);

      if (!hasReflectiveAccess) continue;

      for (const dangerous of DANGEROUS_REFLECTION_CLASSES) {
        if (dangerous.pattern.test(className)) {
          findings.push({
            ruleId: this.ruleId,
            file: filePath,
            line: index + 1,
            severity: dangerous.severity,
            cwe: dangerous.cwe,
            title: dangerous.title,
            message: `${dangerous.title}: ${className} has active reflection permissions in GraalVM configuration`,
            snippet: `"name": "${className}"`,
            remediation: 'Remove dangerous JDK or gadget classes from reflect-config.json; configure precise method filters or use build-time initialization.'
          });
          break;
        }
      }
    }

    return findings;
  }
}
