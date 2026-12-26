// Role: Curated Maven Central CVE Knowledge Base
// Flow: Artifact Group & ArtifactId mapping -> Vulnerable version range -> Advisory metadata & remediation
// Boundary: Pure JavaScript ESM, zero external dependencies

export const MavenCveCatalog = [
  {
    cve: 'CVE-2021-44228',
    name: 'Log4Shell JNDI Remote Code Execution',
    groupId: 'org.apache.logging.log4j',
    artifactId: 'log4j-core',
    vulnerableRange: '[2.0-beta9, 2.15.0)',
    severity: 'CRITICAL',
    cvssScore: 10.0,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    cwe: 'CWE-917',
    description: 'Apache Log4j2 JNDI features used in configuration, log messages, and parameters do not protect against attacker-controlled LDAP and other JNDI related endpoints.',
    remediation: 'Upgrade org.apache.logging.log4j:log4j-core to version 2.17.1 or higher.'
  },
  {
    cve: 'CVE-2022-22965',
    name: 'Spring4Shell ClassLoader Remote Code Execution',
    groupId: 'org.springframework',
    artifactId: 'spring-beans',
    vulnerableRange: '[5.3.0, 5.3.18)',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwe: 'CWE-94',
    description: 'Spring Framework data binding mechanism allows ClassLoader access via AccessLogValve parameter injection leading to arbitrary code execution.',
    remediation: 'Upgrade org.springframework:spring-beans to 5.3.18+ or 5.2.20+.'
  },
  {
    cve: 'CVE-2019-12384',
    name: 'Jackson-databind Polymorphic Typing Deserialization RCE',
    groupId: 'com.fasterxml.jackson.core',
    artifactId: 'jackson-databind',
    vulnerableRange: '[2.0.0, 2.9.9.1)',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwe: 'CWE-502',
    description: 'FasterXML jackson-databind mishandles default typing when using ch.qos.logback.core.db.DriverManagerConnectionSource gadgets.',
    remediation: 'Upgrade com.fasterxml.jackson.core:jackson-databind to 2.9.9.1 or 2.13.0+.'
  },
  {
    cve: 'CVE-2022-25845',
    name: 'Fastjson AutoType Bypass Deserialization RCE',
    groupId: 'com.alibaba',
    artifactId: 'fastjson',
    vulnerableRange: '[, 1.2.83)',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwe: 'CWE-502',
    description: 'Fastjson prior to 1.2.83 contains an AutoType check bypass vulnerability, allowing unauthenticated remote code execution via malicious JSON payloads.',
    remediation: 'Upgrade com.alibaba:fastjson to version 1.2.83 or switch to fastjson2.'
  },
  {
    cve: 'CVE-2015-7501',
    name: 'Apache Commons Collections InvokerTransformer Deserialization RCE',
    groupId: 'commons-collections',
    artifactId: 'commons-collections',
    vulnerableRange: '[3.0, 3.2.2)',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwe: 'CWE-502',
    description: 'Apache Commons Collections InvokerTransformer allows arbitrary method invocation during Java object deserialization.',
    remediation: 'Upgrade commons-collections:commons-collections to version 3.2.2 or higher.'
  },
  {
    cve: 'CVE-2024-38816',
    name: 'Spring Framework Path Traversal Vulnerability',
    groupId: 'org.springframework',
    artifactId: 'spring-webmvc',
    vulnerableRange: '[6.0.0, 6.0.24)',
    severity: 'HIGH',
    cvssScore: 8.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L',
    cwe: 'CWE-22',
    description: 'Applications using RouterFunctions or HttpWebHandlerAdapter to serve static resources are vulnerable to path traversal.',
    remediation: 'Upgrade org.springframework:spring-webmvc to 6.0.24 or 6.1.13+.'
  }
];
