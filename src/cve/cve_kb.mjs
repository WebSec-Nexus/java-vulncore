// Role: Java & Spring Common Vulnerabilities and Exposures (CVE) Knowledge Base
// Flow: Pre-compiled metadata, CVSS v3.1 vectors, and CWE mappings for historical and modern Java ecosystem CVEs
// Boundary: Pure JavaScript ESM, zero external dependencies

import { CvssCalculator } from './cvss_calculator.mjs';

export const JAVA_CVE_KB = {
  'CVE-2021-44228': {
    id: 'CVE-2021-44228',
    title: 'Apache Log4j2 JNDI Remote Code Execution (Log4Shell)',
    cwe: 'CWE-917',
    owasp: 'A05:2026',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    affected: ['org.apache.logging.log4j:log4j-core < 2.15.0'],
    fixed: '2.17.1'
  },
  'CVE-2022-22965': {
    id: 'CVE-2022-22965',
    title: 'Spring Framework ClassLoader Data Binding Remote Code Execution (Spring4Shell)',
    cwe: 'CWE-94',
    owasp: 'A05:2026',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    affected: ['org.springframework:spring-beans [5.3.0, 5.3.18)'],
    fixed: '5.3.18, 5.2.20'
  },
  'CVE-2019-12384': {
    id: 'CVE-2019-12384',
    title: 'Jackson-databind Polymorphic Typing Deserialization RCE',
    cwe: 'CWE-502',
    owasp: 'A08:2026',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    affected: ['com.fasterxml.jackson.core:jackson-databind < 2.9.9.1'],
    fixed: '2.9.9.1, 2.10.0'
  },
  'CVE-2024-38816': {
    id: 'CVE-2024-38816',
    title: 'Spring Framework Path Traversal Vulnerability',
    cwe: 'CWE-22',
    owasp: 'A01:2026',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L',
    affected: ['org.springframework:spring-webmvc [6.0.0, 6.0.24)'],
    fixed: '6.0.24, 6.1.13'
  }
};

export function lookupCve(cveId) {
  const item = JAVA_CVE_KB[cveId];
  if (!item) return null;
  const score = CvssCalculator.calculateScore(item.vector);
  const severity = CvssCalculator.getSeverityRating(score);
  return {
    ...item,
    score,
    severity
  };
}
