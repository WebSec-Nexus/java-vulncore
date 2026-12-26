import test from 'node:test';
import assert from 'node:assert/strict';
import { ConsoleReporter, JsonReporter, SarifReporter, MarkdownReporter } from '../src/reporter/index.mjs';

const mockResults = {
  engine: 'java-vulncore',
  version: '1.0.0',
  target: 'tests/fixtures',
  scanTimeMs: 42,
  findings: [
    {
      ruleId: 'JAVA-SEC-001',
      ruleName: 'JNDI & Log4Shell Injection',
      severity: 'CRITICAL',
      cwe: 'CWE-917',
      owasp: 'A05:2026',
      file: 'Test.java',
      line: 15,
      col: 8,
      message: 'JNDI lookup vulnerability',
      snippet: 'ctx.lookup(uri)',
      confidence: 'HIGH',
      remediation: 'Avoid untrusted JNDI lookups'
    },
    {
      ruleId: 'CVE-2021-44228',
      ruleName: 'Log4Shell RCE',
      severity: 'CRITICAL',
      type: 'SCA',
      cwe: 'CWE-917',
      owasp: 'A03:2026',
      manifest: 'pom.xml',
      line: 22,
      col: 1,
      message: 'Vulnerable Log4j dependency',
      component: 'org.apache.logging.log4j:log4j-core',
      version: '2.14.1',
      confidence: 'HIGH',
      remediation: 'Upgrade to 2.17.1'
    }
  ]
};

test('ConsoleReporter formats ASCII terminal output', () => {
  const output = ConsoleReporter.format(mockResults);
  assert(output.includes('JAVA-VULNCORE ENTERPRISE SECURITY AUDIT REPORT'));
  assert(output.includes('JAVA-SEC-001'));
  assert(output.includes('CVE-2021-44228'));
  assert(output.includes('Critical'));
});

test('JsonReporter outputs valid structured JSON', () => {
  const jsonStr = JsonReporter.format(mockResults);
  const parsed = JSON.parse(jsonStr);
  assert.equal(parsed.scanner.name, 'java-vulncore');
  assert.equal(parsed.summary.totalFindings, 2);
  assert.equal(parsed.summary.critical, 2);
  assert.equal(parsed.findings.length, 2);
});

test('SarifReporter outputs compliant OASIS SARIF 2.1.0 JSON', () => {
  const sarifStr = SarifReporter.format(mockResults);
  const parsed = JSON.parse(sarifStr);
  assert.equal(parsed.version, '2.1.0');
  assert.equal(parsed.runs.length, 1);
  assert.equal(parsed.runs[0].tool.driver.name, 'java-vulncore');
  assert.equal(parsed.runs[0].results.length, 2);
  assert.equal(parsed.runs[0].results[0].ruleId, 'JAVA-SEC-001');
  assert.equal(parsed.runs[0].results[0].level, 'error');
});

test('MarkdownReporter outputs executive markdown table', () => {
  const md = MarkdownReporter.format(mockResults);
  assert(md.includes('# Security Audit Report'));
  assert(md.includes('JAVA-SEC-001'));
  assert(md.includes('OWASP Top 10 (2026 Compliant)'));
});
