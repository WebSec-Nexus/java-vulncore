import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { EurekaSecurityVerifier, EUREKA_SECURITY_RULES } from '../src/eureka/eureka_security_verifier.mjs';

test('EUREKA-SEC-001 flags unauthenticated cleartext defaultZone URL in source', () => {
  const verifier = new EurekaSecurityVerifier();
  const javaCode = `
    public class EurekaConfig {
      public void setup() {
        String serviceUrl = "http://localhost:8761/eureka/";
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'EurekaConfig.java');
  const f = findings.find(x => x.ruleId === 'EUREKA-SEC-001');
  assert.ok(f, 'Should flag cleartext unauthenticated defaultZone URL');
  assert.equal(f.severity, 'HIGH');
});

test('EUREKA-SEC-001 flags empty Consul discovery acl-token in config file', () => {
  const verifier = new EurekaSecurityVerifier();
  const config = `
    spring.cloud.consul.host=localhost
    spring.cloud.consul.discovery.acl-token=""
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_consul.properties');
  fs.writeFileSync(tmpPath, config, 'utf8');
  try {
    const findings = verifier.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'EUREKA-SEC-001');
    assert.ok(f, 'Should flag empty acl-token in Consul properties');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('EUREKA-SEC-002 flags setNonSecurePortEnabled(true) in Eureka client config', () => {
  const verifier = new EurekaSecurityVerifier();
  const javaCode = `
    public class InstanceSetup {
      public void configure(EurekaInstanceConfigBean bean) {
        bean.setNonSecurePortEnabled(true);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'InstanceSetup.java');
  const f = findings.find(x => x.ruleId === 'EUREKA-SEC-002');
  assert.ok(f, 'Should flag non-secure port enabled');
});

test('EUREKA-SEC-002 flags cleartext HTTP Consul scheme in application.yml', () => {
  const verifier = new EurekaSecurityVerifier();
  const yaml = `
    spring:
      cloud:
        consul:
          discovery:
            scheme: http
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_consul.yml');
  fs.writeFileSync(tmpPath, yaml, 'utf8');
  try {
    const findings = verifier.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'EUREKA-SEC-002');
    assert.ok(f, 'Should flag http scheme in Consul config');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('EUREKA-SEC-003 flags dynamic user input injected into instance metadataMap', () => {
  const verifier = new EurekaSecurityVerifier();
  const javaCode = `
    public class MetadataController {
      public void register(InstanceInfo info, HttpServletRequest request) {
        String customVal = request.getParameter("tag");
        info.getMetadata().put("routingTag", customVal);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'MetadataController.java');
  const f = findings.find(x => x.ruleId === 'EUREKA-SEC-003');
  assert.ok(f, 'Should flag dynamic user input into metadataMap');
});

test('EUREKA-SEC-004 flags useDnsForFetchingServiceUrls=true in configuration', () => {
  const verifier = new EurekaSecurityVerifier();
  const prop = `
    eureka.client.use-dns-for-fetching-service-urls=true
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_dns.properties');
  fs.writeFileSync(tmpPath, prop, 'utf8');
  try {
    const findings = verifier.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'EUREKA-SEC-004');
    assert.ok(f, 'Should flag DNS SRV lookups without verification');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('EurekaSecurityVerifier exports structured JSON and Markdown reports', () => {
  const verifier = new EurekaSecurityVerifier();
  const findings = [
    {
      ruleId: 'EUREKA-SEC-001',
      cwe: 'CWE-306',
      name: 'Unauthenticated Service Registry',
      severity: 'HIGH',
      filename: 'EurekaConfig.java',
      line: 12,
      message: 'Unauthenticated defaultZone'
    }
  ];
  const outJson = path.join(process.cwd(), 'temp_eureka_report.json');
  const outMd = path.join(process.cwd(), 'temp_eureka_report.md');
  try {
    verifier.exportEurekaReport(findings, outJson, 'json');
    assert.ok(fs.existsSync(outJson));
    const parsed = JSON.parse(fs.readFileSync(outJson, 'utf8'));
    assert.equal(parsed.summary.high, 1);

    verifier.exportEurekaReport(findings, outMd, 'markdown');
    assert.ok(fs.existsSync(outMd));
    const md = fs.readFileSync(outMd, 'utf8');
    assert.ok(md.includes('EUREKA-SEC-001'));
  } finally {
    if (fs.existsSync(outJson)) fs.unlinkSync(outJson);
    if (fs.existsSync(outMd)) fs.unlinkSync(outMd);
  }
});
