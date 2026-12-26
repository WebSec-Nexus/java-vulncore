import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { CamelSecurityAuditor, CAMEL_SECURITY_RULES } from '../src/camel/camel_security_auditor.mjs';

test('CAMEL-SEC-001 flags dynamic route injection in toD() with string concatenation', () => {
  const auditor = new CamelSecurityAuditor();
  const javaCode = `
    public class CamelRouteBuilder extends RouteBuilder {
      public void configure() {
        from("direct:start")
          .toD("http://internal-service.local/" + targetPath);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'CamelRouteBuilder.java');
  const f = findings.find(x => x.ruleId === 'CAMEL-SEC-001');
  assert.ok(f, 'Should flag dynamic route in toD');
  assert.equal(f.severity, 'CRITICAL');
});

test('CAMEL-SEC-001 flags ProducerTemplate sendBodyAndHeader with dynamic endpoint', () => {
  const auditor = new CamelSecurityAuditor();
  const javaCode = `
    public class OrderDispatcher {
      private ProducerTemplate producerTemplate;
      public void dispatch(String userEndpoint, Object payload) {
        producerTemplate.sendBodyAndHeader(userEndpoint, payload, "foo", "bar");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'OrderDispatcher.java');
  const f = findings.find(x => x.ruleId === 'CAMEL-SEC-001');
  assert.ok(f, 'Should flag ProducerTemplate with dynamic destination');
});

test('CAMEL-SEC-001 does not flag static pre-defined route endpoints', () => {
  const auditor = new CamelSecurityAuditor();
  const javaCode = `
    public class StaticRoute extends RouteBuilder {
      public void configure() {
        from("direct:orders")
          .to("log:orders")
          .to("direct:process");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'StaticRoute.java');
  const f = findings.filter(x => x.ruleId === 'CAMEL-SEC-001');
  assert.equal(f.length, 0, 'Static routes should not trigger route injection');
});

test('CAMEL-SEC-002 flags sensitive Camel header assignment with untrusted input', () => {
  const auditor = new CamelSecurityAuditor();
  const javaCode = `
    public class ProxyRouter extends RouteBuilder {
      public void configure() {
        from("direct:proxy")
          .setHeader(Exchange.HTTP_URI, simple("\${header.targetUrl}"))
          .to("http://upstream");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'ProxyRouter.java');
  const f = findings.find(x => x.ruleId === 'CAMEL-SEC-002');
  assert.ok(f, 'Should flag Exchange.HTTP_URI header assignment with simple header expression');
  assert.equal(f.severity, 'HIGH');
});

test('CAMEL-SEC-003 flags unmarshal().xstream() without class permissions', () => {
  const auditor = new CamelSecurityAuditor();
  const javaCode = `
    public class XmlProcessor extends RouteBuilder {
      public void configure() {
        from("direct:xml")
          .unmarshal().xstream()
          .to("mock:result");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'XmlProcessor.java');
  const f = findings.find(x => x.ruleId === 'CAMEL-SEC-003');
  assert.ok(f, 'Should flag unmarshal().xstream() without permissions');
  assert.equal(f.severity, 'HIGH');
});

test('CAMEL-SEC-003 approves unmarshal().xstream() with permissions configured', () => {
  const auditor = new CamelSecurityAuditor();
  const javaCode = `
    public class SecureXmlProcessor extends RouteBuilder {
      public void configure() {
        from("direct:xml")
          .unmarshal().xstream().permissions("-*,+com.example.model.*")
          .to("mock:result");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SecureXmlProcessor.java');
  const f = findings.filter(x => x.ruleId === 'CAMEL-SEC-003');
  assert.equal(f.length, 0, 'Should approve xstream with explicit permissions');
});

test('CAMEL-SEC-003 flags wildcard xstream permissions in application.properties', () => {
  const auditor = new CamelSecurityAuditor();
  const properties = `
    camel.dataformat.xstream.permissions=*
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_camel_xstream.properties');
  fs.writeFileSync(tmpPath, properties, 'utf8');
  try {
    const findings = auditor.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'CAMEL-SEC-003');
    assert.ok(f, 'Should flag wildcard xstream permissions in config');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('CAMEL-SEC-004 flags cleartext activemq tcp broker transport in route', () => {
  const auditor = new CamelSecurityAuditor();
  const javaCode = `
    public class JmsRoute extends RouteBuilder {
      public void configure() {
        from("activemq:tcp://broker.corp.internal:61616")
          .to("log:messages");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'JmsRoute.java');
  const f = findings.find(x => x.ruleId === 'CAMEL-SEC-004');
  assert.ok(f, 'Should flag cleartext activemq:tcp:// broker endpoint');
  assert.equal(f.severity, 'MEDIUM');
});

test('CAMEL-SEC-004 flags unencrypted broker-url in application.properties', () => {
  const auditor = new CamelSecurityAuditor();
  const properties = `
    camel.component.activemq.broker-url=tcp://localhost:61616
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_camel_broker.properties');
  fs.writeFileSync(tmpPath, properties, 'utf8');
  try {
    const findings = auditor.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'CAMEL-SEC-004');
    assert.ok(f, 'Should flag tcp:// broker URL in properties');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('CamelSecurityAuditor exports JSON and Markdown reports accurately', () => {
  const auditor = new CamelSecurityAuditor();
  const sampleFindings = [
    {
      ruleId: 'CAMEL-SEC-001',
      cwe: 'CWE-94',
      name: 'Dynamic Recipient List & Endpoint Route Injection',
      severity: 'CRITICAL',
      filename: 'OrderRouter.java',
      line: 42,
      col: 1,
      snippet: 'from("direct:in").toD("http://" + target);',
      message: 'Dynamic endpoint route injection.',
      remediation: 'Use allowlist validation.'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'temp_camel_report.json');
  const tmpMd = path.join(process.cwd(), 'temp_camel_report.md');

  try {
    auditor.exportCamelReport(sampleFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsed.subsystem, 'camel-security-auditor');
    assert.equal(parsed.summary.critical, 1);

    auditor.exportCamelReport(sampleFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('Apache Camel & Spring Integration Security Audit Report'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
