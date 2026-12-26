import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ResilienceSecurityAuditor, RESILIENCE_SECURITY_RULES } from '../src/resilience/resilience_security_auditor.mjs';

test('RESIL-SEC-001 flags circuit breaker fallback method swallowing security exceptions', () => {
  const auditor = new ResilienceSecurityAuditor();
  const javaCode = `
    public class OrderService {
      @CircuitBreaker(name = "orderCb", fallbackMethod = "orderFallback")
      public OrderDTO getOrder(String id) {
        return remoteClient.call(id);
      }

      public OrderDTO orderFallback(String id, Throwable t) {
        return new OrderDTO("dummy");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'OrderService.java');
  const f = findings.find(x => x.ruleId === 'RESIL-SEC-001');
  assert.ok(f, 'Should flag fallback method that swallows exceptions');
  assert.equal(f.severity, 'HIGH');
});

test('RESIL-SEC-001 approves fallback that rethrows AccessDeniedException', () => {
  const auditor = new ResilienceSecurityAuditor();
  const javaCode = `
    public class SafeOrderService {
      @CircuitBreaker(name = "orderCb", fallbackMethod = "safeFallback")
      public OrderDTO getOrder(String id) {
        return remoteClient.call(id);
      }

      public OrderDTO safeFallback(String id, Throwable t) {
        if (t instanceof AccessDeniedException) {
          throw (AccessDeniedException) t;
        }
        return new OrderDTO("cached");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeOrderService.java');
  const f = findings.find(x => x.ruleId === 'RESIL-SEC-001');
  assert.equal(f, undefined, 'Should not flag safe fallback with AccessDeniedException rethrow');
});

test('RESIL-SEC-002 flags unbounded queueCapacity in ThreadPoolBulkhead', () => {
  const auditor = new ResilienceSecurityAuditor();
  const javaCode = `
    public class BulkheadSetup {
      public void configure() {
        ThreadPoolBulkheadConfig config = ThreadPoolBulkheadConfig.custom()
            .queueCapacity(Integer.MAX_VALUE)
            .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'BulkheadSetup.java');
  const f = findings.find(x => x.ruleId === 'RESIL-SEC-002');
  assert.ok(f, 'Should flag Integer.MAX_VALUE queueCapacity');
});

test('RESIL-SEC-002 flags queueCapacity >= 10000 in application.yml', () => {
  const auditor = new ResilienceSecurityAuditor();
  const yaml = `
    resilience4j.bulkhead:
      thread-pool-bulkhead-properties:
        default:
          queueCapacity: 50000
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_resil.yml');
  fs.writeFileSync(tmpPath, yaml, 'utf8');
  try {
    const findings = auditor.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'RESIL-SEC-002');
    assert.ok(f, 'Should flag high queueCapacity in config');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('RESIL-SEC-003 flags dynamic user input in circuit breaker metric Tags.of', () => {
  const auditor = new ResilienceSecurityAuditor();
  const javaCode = `
    public class MetricsService {
      public void record(String userId) {
        circuitBreakerRegistry.tagged(Tags.of("user", userId));
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'MetricsService.java');
  const f = findings.find(x => x.ruleId === 'RESIL-SEC-003');
  assert.ok(f, 'Should flag dynamic user input in Tags.of');
});

test('RESIL-SEC-004 flags enableExponentialRandomBackoff=false in config', () => {
  const auditor = new ResilienceSecurityAuditor();
  const prop = `
    resilience4j.retry.instances.backend.enableExponentialRandomBackoff=false
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_retry.properties');
  fs.writeFileSync(tmpPath, prop, 'utf8');
  try {
    const findings = auditor.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'RESIL-SEC-004');
    assert.ok(f, 'Should flag disabled exponential random backoff');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('ResilienceSecurityAuditor exports JSON and Markdown reports', () => {
  const auditor = new ResilienceSecurityAuditor();
  const findings = [
    {
      ruleId: 'RESIL-SEC-001',
      cwe: 'CWE-390',
      name: 'Silent Fallback',
      severity: 'HIGH',
      filename: 'OrderService.java',
      line: 8,
      message: 'Silent fallback'
    }
  ];
  const outJson = path.join(process.cwd(), 'temp_resil_report.json');
  const outMd = path.join(process.cwd(), 'temp_resil_report.md');
  try {
    auditor.exportResilienceReport(findings, outJson, 'json');
    assert.ok(fs.existsSync(outJson));
    const parsed = JSON.parse(fs.readFileSync(outJson, 'utf8'));
    assert.equal(parsed.summary.high, 1);

    auditor.exportResilienceReport(findings, outMd, 'markdown');
    assert.ok(fs.existsSync(outMd));
    const md = fs.readFileSync(outMd, 'utf8');
    assert.ok(md.includes('RESIL-SEC-001'));
  } finally {
    if (fs.existsSync(outJson)) fs.unlinkSync(outJson);
    if (fs.existsSync(outMd)) fs.unlinkSync(outMd);
  }
});
