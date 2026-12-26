import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FaultToleranceVerifier, FAULT_TOLERANCE_RULES } from '../src/fault/fault_tolerance_verifier.mjs';

test('FAULT-SEC-001 flags @Fallback without fallbackMethod or handler class', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class OrderService {
      @Fallback
      public String processPayment(String orderId) {
        return paymentClient.charge(orderId);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'OrderService.java');
  const f = findings.find(x => x.ruleId === 'FAULT-SEC-001');
  assert.ok(f, 'Should flag @Fallback missing parameters');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, FAULT_TOLERANCE_RULES.MISSING_FALLBACK.cwe);
});

test('FAULT-SEC-001 flags @Fallback with only applyOn lacking fallbackMethod or FallbackHandler', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class TimeoutOnlyFallbackService {
      @Fallback(applyOn = { TimeoutException.class })
      public String fetchQuote() {
        return quoteClient.get();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'TimeoutOnlyFallbackService.java');
  assert.equal(findings.filter(x => x.ruleId === 'FAULT-SEC-001').length, 1);
});

test('FAULT-SEC-001 approves @Fallback with valid fallbackMethod parameter', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class OrderService {
      @Fallback(fallbackMethod = "fallbackPayment")
      public String processPayment(String orderId) {
        return paymentClient.charge(orderId);
      }

      public String fallbackPayment(String orderId) {
        return "PENDING";
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'OrderService.java');
  const f = findings.filter(x => x.ruleId === 'FAULT-SEC-001');
  assert.equal(f.length, 0, 'Valid fallbackMethod should not be flagged');
});

test('FAULT-SEC-001 approves safe fallback logging exception cleanly without leaking to caller', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class SafeLoggingOrderService {
      @Fallback(fallbackMethod = "fallbackPayment")
      public String processPayment(String orderId) {
        return paymentClient.charge(orderId);
      }

      public String fallbackPayment(String orderId, Throwable ex) {
        logger.warn("Payment service degraded for order {}", orderId, ex);
        return "PENDING";
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SafeLoggingOrderService.java');
  assert.equal(findings.length, 0, 'Safe logging fallback must trigger zero findings');
});

test('FAULT-SEC-001 flags raw exception message, toString, stack trace, printStackTrace, and RuntimeException rethrow in fallback methods', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class LeakyFallbackService {
      @Fallback(fallbackMethod = "fbMessage")
      public String op1(String id) { return "ok"; }
      public String fbMessage(String id, Throwable ex) {
        return "Error: " + ex.getMessage();
      }

      @Fallback(fallbackMethod = "fbToString")
      public String op2(String id) { return "ok"; }
      public String fbToString(String id, Exception e) {
        return e.toString();
      }

      @Fallback(fallbackMethod = "fbStackTrace")
      public String op3(String id) { return "ok"; }
      public String fbStackTrace(String id, Throwable t) {
        t.printStackTrace();
        return Arrays.toString(t.getStackTrace());
      }

      @Fallback(fallbackMethod = "fbRethrow")
      public String op4(String id) { return "ok"; }
      public String fbRethrow(String id, Exception e) {
        throw new RuntimeException(e);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'LeakyFallbackService.java');
  const sec001 = findings.filter(x => x.ruleId === 'FAULT-SEC-001');
  assert.ok(sec001.length >= 4, `Expected at least 4 FAULT-SEC-001 findings, got ${sec001.length}`);
  assert.ok(sec001.every(x => x.severity === 'HIGH' && x.cwe === 'CWE-755'));
});

test('FAULT-SEC-001 flags Helidon Fallback.builder().fallback(...) and Fallback.create(...) leaking raw exceptions while approving safe handlers', () => {
  const verifier = new FaultToleranceVerifier();
  const unsafeJava = `
    public class HelidonFallbackService {
      public void init() {
        Fallback<String> f1 = Fallback.builder()
            .fallback(ex -> "Err: " + ex.getMessage())
            .build();
        Fallback<String> f2 = Fallback.create(e -> {
          e.printStackTrace();
          return e.toString();
        });
        Fallback<String> f3 = Fallback.builder()
            .fallback(err -> {
              throw new RuntimeException(err);
            })
            .build();
      }
    }
  `;
  const unsafeFindings = verifier.auditSource(unsafeJava, 'HelidonFallbackService.java')
    .filter(x => x.ruleId === 'FAULT-SEC-001');
  assert.ok(unsafeFindings.length >= 3, `Expected >= 3 findings for leaky Helidon fallbacks, got ${unsafeFindings.length}`);

  const safeJava = `
    public class SafeHelidonFallbackService {
      public void init() {
        Fallback<String> f1 = Fallback.builder()
            .fallback(ex -> "PENDING")
            .build();
        Fallback<String> f2 = Fallback.create(e -> "DEGRADED_OK");
      }
    }
  `;
  const safeFindings = verifier.auditSource(safeJava, 'SafeHelidonFallbackService.java');
  assert.equal(safeFindings.length, 0, 'Safe Helidon fallbacks should trigger zero findings');
});

test('FAULT-SEC-001 flags raw exception leakage in FallbackHandler<T> while approving safe FallbackHandler', () => {
  const verifier = new FaultToleranceVerifier();
  const badHandler = `
    public class LeakyHandler implements FallbackHandler<String> {
      @Override
      public String handle(ExecutionContext context) {
        return context.getFailure().getMessage();
      }
    }
  `;
  const badFindings = verifier.auditSource(badHandler, 'LeakyHandler.java');
  assert.equal(badFindings.filter(x => x.ruleId === 'FAULT-SEC-001').length, 1);

  const safeHandler = `
    public class SafeHandler implements FallbackHandler<String> {
      @Override
      public String handle(ExecutionContext context) {
        return "FALLBACK:" + context.getMethod().getName();
      }
    }
  `;
  const safeFindings = verifier.auditSource(safeHandler, 'SafeHandler.java');
  assert.equal(safeFindings.length, 0);
});

test('FAULT-SEC-002 flags @Bulkhead with waitingTaskQueue > 1000', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class IngestService {
      @Asynchronous
      @Bulkhead(value = 20, waitingTaskQueue = 5000)
      public CompletableFuture<Void> ingestData(byte[] payload) {
        return CompletableFuture.completedFuture(null);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'IngestService.java');
  const f = findings.find(x => x.ruleId === 'FAULT-SEC-002');
  assert.ok(f, 'Should flag waitingTaskQueue > 1000');
  assert.equal(f.severity, 'HIGH');
});

test('FAULT-SEC-002 flags @Asynchronous + @Bulkhead omitting bounded waitingTaskQueue while approving bounded async @Bulkhead', () => {
  const verifier = new FaultToleranceVerifier();
  const unsafeAsync = `
    @ApplicationScoped
    public class UnboundedAsyncBulkheadService {
      @Asynchronous
      @Bulkhead(value = 15)
      public CompletableFuture<String> submitJob() {
        return CompletableFuture.completedFuture("ok");
      }
    }
  `;
  const unsafeFindings = verifier.auditSource(unsafeAsync, 'UnboundedAsyncBulkheadService.java');
  assert.equal(unsafeFindings.filter(x => x.ruleId === 'FAULT-SEC-002').length, 1);

  const safeAsyncAndSync = `
    @ApplicationScoped
    public class BoundedBulkheadService {
      @Asynchronous
      @Bulkhead(value = 15, waitingTaskQueue = 100)
      public CompletableFuture<String> submitBoundedJob() {
        return CompletableFuture.completedFuture("ok");
      }

      @Bulkhead(value = 10)
      public String syncSemaphoreCall() {
        return "ok";
      }
    }
  `;
  const safeFindings = verifier.auditSource(safeAsyncAndSync, 'BoundedBulkheadService.java');
  assert.equal(safeFindings.length, 0, 'Bounded async @Bulkhead and sync @Bulkhead should not be flagged');
});

test('FAULT-SEC-002 flags Helidon Bulkhead.builder().queueLength(>1000) without rejection fallback while approving bounded or fallback-protected builders', () => {
  const verifier = new FaultToleranceVerifier();
  const unsafeHelidon = `
    public class HelidonBulkheadService {
      public void configure() {
        Bulkhead bh = Bulkhead.builder()
            .limit(10)
            .queueLength(2500)
            .build();
        Fallback<String> unrelated = Fallback.create(ex -> "OK");
      }
    }
  `;
  const unsafeFindings = verifier.auditSource(unsafeHelidon, 'HelidonBulkheadService.java');
  assert.equal(unsafeFindings.filter(x => x.ruleId === 'FAULT-SEC-002').length, 1);

  const safeHelidon = `
    public class SafeHelidonBulkheadService {
      public void configure() {
        Bulkhead bounded = Bulkhead.builder()
            .limit(10)
            .queueLength(250)
            .build();

        FaultTolerance protectedFt = FaultTolerance.builder()
            .addBulkhead(Bulkhead.builder().limit(10).queueLength(2000).build())
            .addFallback(Fallback.create(ex -> "SERVICE_BUSY"))
            .build();
      }
    }
  `;
  const safeFindings = verifier.auditSource(safeHelidon, 'SafeHelidonBulkheadService.java');
  assert.equal(safeFindings.length, 0, 'Bounded or fallback-protected Helidon Bulkhead must trigger zero findings');
});

test('FAULT-SEC-002 flags MicroProfile config with excessive bulkhead queue size', () => {
  const verifier = new FaultToleranceVerifier();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fault-cfg-'));
  const tempProps = path.join(tmpDir, 'microprofile-config.properties');
  const tempYaml = path.join(tmpDir, 'application.yaml');

  fs.writeFileSync(tempProps, `
org.example.Service/bulkhead/waitingTaskQueue=2000
org.example.Other/bulkhead/max-queue-size=1500
org.example.Safe/bulkhead/waitingTaskQueue=100
  `, 'utf8');

  fs.writeFileSync(tempYaml, `
mp:
  fault:
    tolerance:
      bulkhead:
        waitingTaskQueue: 5000
      retry:
        maxRetries: 3
  `, 'utf8');

  try {
    const propFindings = verifier.auditConfigFile(tempProps);
    assert.equal(propFindings.filter(x => x.ruleId === 'FAULT-SEC-002').length, 2);

    const yamlFindings = verifier.auditConfigFile(tempYaml);
    assert.equal(yamlFindings.filter(x => x.ruleId === 'FAULT-SEC-002').length, 1);
    assert.equal(yamlFindings.filter(x => x.ruleId === 'FAULT-SEC-003').length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FAULT-SEC-003 flags @Retry on authenticate method lacking abortOn', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class AuthService {
      @Retry(maxRetries = 10, delay = 200)
      public UserSession authenticate(String username, String password) {
        return ldapClient.verify(username, password);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'AuthService.java');
  const f = findings.find(x => x.ruleId === 'FAULT-SEC-003');
  assert.ok(f, 'Should flag @Retry on auth method without abortOn');
  assert.equal(f.severity, 'HIGH');
});

test('FAULT-SEC-003 flags @Retry on authorize, checkPermission, and verifySignature without abortOn', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class SecurityGuardService {
      @Retry(maxRetries = 3)
      public boolean authorize(String role) { return false; }

      @Retry(maxRetries = 2)
      public boolean checkPermission(String resource) { return false; }

      @Retry(maxRetries = 3)
      public boolean verifySignature(byte[] payload, byte[] sig) { return false; }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SecurityGuardService.java');
  assert.equal(findings.filter(x => x.ruleId === 'FAULT-SEC-003').length, 3);
});

test('FAULT-SEC-003 approves @Retry on authenticate method when abortOn is specified', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class AuthService {
      @Retry(maxRetries = 3, delay = 200, abortOn = { AuthenticationException.class, SecurityException.class })
      public UserSession authenticate(String username, String password) {
        return ldapClient.verify(username, password);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'AuthService.java');
  const f = findings.filter(x => x.ruleId === 'FAULT-SEC-003');
  assert.equal(f.length, 0, 'Safe @Retry with abortOn should not be flagged');
});

test('FAULT-SEC-003 flags infinite or excessive retry loops in annotations, Helidon Retry.builder(), and MP config while approving bounded retries', () => {
  const verifier = new FaultToleranceVerifier();
  const unsafeJava = `
    public class RetryLoopService {
      @Retry(maxRetries = -1)
      public String infiniteAnnotationCall() { return "ok"; }

      @Retry(maxRetries = 250)
      public String excessiveAnnotationCall() { return "ok"; }

      public void helidonRetry() {
        Retry infiniteHelidon = Retry.builder().maxRetries(-1).build();
        Retry excessiveHelidon = Retry.builder().maxRetries(500).build();
      }
    }
  `;
  const unsafeFindings = verifier.auditSource(unsafeJava, 'RetryLoopService.java')
    .filter(x => x.ruleId === 'FAULT-SEC-003');
  assert.equal(unsafeFindings.length, 4, `Expected 4 FAULT-SEC-003 findings, got ${unsafeFindings.length}`);

  const safeJava = `
    public class BoundedRetryService {
      @Retry(maxRetries = 3, delay = 100)
      public String boundedCall() { return "ok"; }

      public void helidonRetry() {
        Retry safeHelidon = Retry.builder().maxRetries(3).build();
      }
    }
  `;
  assert.equal(verifier.auditSource(safeJava, 'BoundedRetryService.java').length, 0);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fault-retry-cfg-'));
  const tempProps = path.join(tmpDir, 'retry.properties');
  fs.writeFileSync(tempProps, `
com.example.Client/retry/maxRetries=-1
com.example.Client2/retry/maxRetries=1000
com.example.SafeClient/retry/maxRetries=5
  `, 'utf8');
  try {
    const cfgFindings = verifier.auditConfigFile(tempProps);
    assert.equal(cfgFindings.filter(x => x.ruleId === 'FAULT-SEC-003').length, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FAULT-SEC-004 flags dynamic request data interpolated into circuit breaker name', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class DynamicCircuitService {
      @CircuitBreaker(name = "breaker-" + request.getHeader("X-Tenant-ID"))
      public String invokeRemoteService() {
        return "ok";
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'DynamicCircuitService.java');
  const f = findings.find(x => x.ruleId === 'FAULT-SEC-004');
  assert.ok(f, 'Should flag untrusted input in circuit breaker name');
  assert.equal(f.severity, 'MEDIUM');
});

test('FAULT-SEC-004 approves static @CircuitBreaker attributes including requestVolumeThreshold without false positives', () => {
  const verifier = new FaultToleranceVerifier();
  const javaCode = `
    @ApplicationScoped
    public class SafeCircuitService {
      @CircuitBreaker(name = "payment-cb", requestVolumeThreshold = 10, failureRatio = 0.5)
      public String invokeRemoteService(HttpServletRequest request) {
        return "ok";
      }

      @CircuitBreaker(requestVolumeThreshold = 20, delay = 1000)
      public String invokeWithoutName(HttpServletRequest request) {
        return "ok";
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SafeCircuitService.java');
  assert.equal(findings.length, 0, 'Static @CircuitBreaker and requestVolumeThreshold must not trigger FAULT-SEC-004');
});

test('FAULT-SEC-004 flags SmallRye/Helidon/Micrometer telemetry .tag() and .withTag() with untrusted request data while approving static tags', () => {
  const verifier = new FaultToleranceVerifier();
  const unsafeJava = `
    public class TelemetryService {
      public void record(HttpServletRequest request, ServerRequest req) {
        meterRegistry.counter("ft.fallback").tag("tenant", request.getHeader("X-Tenant-ID"));
        telemetry.withTag("user", req.queryParam("user"));
      }
    }
  `;
  const unsafeFindings = verifier.auditSource(unsafeJava, 'TelemetryService.java')
    .filter(x => x.ruleId === 'FAULT-SEC-004');
  assert.equal(unsafeFindings.length, 2);

  const safeJava = `
    public class SafeTelemetryService {
      public void record() {
        meterRegistry.counter("ft.fallback").tag("service", "orders");
        telemetry.withTag("outcome", "success");
      }
    }
  `;
  assert.equal(verifier.auditSource(safeJava, 'SafeTelemetryService.java').length, 0);
});

test('FaultToleranceVerifier handles Kotlin services correctly', () => {
  const verifier = new FaultToleranceVerifier();
  const kotlinCode = `
    @ApplicationScoped
    class TokenValidator {
      @Retry(maxRetries = 5)
      fun validateToken(token: String): Boolean {
        return true
      }
    }
  `;
  const findings = verifier.auditSource(kotlinCode, 'TokenValidator.kt');
  const f = findings.find(x => x.ruleId === 'FAULT-SEC-003');
  assert.ok(f, 'Should flag Kotlin auth method retry without abortOn');
});

test('FaultToleranceVerifier handles Kotlin fallback leakage, Helidon Kotlin lambdas, async bulkhead, infinite retry, and dynamic breaker templates', () => {
  const verifier = new FaultToleranceVerifier();
  const unsafeKotlin = `
    @ApplicationScoped
    class KotlinFaultService {
      @Fallback(fallbackMethod = "fallbackOrder")
      fun getOrder(id: String): String = "ok"

      fun fallbackOrder(id: String, ex: Throwable): String {
        return "Failed: \${ex.message}"
      }

      @Asynchronous
      @Bulkhead(value = 10)
      fun asyncWork() {}

      @Retry(maxRetries = -1)
      private suspend fun syncInventory(): String = "ok"

      @CircuitBreaker(name = "cb-\$tenantId")
      fun callTenant(tenantId: String): String = "ok"

      fun buildHelidon(request: HttpServletRequest) {
        val fb = Fallback.builder().fallback { ex -> ex.stackTraceToString() }.build()
        val bh = Bulkhead.builder().queueLength(3000).build()
        val rt = Retry.builder().maxRetries(-1).build()
        meter.withTag("tenant", request.getHeader("X-Tenant"))
      }
    }
  `;
  const findings = verifier.auditSource(unsafeKotlin, 'KotlinFaultService.kt');
  assert.ok(findings.filter(x => x.ruleId === 'FAULT-SEC-001').length >= 2, 'Expected Kotlin method + Helidon fallback leakage');
  assert.ok(findings.filter(x => x.ruleId === 'FAULT-SEC-002').length >= 2, 'Expected Kotlin async bulkhead + Helidon queueLength');
  assert.ok(findings.filter(x => x.ruleId === 'FAULT-SEC-003').length >= 2, 'Expected Kotlin @Retry(-1) + Helidon Retry(-1)');
  assert.ok(findings.filter(x => x.ruleId === 'FAULT-SEC-004').length >= 2, 'Expected Kotlin template CB name + withTag');

  const safeKotlin = `
    @ApplicationScoped
    class SafeKotlinFaultService {
      @Fallback(fallbackMethod = "fallbackOrder")
      fun getOrder(id: String): String = "ok"

      fun fallbackOrder(id: String): String = "PENDING"

      @Asynchronous
      @Bulkhead(value = 10, waitingTaskQueue = 50)
      fun asyncWork() {}

      @Retry(maxRetries = 3, abortOn = [SecurityException::class])
      fun authenticate(user: String): Boolean = true

      @CircuitBreaker(name = "inventory-cb", requestVolumeThreshold = 10)
      fun callInventory(): String = "ok"

      fun buildHelidon() {
        val fb = Fallback.builder().fallback { "SAFE_DEFAULT" }.build()
        val bh = Bulkhead.builder().limit(5).queueLength(100).build()
        val rt = Retry.builder().maxRetries(3).build()
        meter.withTag("outcome", "ok")
      }
    }
  `;
  assert.equal(verifier.auditSource(safeKotlin, 'SafeKotlinFaultService.kt').length, 0, 'Safe Kotlin service should trigger zero findings');
});

test('exportFaultReport generates valid JSON and Markdown reports', () => {
  const verifier = new FaultToleranceVerifier();
  const findings = [
    {
      ruleId: 'FAULT-SEC-001',
      cwe: 'CWE-755',
      name: 'Missing Fallback Method or Raw Exception Leakage in Fault Tolerance',
      severity: 'HIGH',
      filename: 'OrderService.java',
      line: 8,
      col: 1,
      snippet: '@Fallback',
      message: 'Missing fallback method.',
      remediation: 'Specify fallbackMethod name.'
    }
  ];

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fault-report-'));
  const tmpJson = path.join(tmpDir, 'nested', 'dir', 'temp_fault_report.json');
  const tmpMd = path.join(tmpDir, 'nested', 'dir', 'temp_fault_report.md');

  try {
    const jsonOutput = verifier.exportFaultReport(findings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(jsonOutput);
    assert.equal(parsed.subsystem, 'fault-tolerance-verifier');
    assert.equal(parsed.version, '3.10.0');
    assert.ok(typeof parsed.timestamp === 'string' && parsed.timestamp.length > 0);
    assert.equal(parsed.totalFindings, 1);
    assert.equal(parsed.critical, 0);
    assert.equal(parsed.high, 1);
    assert.equal(parsed.medium, 0);
    assert.equal(parsed.low, 0);
    assert.deepEqual(parsed.summary, {
      totalFindings: 1,
      critical: 0,
      high: 1,
      medium: 0,
      low: 0
    });
    assert.equal(parsed.findings.length, 1);

    const mdOutput = verifier.exportFaultReport(findings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    assert.ok(mdOutput.includes('# MicroProfile Fault Tolerance Security Audit Report'));
    assert.ok(mdOutput.includes('fault-tolerance-verifier'));
    assert.ok(mdOutput.includes('FAULT-SEC-001'));
    assert.ok(mdOutput.includes('OrderService.java:8'));

    // Safe null and empty outputPath handling
    const inMemJson = JSON.parse(verifier.exportFaultReport(findings, null, 'json'));
    assert.equal(inMemJson.subsystem, 'fault-tolerance-verifier');
    assert.equal(inMemJson.summary.totalFindings, 1);

    const inMemMd = verifier.exportFaultReport(findings, '', 'markdown');
    assert.ok(inMemMd.includes('# MicroProfile Fault Tolerance Security Audit Report'));
    assert.ok(inMemMd.includes('FAULT-SEC-001'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
