import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { BatchSecurityAuditor, BATCH_SECURITY_RULES } from '../src/batch/batch_security_auditor.mjs';

test('BATCH-SEC-001 flags dynamic SQL query concatenation in ItemReader', () => {
  const auditor = new BatchSecurityAuditor();
  const javaCode = `
    public class BatchJobConfig {
      public ItemReader<Customer> customerReader(String statusFilter) {
        JdbcCursorItemReader<Customer> reader = new JdbcCursorItemReader<>();
        reader.setSql("SELECT * FROM customers WHERE status = '" + statusFilter + "'");
        return reader;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'BatchJobConfig.java');
  const f = findings.find(x => x.ruleId === 'BATCH-SEC-001');
  assert.ok(f, 'Should flag dynamic query string concatenation in reader.setSql');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.cwe, 'CWE-89');
});

test('BATCH-SEC-001 approves parameterized ItemReader query with PreparedStatementSetter', () => {
  const auditor = new BatchSecurityAuditor();
  const javaCode = `
    public class SafeBatchJobConfig {
      public ItemReader<Customer> customerReader(String statusFilter) {
        JdbcCursorItemReader<Customer> reader = new JdbcCursorItemReader<>();
        reader.setSql("SELECT * FROM customers WHERE status = ?");
        reader.setPreparedStatementSetter(ps -> ps.setString(1, statusFilter));
        return reader;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeBatchJobConfig.java');
  const f = findings.filter(x => x.ruleId === 'BATCH-SEC-001');
  assert.equal(f.length, 0, 'Parameterized queries should not trigger BATCH-SEC-001');
});

test('BATCH-SEC-002 flags chunk(0) and skipLimit(Integer.MAX_VALUE)', () => {
  const auditor = new BatchSecurityAuditor();
  const javaCode = `
    public class FaultyStepConfig {
      public Step orderStep(StepBuilderFactory stepBuilderFactory) {
        return stepBuilderFactory.get("orderStep")
          .<Order, Order>chunk(0)
          .faultTolerant()
          .skipLimit(Integer.MAX_VALUE)
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'FaultyStepConfig.java');
  const f = findings.filter(x => x.ruleId === 'BATCH-SEC-002');
  assert.ok(f.length >= 2, 'Should flag chunk(0) and unbounded skipLimit');
  assert.equal(f[0].severity, 'HIGH');
  assert.equal(f[0].cwe, 'CWE-400');
});

test('BATCH-SEC-002 approves bounded chunk and skipLimit', () => {
  const auditor = new BatchSecurityAuditor();
  const javaCode = `
    public class SafeStepConfig {
      public Step orderStep(StepBuilderFactory stepBuilderFactory) {
        return stepBuilderFactory.get("orderStep")
          .<Order, Order>chunk(100)
          .faultTolerant()
          .skipLimit(10)
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeStepConfig.java');
  const f = findings.filter(x => x.ruleId === 'BATCH-SEC-002');
  assert.equal(f.length, 0, 'Bounded chunk and skip limit should pass');
});

test('BATCH-SEC-003 flags plain password/apiKey in ExecutionContext', () => {
  const auditor = new BatchSecurityAuditor();
  const javaCode = `
    public class TokenTasklet implements Tasklet {
      public RepeatStatus execute(StepContribution contribution, ChunkContext chunkContext) {
        chunkContext.getStepContext().getStepExecution()
          .getExecutionContext().put("apiKey", "secret_token_value_123");
        return RepeatStatus.FINISHED;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'TokenTasklet.java');
  const f = findings.find(x => x.ruleId === 'BATCH-SEC-003');
  assert.ok(f, 'Should flag sensitive key in ExecutionContext');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-312');
});

test('BATCH-SEC-004 flags unauthenticated controller endpoint triggering jobLauncher.run', () => {
  const auditor = new BatchSecurityAuditor();
  const javaCode = `
    @RestController
    public class BatchJobTriggerController {
      @Autowired
      private JobLauncher jobLauncher;
      @Autowired
      private Job importJob;

      @PostMapping("/jobs/import")
      public ResponseEntity<String> launchJob() throws Exception {
        jobLauncher.run(importJob, new JobParameters());
        return ResponseEntity.ok("Started");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'BatchJobTriggerController.java');
  const f = findings.find(x => x.ruleId === 'BATCH-SEC-004');
  assert.ok(f, 'Should flag unauthenticated job launch endpoint');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-306');
});

test('BATCH-SEC-004 approves endpoint with @PreAuthorize', () => {
  const auditor = new BatchSecurityAuditor();
  const javaCode = `
    @RestController
    public class SecureBatchController {
      @Autowired
      private JobLauncher jobLauncher;
      @Autowired
      private Job importJob;

      @PreAuthorize("hasRole('ADMIN')")
      @PostMapping("/jobs/import")
      public ResponseEntity<String> launchJob() throws Exception {
        jobLauncher.run(importJob, new JobParameters());
        return ResponseEntity.ok("Started");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SecureBatchController.java');
  const f = findings.filter(x => x.ruleId === 'BATCH-SEC-004');
  assert.equal(f.length, 0, 'PreAuthorized endpoint should pass');
});

test('auditConfigFile detects unencrypted spring.batch.jdbc.password and exportBatchReport works', () => {
  const auditor = new BatchSecurityAuditor();
  const tmpConfig = path.join(process.cwd(), 'temp', 'test_batch.properties');
  fs.mkdirSync(path.dirname(tmpConfig), { recursive: true });
  fs.writeFileSync(tmpConfig, `
    spring.batch.jdbc.initialize-schema=always
    spring.batch.jdbc.password=PlaintextDbPassword123!
  `, 'utf8');

  try {
    const findings = auditor.auditConfigFile(tmpConfig);
    assert.ok(findings.some(f => f.ruleId === 'BATCH-SEC-003'));

    const jsonReport = auditor.exportBatchReport(findings);
    const parsed = JSON.parse(jsonReport);
    assert.equal(parsed.subsystem, 'batch-security-auditor');
    assert.ok(parsed.totalFindings >= 1);

    const mdReport = auditor.exportBatchReport(findings, null, 'markdown');
    assert.ok(mdReport.includes('# Spring & Jakarta Batch Security Audit Report'));
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('auditSource handles Kotlin Spring Batch code', () => {
  const auditor = new BatchSecurityAuditor();
  const ktCode = `
    class KotlinBatchService {
      fun buildReader(param: String): JdbcCursorItemReader<String> {
        val reader = JdbcCursorItemReader<String>()
        reader.sql = "SELECT * FROM items WHERE type = '" + param + "'"
        return reader
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'KotlinBatchService.kt');
  assert.ok(findings.some(f => f.ruleId === 'BATCH-SEC-001'));
});
