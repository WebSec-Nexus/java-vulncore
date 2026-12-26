import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  DagSecurityAuditor,
  DAG_SECURITY_RULES,
  stripCommentsPreserveLines,
  extractStringLiteral
} from '../src/dag/dag_security_auditor.mjs';

test('DAG-SEC-001 flags dynamic string concatenation in triggerDagRun', () => {
  const auditor = new DagSecurityAuditor();
  const javaCode = `
    public class AirflowService {
      public void triggerWorkflow(AirflowClient client, String userInput) {
        String dagId = "data_pipeline";
        client.triggerDagRun(dagId, "{\\"user\\":\\"" + userInput + "\\"}");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'AirflowService.java');
  const f = findings.find(x => x.ruleId === 'DAG-SEC-001');
  assert.ok(f, 'Should flag dynamic string concatenation in client.triggerDagRun');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.cwe, 'CWE-94');
});

test('DAG-SEC-001 flags dynamic DagRun.conf and Dagster runConfigData concatenation', () => {
  const auditor = new DagSecurityAuditor();
  const javaCode = `
    public class DagsterService {
      public void launch(DagsterClient client, String envOverride) {
        DagRun run = DagRun.builder()
          .conf("{\\"env\\":\\"" + envOverride + "\\"}")
          .build();
        client.executeRun(run);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DagsterService.java');
  const f = findings.find(x => x.ruleId === 'DAG-SEC-001');
  assert.ok(f, 'Should flag dynamic conf builder in DagRun');
});

test('DAG-SEC-001 approves strongly-typed ObjectMapper JSON or static constants', () => {
  const auditor = new DagSecurityAuditor();
  const javaCode = `
    public class SafeAirflowService {
      private final ObjectMapper mapper = new ObjectMapper();

      public void triggerWorkflow(AirflowClient client, Map<String, Object> params) throws Exception {
        String safePayload = mapper.writeValueAsString(params);
        client.triggerDagRun("safe_pipeline", safePayload);
      }

      public void triggerStatic(AirflowClient client) {
        client.triggerDagRun("static_pipeline", "{\\"env\\":\\"production\\"}");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeAirflowService.java');
  const f = findings.filter(x => x.ruleId === 'DAG-SEC-001');
  assert.equal(f.length, 0, 'Safe serialization and static constants should not trigger DAG-SEC-001');
});

test('DAG-SEC-002 flags deprecated experimental API endpoint', () => {
  const auditor = new DagSecurityAuditor();
  const javaCode = `
    public class LegacyAirflowClient {
      public void triggerLegacy(HttpClient client) {
        String endpoint = "https://airflow.corp.internal/api/experimental/dags/etl/dag_runs";
        client.sendPost(endpoint);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'LegacyAirflowClient.java');
  const f = findings.find(x => x.ruleId === 'DAG-SEC-002');
  assert.ok(f, 'Should flag /api/experimental/ endpoint usage');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-306');
});

test('DAG-SEC-002 flags plaintext HTTP Airflow / Dagster endpoints', () => {
  const auditor = new DagSecurityAuditor();
  const javaCode = `
    public class InsecureTransportService {
      public AirflowClient createClient() {
        return new AirflowClient("http://airflow.internal:8080/api/v1");
      }
      public DagsterClient createDagster() {
        return DagsterClient.newClient("http://dagster.corp:3000/graphql");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'InsecureTransportService.java');
  const f = findings.filter(x => x.ruleId === 'DAG-SEC-002');
  assert.ok(f.length >= 2, 'Should flag unencrypted plaintext HTTP endpoints');
});

test('DAG-SEC-002 approves HTTPS endpoints with authentication', () => {
  const auditor = new DagSecurityAuditor();
  const javaCode = `
    public class SecureTransportService {
      public AirflowClient createClient(String token) {
        return new AirflowClient("https://airflow.internal:8443/api/v1", new BearerAuth(token));
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SecureTransportService.java');
  const f = findings.filter(x => x.ruleId === 'DAG-SEC-002');
  assert.equal(f.length, 0, 'HTTPS endpoint with token should not trigger DAG-SEC-002');
});

test('DAG-SEC-003 flags untrusted XCom variable deserialization via ObjectInputStream', () => {
  const auditor = new DagSecurityAuditor();
  const javaCode = `
    public class XComConsumerTask {
      public Object readXComData(AirflowClient client, String taskId) throws Exception {
        byte[] xcomBytes = client.getXComValue(taskId);
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(xcomBytes))) {
          return ois.readObject();
        }
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'XComConsumerTask.java');
  const f = findings.find(x => x.ruleId === 'DAG-SEC-003');
  assert.ok(f, 'Should flag ObjectInputStream wrapping XCom output');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.cwe, 'CWE-502');
});

test('DAG-SEC-003 approves safe typed JSON deserialization of XCom variables', () => {
  const auditor = new DagSecurityAuditor();
  const javaCode = `
    public class SafeXComConsumer {
      private final ObjectMapper mapper = new ObjectMapper();

      public TaskPayload readXCom(AirflowClient client, String taskId) throws Exception {
        String xcomJson = client.getXComValue(taskId);
        return mapper.readValue(xcomJson, TaskPayload.class);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeXComConsumer.java');
  const f = findings.filter(x => x.ruleId === 'DAG-SEC-003');
  assert.equal(f.length, 0, 'Safe JSON deserialization should not trigger DAG-SEC-003');
});

test('DAG-SEC-004 flags unbounded loop batch DAG triggers without rate limiting', () => {
  const auditor = new DagSecurityAuditor();
  const javaCode = `
    public class BatchDagTriggerJob {
      public void triggerAll(AirflowClient client, List<String> dags, String conf) {
        for (String dagId : dags) {
          client.triggerDagRun(dagId, conf);
        }
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'BatchDagTriggerJob.java');
  const f = findings.find(x => x.ruleId === 'DAG-SEC-004');
  assert.ok(f, 'Should flag loop triggering DAGs without RateLimiter or Semaphore');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-400');
});

test('DAG-SEC-004 approves throttled loop triggers using RateLimiter or Semaphore', () => {
  const auditor = new DagSecurityAuditor();
  const javaCode = `
    public class SafeBatchDagTriggerJob {
      public void triggerThrottled(AirflowClient client, List<String> dags, String conf) {
        RateLimiter rateLimiter = RateLimiter.create(5.0);
        for (String dagId : dags) {
          rateLimiter.acquire();
          client.triggerDagRun(dagId, conf);
        }
      }

      public void triggerSingle(AirflowClient client, String dagId, String conf) {
        client.triggerDagRun(dagId, conf);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeBatchDagTriggerJob.java');
  const f = findings.filter(x => x.ruleId === 'DAG-SEC-004');
  assert.equal(f.length, 0, 'Throttled or single DAG triggers should not trigger DAG-SEC-004');
});

test('auditConfigFile detects insecure airflow.cfg settings', () => {
  const auditor = new DagSecurityAuditor();
  const tempDir = path.join(process.cwd(), 'temp', 'dag_test_cfg');
  fs.mkdirSync(tempDir, { recursive: true });

  const cfgFile = path.join(tempDir, 'airflow.cfg');
  fs.writeFileSync(
    cfgFile,
    `
[core]
enable_xcom_pickling = True

[api]
auth_backends = airflow.api.auth.backend.default
endpoint = http://airflow.corp.internal:8080
    `.trim(),
    'utf8'
  );

  try {
    const findings = auditor.auditConfigFile(cfgFile);
    assert.ok(findings.some(f => f.ruleId === 'DAG-SEC-003'), 'Should detect enable_xcom_pickling=True');
    assert.ok(findings.some(f => f.ruleId === 'DAG-SEC-002'), 'Should detect auth_backend default and http:// endpoint');
  } finally {
    if (fs.existsSync(tempDir)) fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('auditConfigFile approves secure airflow.cfg settings', () => {
  const auditor = new DagSecurityAuditor();
  const tempDir = path.join(process.cwd(), 'temp', 'dag_safe_cfg');
  fs.mkdirSync(tempDir, { recursive: true });

  const cfgFile = path.join(tempDir, 'airflow.cfg');
  fs.writeFileSync(
    cfgFile,
    `
[core]
enable_xcom_pickling = False

[api]
auth_backends = airflow.api.auth.backend.basic_auth
endpoint = https://airflow.corp.internal:8443
    `.trim(),
    'utf8'
  );

  try {
    const findings = auditor.auditConfigFile(cfgFile);
    assert.equal(findings.length, 0, 'Secure airflow.cfg should produce zero findings');
  } finally {
    if (fs.existsSync(tempDir)) fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('auditSource handles Kotlin Airflow triggers with string templates', () => {
  const auditor = new DagSecurityAuditor();
  const ktCode = `
    class KotlinDagTrigger {
      fun triggerPipeline(client: AirflowClient, userParam: String) {
        val conf = "{\\"user\\":\\"$userParam\\"}"
        client.triggerDagRun("kt_pipeline", conf)
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'KotlinDagTrigger.kt');
  assert.ok(findings.some(f => f.ruleId === 'DAG-SEC-001'), 'Should flag Kotlin string template concatenation');
});

test('exportDagReport produces valid JSON and Markdown reports', () => {
  const auditor = new DagSecurityAuditor();
  const sampleFindings = [
    {
      ruleId: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.ruleId,
      cwe: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.cwe,
      name: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.name,
      severity: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.severity,
      filename: 'AirflowService.java',
      line: 12,
      col: 1,
      snippet: 'client.triggerDagRun(dagId, "..." + input);',
      message: 'Dynamic DAG run configuration injection.',
      remediation: 'Use strongly typed POJOs.'
    }
  ];

  const tempReportDir = path.join(process.cwd(), 'temp', 'dag_reports');
  const jsonPath = path.join(tempReportDir, 'report.json');
  const mdPath = path.join(tempReportDir, 'report.md');

  try {
    const jsonStr = auditor.exportDagReport(sampleFindings, jsonPath, 'json');
    const parsed = JSON.parse(jsonStr);
    assert.equal(parsed.subsystem, 'dag-security-auditor');
    assert.equal(parsed.critical, 1);
    assert.ok(fs.existsSync(jsonPath));

    const mdStr = auditor.exportDagReport(sampleFindings, mdPath, 'markdown');
    assert.ok(mdStr.includes('# Apache Airflow & Dagster Trigger Security Audit Report'));
    assert.ok(mdStr.includes('DAG-SEC-001'));
    assert.ok(fs.existsSync(mdPath));
  } finally {
    if (fs.existsSync(tempReportDir)) fs.rmSync(tempReportDir, { recursive: true, force: true });
  }
});

test('auditProject audits directories and finds multi-file vulnerabilities', () => {
  const auditor = new DagSecurityAuditor();
  const tempProj = path.join(process.cwd(), 'temp', 'dag_project');
  fs.mkdirSync(tempProj, { recursive: true });

  fs.writeFileSync(
    path.join(tempProj, 'InsecurePipeline.java'),
    `
      public class InsecurePipeline {
        public void run(AirflowClient c, String p) {
          c.triggerDagRun("dag", "{\\"p\\":\\"" + p + "\\"}");
        }
      }
    `,
    'utf8'
  );

  fs.writeFileSync(
    path.join(tempProj, 'airflow.cfg'),
    `
[core]
enable_xcom_pickling = True
    `,
    'utf8'
  );

  try {
    const findings = auditor.auditProject(tempProj);
    assert.ok(findings.some(f => f.ruleId === 'DAG-SEC-001'));
    assert.ok(findings.some(f => f.ruleId === 'DAG-SEC-003'));
  } finally {
    if (fs.existsSync(tempProj)) fs.rmSync(tempProj, { recursive: true, force: true });
  }
});

test('stripCommentsPreserveLines and extractStringLiteral helper functions', () => {
  const codeWithComments = '/* comment */\nString x = "hello"; // inline';
  const stripped = stripCommentsPreserveLines(codeWithComments);
  assert.ok(stripped.includes('String x = "hello";'));
  assert.ok(!stripped.includes('// inline'));

  const literalNode = { type: 'Literal', literalType: 'string', value: 'airflow' };
  assert.equal(extractStringLiteral(literalNode), 'airflow');

  const binaryNode = {
    type: 'BinaryExpression',
    operator: '+',
    left: { type: 'Literal', literalType: 'string', value: 'a' },
    right: { type: 'Literal', literalType: 'string', value: 'b' }
  };
  assert.equal(extractStringLiteral(binaryNode), 'ab');
});
