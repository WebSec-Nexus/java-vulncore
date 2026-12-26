import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { WorkflowSecurityAuditor, WORKFLOW_SECURITY_RULES } from '../src/workflow/workflow_security_auditor.mjs';

test('WORKFLOW-SEC-001 flags dynamic signal name interpolation in WorkflowStub', () => {
  const auditor = new WorkflowSecurityAuditor();
  const javaCode = `
    public class OrderWorkflowController {
      public void sendDynamicSignal(WorkflowStub stub, String userSignal, Object data) {
        stub.signal(userSignal, data);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'OrderWorkflowController.java');
  const f = findings.find(x => x.ruleId === 'WORKFLOW-SEC-001');
  assert.ok(f, 'Should flag dynamic signal name');
  assert.equal(f.severity, 'CRITICAL');
});

test('WORKFLOW-SEC-001 does not flag static string literal signal names', () => {
  const auditor = new WorkflowSecurityAuditor();
  const javaCode = `
    public class StaticWorkflowSender {
      public void cancelOrder(OrderWorkflow workflow) {
        workflow.cancelOrder("reason_customer_requested");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'StaticWorkflowSender.java');
  const f = findings.filter(x => x.ruleId === 'WORKFLOW-SEC-001');
  assert.equal(f.length, 0, 'Static signals should not trigger dynamic signal injection');
});

test('WORKFLOW-SEC-002 flags Zeebe client or Temporal stub configured with usePlaintext', () => {
  const auditor = new WorkflowSecurityAuditor();
  const javaCode = `
    public class ZeebeConfig {
      public ZeebeClient createClient() {
        return ZeebeClient.newClientBuilder()
          .gatewayAddress("10.0.0.5:26500")
          .usePlaintext()
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'ZeebeConfig.java');
  const f = findings.find(x => x.ruleId === 'WORKFLOW-SEC-002');
  assert.ok(f, 'Should flag plaintext Zeebe transport');
  assert.equal(f.severity, 'HIGH');
});

test('WORKFLOW-SEC-003 flags infinite loop in workflow implementation without continueAsNew', () => {
  const auditor = new WorkflowSecurityAuditor();
  const javaCode = `
    @WorkflowInterface
    public interface PollingWorkflow {
      @WorkflowMethod
      void pollStatus();
    }

    public class PollingWorkflowImpl implements PollingWorkflow {
      public void pollStatus() {
        while (true) {
          Workflow.sleep(Duration.ofMinutes(1));
          checkRemoteStatus();
        }
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'PollingWorkflowImpl.java');
  const f = findings.find(x => x.ruleId === 'WORKFLOW-SEC-003');
  assert.ok(f, 'Should flag unbounded loop without continueAsNew');
  assert.equal(f.severity, 'HIGH');
});

test('WORKFLOW-SEC-003 does not flag workflow loops containing Workflow.continueAsNew', () => {
  const auditor = new WorkflowSecurityAuditor();
  const javaCode = `
    public class BoundedWorkflowImpl implements PollingWorkflow {
      public void pollStatus() {
        int iteration = 0;
        while (true) {
          iteration++;
          if (iteration > 100) {
            Workflow.continueAsNew(iteration);
          }
        }
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'BoundedWorkflowImpl.java');
  const f = findings.filter(x => x.ruleId === 'WORKFLOW-SEC-003');
  assert.equal(f.length, 0, 'Loop with continueAsNew should not trigger history overflow DoS');
});

test('WORKFLOW-SEC-004 flags custom DataConverter ObjectMapper enableDefaultTyping', () => {
  const auditor = new WorkflowSecurityAuditor();
  const javaCode = `
    public class CustomPayloadConverter {
      public DataConverter createConverter() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        return new JacksonJsonDataConverter(mapper);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'CustomPayloadConverter.java');
  const f = findings.find(x => x.ruleId === 'WORKFLOW-SEC-004');
  assert.ok(f, 'Should flag enableDefaultTyping in workflow payload converter');
  assert.equal(f.severity, 'HIGH');
});

test('auditConfigFile detects plaintext workflow transport and permissive Spin deserialization', () => {
  const auditor = new WorkflowSecurityAuditor();
  const tmpConfig = path.join(process.cwd(), 'tests', 'temp_workflow_app.properties');
  const content = `
temporal.service.target=http://temporal.internal:7233
camunda.spin.deserialization.allowed-classes=*
  `.trim();

  fs.writeFileSync(tmpConfig, content, 'utf8');
  try {
    const findings = auditor.auditConfigFile(tmpConfig);
    assert.ok(findings.some(x => x.ruleId === 'WORKFLOW-SEC-002'), 'Should flag plaintext target');
    assert.ok(findings.some(x => x.ruleId === 'WORKFLOW-SEC-004'), 'Should flag wildcard Spin deserialization');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('auditSource handles Kotlin workflow code correctly', () => {
  const auditor = new WorkflowSecurityAuditor();
  const ktCode = `
    class OrderWorkflowService(private val stub: WorkflowStub) {
      fun dispatchSignal(cmd: String, payload: Any) {
        stub.signal(cmd, payload)
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'OrderWorkflowService.kt');
  const f = findings.find(x => x.ruleId === 'WORKFLOW-SEC-001');
  assert.ok(f, 'Should audit Kotlin workflow AST');
});

test('exportWorkflowReport generates valid JSON and Markdown reports', () => {
  const auditor = new WorkflowSecurityAuditor();
  const mockFindings = [
    {
      ruleId: 'WORKFLOW-SEC-001',
      cwe: 'CWE-94',
      name: 'Dynamic Workflow Signal & Query Injection',
      severity: 'CRITICAL',
      filename: 'OrderWorkflow.java',
      line: 42,
      col: 1,
      snippet: 'stub.signal(userSignal, data);',
      message: 'Workflow signal execution with dynamic identifier.'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'temp_workflow_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'temp_workflow_report.md');

  try {
    auditor.exportWorkflowReport(mockFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsed.subsystem, 'workflow-security-auditor');
    assert.equal(parsed.summary.critical, 1);

    auditor.exportWorkflowReport(mockFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('Temporal & Camunda BPMN Workflow Security Audit Report'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
