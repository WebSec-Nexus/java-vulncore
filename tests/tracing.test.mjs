import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DistributedTraceAuditor, TRACE_SECURITY_RULES } from '../src/tracing/distributed_trace_auditor.mjs';

test('DistributedTraceAuditor flags unescaped baggage header injection (TRACE-SEC-001)', () => {
  const code = `
    import io.opentelemetry.api.baggage.Baggage;
    import javax.servlet.http.HttpServletRequest;

    public class TracingController {
      public void process(HttpServletRequest request) {
        String userTag = request.getParameter("userTag");
        Baggage.current().toBuilder().put("user.tenant", userTag).build();
      }
    }
  `;

  const auditor = new DistributedTraceAuditor();
  const findings = auditor.auditSource(code, 'TracingController.java');

  assert.ok(findings.length > 0, 'Expected findings for unescaped baggage injection');
  const f = findings.find(x => x.ruleId === 'TRACE-SEC-001');
  assert.ok(f, 'Expected TRACE-SEC-001 finding');
  assert.equal(f.severity, 'CRITICAL');
});

test('DistributedTraceAuditor flags direct traceparent header setting without validation (TRACE-SEC-001)', () => {
  const code = `
    import javax.servlet.http.HttpServletResponse;

    public class IngressGateway {
      public void forward(HttpServletResponse response, String headerVal) {
        response.setHeader("traceparent", headerVal);
      }
    }
  `;

  const auditor = new DistributedTraceAuditor();
  const findings = auditor.auditSource(code, 'IngressGateway.java');

  const f = findings.find(x => x.ruleId === 'TRACE-SEC-001');
  assert.ok(f, 'Expected TRACE-SEC-001 finding for direct header injection');
});

test('DistributedTraceAuditor flags sensitive credential recorded into span attribute (TRACE-SEC-003)', () => {
  const code = `
    import io.opentelemetry.api.trace.Span;

    public class AuthFilter {
      public void authenticate(String authToken) {
        Span span = Span.current();
        span.setAttribute("auth.token", authToken);
      }
    }
  `;

  const auditor = new DistributedTraceAuditor();
  const findings = auditor.auditSource(code, 'AuthFilter.java');

  const f = findings.find(x => x.ruleId === 'TRACE-SEC-003');
  assert.ok(f, 'Expected TRACE-SEC-003 finding for sensitive token leak');
  assert.equal(f.severity, 'HIGH');
});

test('DistributedTraceAuditor flags unbounded raw request body recorded as span attribute (TRACE-SEC-002)', () => {
  const code = `
    import io.opentelemetry.api.trace.Span;
    import javax.servlet.http.HttpServletRequest;

    public class RequestTracer {
      public void recordRequest(HttpServletRequest request, Span span) {
        String rawBody = request.getReader().lines().reduce("", String::concat);
        span.setAttribute("http.request.body", rawBody);
      }
    }
  `;

  const auditor = new DistributedTraceAuditor();
  const findings = auditor.auditSource(code, 'RequestTracer.java');

  const f = findings.find(x => x.ruleId === 'TRACE-SEC-002');
  assert.ok(f, 'Expected TRACE-SEC-002 finding for untruncated span attribute');
  assert.equal(f.severity, 'HIGH');
});

test('DistributedTraceAuditor audits application.properties for disabled attribute length limits', () => {
  const config = `
    # OpenTelemetry configuration
    otel.traces.sampler=always_on
    otel.span.attribute.value.length.limit=-1
  `;

  const auditor = new DistributedTraceAuditor();
  const findings = auditor.auditConfig(config, 'application.properties');

  const fLimit = findings.find(x => x.ruleId === 'TRACE-SEC-002');
  assert.ok(fLimit, 'Expected TRACE-SEC-002 finding for disabled attribute length limit');

  const fSampler = findings.find(x => x.ruleId === 'TRACE-SEC-004');
  assert.ok(fSampler, 'Expected TRACE-SEC-004 finding for always_on sampler');
});

test('DistributedTraceAuditor exports structured reports to disk', () => {
  const auditor = new DistributedTraceAuditor();
  const sampleFindings = [
    {
      ruleId: 'TRACE-SEC-001',
      cwe: 'CWE-113',
      name: 'Unescaped Baggage Header Injection',
      severity: 'CRITICAL',
      filename: 'Sample.java',
      line: 12,
      col: 5,
      snippet: 'baggage.put("k", v);',
      message: 'Test message',
      remediation: 'Sanitize input'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'fixtures', 'trace_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'fixtures', 'trace_report.md');

  try {
    auditor.exportTraceReport(sampleFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsed.totalFindings, 1);

    auditor.exportTraceReport(sampleFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('TRACE-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
