import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { B3TraceVerifier, B3_SECURITY_RULES } from '../src/b3/b3_trace_verifier.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('B3-SEC-001 flags B3 header injection without CRLF sanitization', () => {
  const code = `
    import jakarta.servlet.http.HttpServletResponse;

    public class B3HeaderInjector {
      public void injectB3(HttpServletResponse response, String userTraceId) {
        response.setHeader("X-B3-TraceId", userTraceId);
      }
    }
  `;

  const verifier = new B3TraceVerifier();
  const findings = verifier.auditSource(code, 'B3HeaderInjector.java');

  const b3001 = findings.filter(f => f.ruleId === 'B3-SEC-001');
  assert.ok(b3001.length >= 1, `Expected B3-SEC-001 finding, got ${b3001.length}`);
  assert.equal(b3001[0].severity, 'HIGH');
  assert.equal(b3001[0].cwe, 'CWE-113');
});

test('B3-SEC-001 approves B3 header injection when CRLF sanitization is present', () => {
  const code = `
    import jakarta.servlet.http.HttpServletResponse;

    public class SafeB3HeaderInjector {
      public void injectB3(HttpServletResponse response, String userTraceId) {
        String cleanId = userTraceId.replace("\\r", "").replace("\\n", "");
        response.setHeader("X-B3-TraceId", cleanId);
      }
    }
  `;

  const verifier = new B3TraceVerifier();
  const findings = verifier.auditSource(code, 'SafeB3HeaderInjector.java');

  const b3001 = findings.filter(f => f.ruleId === 'B3-SEC-001');
  assert.equal(b3001.length, 0, 'Must NOT flag when CRLF is sanitized');
});

test('B3-SEC-002 flags unvalidated trace identifier added to MDC', () => {
  const code = `
    import org.slf4j.MDC;
    import jakarta.servlet.http.HttpServletRequest;

    public class TraceFilter {
      public void doFilter(HttpServletRequest request) {
        String traceId = request.getHeader("X-B3-TraceId");
        MDC.put("traceId", traceId);
      }
    }
  `;

  const verifier = new B3TraceVerifier();
  const findings = verifier.auditSource(code, 'TraceFilter.java');

  const b3002 = findings.filter(f => f.ruleId === 'B3-SEC-002');
  assert.ok(b3002.length >= 1, 'Expected B3-SEC-002 finding for unvalidated traceId in MDC');
  assert.equal(b3002[0].severity, 'HIGH');
  assert.equal(b3002[0].cwe, 'CWE-117');
});

test('B3-SEC-002 approves trace identifier in MDC when hex format is validated', () => {
  const code = `
    import org.slf4j.MDC;
    import java.util.regex.Pattern;

    public class SafeTraceFilter {
      private static final Pattern HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]{16,32}$");

      public void doFilter(String traceId) {
        if (HEX_PATTERN.matcher(traceId).matches()) {
          MDC.put("traceId", traceId);
        }
      }
    }
  `;

  const verifier = new B3TraceVerifier();
  const findings = verifier.auditSource(code, 'SafeTraceFilter.java');

  const b3002 = findings.filter(f => f.ruleId === 'B3-SEC-002');
  assert.equal(b3002.length, 0, 'Must NOT flag when hex pattern validation is present');
});

test('B3-SEC-003 flags plaintext HTTP Zipkin exporter endpoint', () => {
  const code = `
    import zipkin2.reporter.okhttp3.OkHttpSender;

    public class ZipkinConfig {
      public OkHttpSender sender() {
        return OkHttpSender.create("http://zipkin.internal.net:9411/api/v2/spans");
      }
    }
  `;

  const verifier = new B3TraceVerifier();
  const findings = verifier.auditSource(code, 'ZipkinConfig.java');

  const b3003 = findings.filter(f => f.ruleId === 'B3-SEC-003');
  assert.ok(b3003.length >= 1, 'Expected B3-SEC-003 finding for plaintext HTTP Zipkin sender');
  assert.equal(b3003[0].severity, 'MEDIUM');
  assert.equal(b3003[0].cwe, 'CWE-319');
});

test('B3-SEC-003 flags plaintext Zipkin endpoint in configuration file', () => {
  const config = `
    management.zipkin.tracing.endpoint=http://zipkin-server:9411/api/v2/spans
  `;

  const tmpFile = path.join(ROOT_DIR, 'tests', 'temp_zipkin.properties');
  fs.writeFileSync(tmpFile, config, 'utf8');

  try {
    const verifier = new B3TraceVerifier();
    const findings = verifier.auditConfigFile(tmpFile);

    assert.ok(findings.some(f => f.ruleId === 'B3-SEC-003'), 'Expected B3-SEC-003 for plaintext Zipkin endpoint in properties');
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('B3-SEC-004 flags TraceContext.Extractor missing edge trust validation', () => {
  const code = `
    import brave.propagation.TraceContext;
    import brave.propagation.TraceContextOrSamplingFlags;

    public class CustomB3Extractor implements TraceContext.Extractor<Map<String, String>> {
      @Override
      public TraceContextOrSamplingFlags extract(Map<String, String> carrier) {
        String traceId = carrier.get("X-B3-TraceId");
        return TraceContextOrSamplingFlags.newBuilder()
          .context(TraceContext.newBuilder().traceId(Long.parseLong(traceId, 16)).build())
          .build();
      }
    }
  `;

  const verifier = new B3TraceVerifier();
  const findings = verifier.auditSource(code, 'CustomB3Extractor.java');

  const b3004 = findings.filter(f => f.ruleId === 'B3-SEC-004');
  assert.ok(b3004.length >= 1, 'Expected B3-SEC-004 finding for unverified ingress trace context extraction');
});

test('B3-SEC-004 approves TraceContext.Extractor with gateway trust check', () => {
  const code = `
    import brave.propagation.TraceContext;
    import brave.propagation.TraceContextOrSamplingFlags;

    public class SecureB3Extractor implements TraceContext.Extractor<Map<String, String>> {
      @Override
      public TraceContextOrSamplingFlags extract(Map<String, String> carrier) {
        if (!isTrustedGateway(carrier)) {
          return TraceContextOrSamplingFlags.EMPTY;
        }
        return TraceContextOrSamplingFlags.newBuilder().build();
      }
    }
  `;

  const verifier = new B3TraceVerifier();
  const findings = verifier.auditSource(code, 'SecureB3Extractor.java');

  const b3004 = findings.filter(f => f.ruleId === 'B3-SEC-004');
  assert.equal(b3004.length, 0, 'Must NOT flag when isTrustedGateway is present');
});

test('B3TraceVerifier exports JSON and Markdown reports', () => {
  const verifier = new B3TraceVerifier();
  const findings = [
    {
      ruleId: 'B3-SEC-001',
      cwe: 'CWE-113',
      name: 'B3 Header Injection',
      severity: 'HIGH',
      filename: 'B3Filter.java',
      line: 18,
      col: 1,
      snippet: 'response.setHeader("X-B3-TraceId", id)',
      message: 'Unvalidated trace ID',
      remediation: 'Sanitize CRLF'
    }
  ];

  const jsonPath = path.join(ROOT_DIR, 'tests', 'temp_b3_report.json');
  const mdPath = path.join(ROOT_DIR, 'tests', 'temp_b3_report.md');

  try {
    verifier.exportB3Report(findings, jsonPath, 'json');
    verifier.exportB3Report(findings, mdPath, 'markdown');

    assert.ok(fs.existsSync(jsonPath));
    assert.ok(fs.existsSync(mdPath));

    const jsonParsed = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
    assert.equal(jsonParsed.totalFindings, 1);
    assert.equal(jsonParsed.findings[0].ruleId, 'B3-SEC-001');

    const mdContent = fs.readFileSync(mdPath, 'utf8');
    assert.ok(mdContent.includes('# Zipkin & Jaeger B3 Distributed Trace Security Audit Report'));
    assert.ok(mdContent.includes('B3-SEC-001'));
  } finally {
    if (fs.existsSync(jsonPath)) fs.unlinkSync(jsonPath);
    if (fs.existsSync(mdPath)) fs.unlinkSync(mdPath);
  }
});
