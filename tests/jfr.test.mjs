import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { JfrEventAuditor, JFR_SECURITY_RULES } from '../src/jfr/jfr_event_auditor.mjs';

test('JfrEventAuditor flags sensitive credential/token fields in JFR Event class (JFR-SEC-001)', () => {
  const code = `
    import jdk.jfr.Event;
    import jdk.jfr.Label;
    import jdk.jfr.Name;

    @Name("com.example.UserAuthEvent")
    @Label("User Authentication")
    public class UserAuthEvent extends Event {
      @Label("Username")
      private String username;

      @Label("Password")
      private String password;

      @Label("API Token")
      private String apiKey;

      public UserAuthEvent(String username, String password, String apiKey) {
        this.username = username;
        this.password = password;
        this.apiKey = apiKey;
      }
    }
  `;

  const auditor = new JfrEventAuditor();
  const findings = auditor.auditSource(code, 'UserAuthEvent.java');

  assert.ok(findings.length > 0, 'Expected findings for sensitive telemetry in JFR Event');
  const f = findings.find(x => x.ruleId === 'JFR-SEC-001');
  assert.ok(f, 'Expected JFR-SEC-001 finding');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.cwe, 'CWE-532');
});

test('JfrEventAuditor approves clean non-sensitive JFR Event class', () => {
  const code = `
    import jdk.jfr.Event;
    import jdk.jfr.Label;
    import jdk.jfr.Name;

    @Name("com.example.HttpLatencyEvent")
    @Label("HTTP Latency")
    public class HttpLatencyEvent extends Event {
      @Label("Request URL")
      private String url;

      @Label("Latency Milliseconds")
      private long latencyMs;

      @Label("Status Code")
      private int statusCode;
    }
  `;

  const auditor = new JfrEventAuditor();
  const findings = auditor.auditSource(code, 'HttpLatencyEvent.java');

  const sensitiveFindings = findings.filter(x => x.ruleId === 'JFR-SEC-001');
  assert.equal(sensitiveFindings.length, 0, 'Clean JFR Event must not produce JFR-SEC-001 findings');
});

test('JfrEventAuditor flags high-frequency unbounded JFR event without @Threshold / @StackTrace(false) (JFR-SEC-002)', () => {
  const code = `
    import jdk.jfr.Event;
    import jdk.jfr.Label;

    @Label("Packet Ingestion")
    public class PacketIngestEvent extends Event {
      private byte[] payload;
      private String clientIp;
    }

    public class NetworkProcessor {
      public void processStream(byte[][] packets) {
        for (byte[] p : packets) {
          PacketIngestEvent event = new PacketIngestEvent();
          event.begin();
          event.commit();
        }
      }
    }
  `;

  const auditor = new JfrEventAuditor();
  const findings = auditor.auditSource(code, 'NetworkProcessor.java');

  const f = findings.find(x => x.ruleId === 'JFR-SEC-002');
  assert.ok(f, 'Expected JFR-SEC-002 finding for unbounded high-frequency JFR event');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-400');
});

test('JfrEventAuditor flags unauthenticated FlightRecorderMXBean dumpRecording in controller (JFR-SEC-003)', () => {
  const code = `
    import jdk.management.jfr.FlightRecorderMXBean;
    import java.lang.management.ManagementFactory;
    import org.springframework.web.bind.annotation.RestController;
    import org.springframework.web.bind.annotation.PostMapping;
    import org.springframework.web.bind.annotation.RequestParam;

    @RestController
    public class DiagnosticController {
      private final FlightRecorderMXBean jfrBean = ManagementFactory.getPlatformMXBean(FlightRecorderMXBean.class);

      @PostMapping("/diagnostics/dump")
      public void triggerDump(@RequestParam long recordingId, @RequestParam String path) throws Exception {
        jfrBean.dumpRecording(recordingId, path);
      }
    }
  `;

  const auditor = new JfrEventAuditor();
  const findings = auditor.auditSource(code, 'DiagnosticController.java');

  const f = findings.find(x => x.ruleId === 'JFR-SEC-003');
  assert.ok(f, 'Expected JFR-SEC-003 finding for unauthenticated FlightRecorderMXBean dumpRecording');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-306');
});

test('JfrEventAuditor approves authenticated FlightRecorderMXBean controller with @PreAuthorize', () => {
  const code = `
    import jdk.management.jfr.FlightRecorderMXBean;
    import org.springframework.web.bind.annotation.RestController;
    import org.springframework.web.bind.annotation.PostMapping;
    import org.springframework.security.access.prepost.PreAuthorize;

    @RestController
    @PreAuthorize("hasRole('ADMIN')")
    public class SecureAdminDiagnosticsController {
      private FlightRecorderMXBean mxBean;

      @PostMapping("/admin/jfr/dump")
      public void secureDump(long recId, String dest) throws Exception {
        mxBean.dumpRecording(recId, dest);
      }
    }
  `;

  const auditor = new JfrEventAuditor();
  const findings = auditor.auditSource(code, 'SecureAdminDiagnosticsController.java');

  const f = findings.find(x => x.ruleId === 'JFR-SEC-003');
  assert.equal(f, undefined, 'Authenticated controller must not produce JFR-SEC-003 finding');
});

test('JfrEventAuditor flags insecure .jfc configuration profile with disk=true without retention bounds (JFR-SEC-004)', () => {
  const jfcContent = `<?xml version="1.0" encoding="UTF-8"?>
<configuration version="2.0" label="Continuous Insecure" description="Continuous flight recording" provider="Oracle">
  <setting name="disk">true</setting>
  <setting name="dumppath">/tmp/continuous_dump.jfr</setting>
  <event name="jdk.ExecutionSample">
    <setting name="enabled">true</setting>
  </event>
</configuration>`;

  const auditor = new JfrEventAuditor();
  const findings = auditor.auditJfcConfig(jfcContent, 'continuous_insecure.jfc');

  assert.ok(findings.length > 0, 'Expected findings for insecure .jfc configuration');
  const fRetention = findings.find(x => x.ruleId === 'JFR-SEC-004' && x.message.includes('retention limits'));
  assert.ok(fRetention, 'Expected JFR-SEC-004 finding for missing retention limits');
  assert.equal(fRetention.severity, 'MEDIUM');
  assert.equal(fRetention.cwe, 'CWE-200');

  const fTmp = findings.find(x => x.ruleId === 'JFR-SEC-004' && x.message.includes('world-writable'));
  assert.ok(fTmp, 'Expected JFR-SEC-004 finding for /tmp storage directory');
});

test('JfrEventAuditor approves secure .jfc configuration profile with disk=true, maxsize, maxage, and restricted path', () => {
  const secureJfc = `<?xml version="1.0" encoding="UTF-8"?>
<configuration version="2.0" label="Continuous Secure">
  <setting name="disk">true</setting>
  <setting name="maxsize">250MB</setting>
  <setting name="maxage">7d</setting>
  <setting name="dumppath">/var/log/jfr/audit.jfr</setting>
</configuration>`;

  const auditor = new JfrEventAuditor();
  const findings = auditor.auditJfcConfig(secureJfc, 'continuous_secure.jfc');

  assert.equal(findings.length, 0, 'Secure JFC profile with bounded disk retention must produce no findings');
});

test('Kotlin event audit detects sensitive telemetry leaks (JFR-SEC-001)', () => {
  const code = `
    import jdk.jfr.Event
    import jdk.jfr.Label
    import jdk.jfr.Name

    @Name("com.example.PaymentEvent")
    @Label("Payment Processing")
    class PaymentTelemetryEvent(
      val transactionId: String,
      val accountSecret: String,
      val privateKeyBytes: ByteArray
    ) : Event()
  `;

  const auditor = new JfrEventAuditor();
  const findings = auditor.auditSource(code, 'PaymentTelemetryEvent.kt');

  assert.ok(findings.length > 0, 'Expected findings for Kotlin JFR sensitive telemetry');
  const f = findings.find(x => x.ruleId === 'JFR-SEC-001');
  assert.ok(f, 'Expected JFR-SEC-001 finding in Kotlin event');
  assert.equal(f.severity, 'CRITICAL');
});

test('exportJfrReport exports valid JSON and Markdown reports to disk', () => {
  const auditor = new JfrEventAuditor();
  const mockFindings = [
    {
      ruleId: 'JFR-SEC-001',
      cwe: 'CWE-532',
      name: JFR_SECURITY_RULES.SENSITIVE_TELEMETRY_LEAK.name,
      severity: 'CRITICAL',
      filename: 'UserAuthEvent.java',
      line: 12,
      col: 7,
      snippet: 'private String password;',
      message: 'Sensitive credential field declared in JFR Event.',
      remediation: 'Remove sensitive credential fields from JFR events.'
    },
    {
      ruleId: 'JFR-SEC-004',
      cwe: 'CWE-200',
      name: JFR_SECURITY_RULES.INSECURE_JFC_CONFIGURATION.name,
      severity: 'MEDIUM',
      filename: 'profile.jfc',
      line: 3,
      col: 1,
      snippet: '<setting name="disk">true</setting>',
      message: 'Missing retention limits on disk recording.',
      remediation: 'Specify maxsize and maxage.'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'temp_jfr_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'temp_jfr_report.md');

  try {
    auditor.exportJfrReport(mockFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson), 'JSON report file should exist');
    const parsedJson = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsedJson.scanner, 'java-vulncore');
    assert.equal(parsedJson.subsystem, 'jfr-event-auditor');
    assert.equal(parsedJson.totalFindings, 2);

    auditor.exportJfrReport(mockFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd), 'Markdown report file should exist');
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('# Java Flight Recorder (JFR) Security Audit Report'));
    assert.ok(mdContent.includes('JFR-SEC-001'));
    assert.ok(mdContent.includes('JFR-SEC-004'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
