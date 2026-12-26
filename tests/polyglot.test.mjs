import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { PolyglotIsolationAuditor, POLYGLOT_SECURITY_RULES } from '../src/polyglot/polyglot_isolation_auditor.mjs';

test('PolyglotIsolationAuditor flags HostAccess.ALL (POLY-SEC-001)', () => {
  const code = `
    import org.graalvm.polyglot.Context;
    import org.graalvm.polyglot.HostAccess;

    public class ScriptRunner {
      public void run(String jsCode) {
        Context context = Context.newBuilder("js")
          .allowHostAccess(HostAccess.ALL)
          .build();
        context.eval("js", jsCode);
      }
    }
  `;

  const auditor = new PolyglotIsolationAuditor();
  const findings = auditor.auditSource(code, 'ScriptRunner.java');

  assert.ok(findings.length > 0, 'Expected findings for HostAccess.ALL');
  const f = findings.find(x => x.ruleId === 'POLY-SEC-001');
  assert.ok(f, 'Expected POLY-SEC-001 finding');
  assert.equal(f.severity, 'CRITICAL');
});

test('PolyglotIsolationAuditor flags allowAllAccess(true) (POLY-SEC-002)', () => {
  const code = `
    import org.graalvm.polyglot.Context;

    public class UnsafeRunner {
      public Context create() {
        return Context.newBuilder()
          .allowAllAccess(true)
          .build();
      }
    }
  `;

  const auditor = new PolyglotIsolationAuditor();
  const findings = auditor.auditSource(code, 'UnsafeRunner.java');

  const f = findings.find(x => x.ruleId === 'POLY-SEC-002');
  assert.ok(f, 'Expected POLY-SEC-002 finding for allowAllAccess(true)');
  assert.equal(f.severity, 'CRITICAL');
});

test('PolyglotIsolationAuditor flags allowNativeAccess and allowCreateProcess (POLY-SEC-002)', () => {
  const code = `
    import org.graalvm.polyglot.Context;

    public class NativeRunner {
      public Context create() {
        return Context.newBuilder("python")
          .allowNativeAccess(true)
          .allowCreateProcess(true)
          .build();
      }
    }
  `;

  const auditor = new PolyglotIsolationAuditor();
  const findings = auditor.auditSource(code, 'NativeRunner.java');

  const nativeFindings = findings.filter(x => x.ruleId === 'POLY-SEC-002');
  assert.ok(nativeFindings.length >= 2, 'Expected multiple POLY-SEC-002 findings');
});

test('PolyglotIsolationAuditor flags dangerous Java host objects in bindings (POLY-SEC-004)', () => {
  const code = `
    import org.graalvm.polyglot.Context;
    import org.graalvm.polyglot.Value;

    public class BindingsEscape {
      public void setup(Context context) {
        Value bindings = context.getBindings("js");
        bindings.putMember("runtime", Runtime.getRuntime());
        bindings.putMember("process", new ProcessBuilder());
      }
    }
  `;

  const auditor = new PolyglotIsolationAuditor();
  const findings = auditor.auditSource(code, 'BindingsEscape.java');

  const f = findings.find(x => x.ruleId === 'POLY-SEC-004');
  assert.ok(f, 'Expected POLY-SEC-004 finding for dangerous bindings');
  assert.equal(f.severity, 'HIGH');
});

test('PolyglotIsolationAuditor audits polyglot configuration properties', () => {
  const config = `
    polyglot.engine.allowAllAccess=true
    polyglot.engine.allowNativeAccess=true
    polyglot.engine.WarnInterpreterOnly=false
  `;

  const auditor = new PolyglotIsolationAuditor();
  const findings = auditor.auditConfig('polyglot.properties', config);

  assert.ok(findings.length >= 2, 'Expected multiple config findings');
  assert.ok(findings.some(f => f.ruleId === 'POLY-SEC-002'));
  assert.ok(findings.some(f => f.ruleId === 'POLY-SEC-003'));
});

test('PolyglotIsolationAuditor exports report in JSON and Markdown formats', () => {
  const findings = [
    {
      ruleId: 'POLY-SEC-001',
      cwe: 'CWE-265',
      name: 'Unrestricted Host Access (HostAccess.ALL)',
      severity: 'CRITICAL',
      filename: 'ScriptRunner.java',
      line: 7,
      col: 1,
      snippet: 'allowHostAccess(HostAccess.ALL)',
      message: 'HostAccess.ALL grants unrestricted reflective access.',
      remediation: 'Use HostAccess.EXPLICIT.'
    }
  ];

  const tmpJson = path.resolve('tests/temp_polyglot_report.json');
  const tmpMd = path.resolve('tests/temp_polyglot_report.md');

  try {
    const auditor = new PolyglotIsolationAuditor();
    auditor.exportPolyglotReport(findings, tmpJson, 'json');
    auditor.exportPolyglotReport(findings, tmpMd, 'markdown');

    assert.ok(fs.existsSync(tmpJson));
    assert.ok(fs.existsSync(tmpMd));

    const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(jsonContent.totalFindings, 1);
    assert.equal(jsonContent.findings[0].ruleId, 'POLY-SEC-001');

    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('GraalVM Substrate VM Polyglot Context Isolation'));
    assert.ok(mdContent.includes('POLY-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
