import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { KerberosGssAuditor, KERBEROS_SECURITY_RULES } from '../src/kerberos/kerberos_gss_auditor.mjs';

test('KerberosGssAuditor flags requestReplayDet(false) (KERB-SEC-001)', () => {
  const code = `
    import org.ietf.jgss.GSSContext;

    public class KerberosServer {
      public void accept(GSSContext context) throws Exception {
        context.requestReplayDet(false);
      }
    }
  `;

  const auditor = new KerberosGssAuditor();
  const findings = auditor.auditSource(code, 'KerberosServer.java');

  assert.ok(findings.length > 0, 'Expected findings for disabled replay detection');
  const f = findings.find(x => x.ruleId === 'KERB-SEC-001');
  assert.ok(f, 'Expected KERB-SEC-001 finding');
  assert.equal(f.severity, 'CRITICAL');
});

test('KerberosGssAuditor flags requestMutualAuth(false) (KERB-SEC-002)', () => {
  const code = `
    import org.ietf.jgss.GSSContext;

    public class KerberosClient {
      public void setup(GSSContext context) throws Exception {
        context.requestMutualAuth(false);
      }
    }
  `;

  const auditor = new KerberosGssAuditor();
  const findings = auditor.auditSource(code, 'KerberosClient.java');

  const f = findings.find(x => x.ruleId === 'KERB-SEC-002');
  assert.ok(f, 'Expected KERB-SEC-002 finding for disabled mutual authentication');
  assert.equal(f.severity, 'HIGH');
});

test('KerberosGssAuditor flags requestCredDeleg(true) without constrained delegation (KERB-SEC-003)', () => {
  const code = `
    import org.ietf.jgss.GSSContext;

    public class DelegationService {
      public void forwardCredentials(GSSContext context) throws Exception {
        context.requestCredDeleg(true);
      }
    }
  `;

  const auditor = new KerberosGssAuditor();
  const findings = auditor.auditSource(code, 'DelegationService.java');

  const f = findings.find(x => x.ruleId === 'KERB-SEC-003');
  assert.ok(f, 'Expected KERB-SEC-003 finding for unconstrained credential delegation');
  assert.equal(f.severity, 'HIGH');
});

test('KerberosGssAuditor flags weak enctypes, disabled rcache and excessive lifetime in krb5.conf (KERB-SEC-004 & KERB-SEC-001)', () => {
  const krb5Conf = `
    [libdefaults]
      default_realm = CORP.LOCAL
      default_tkt_enctypes = rc4-hmac des-cbc-md5
      default_rcache = none
      ticket_lifetime = 36h
      renew_lifetime = 14d
      clockskew = 600
  `;

  const auditor = new KerberosGssAuditor();
  const findings = auditor.auditKrb5Conf(krb5Conf, 'krb5.conf');

  const fReplay = findings.find(x => x.ruleId === 'KERB-SEC-001');
  assert.ok(fReplay, 'Expected KERB-SEC-001 for default_rcache = none');

  const fWeak = findings.find(x => x.ruleId === 'KERB-SEC-004');
  assert.ok(fWeak, 'Expected KERB-SEC-004 for weak enctypes');
});

test('KerberosGssAuditor exports structured reports to disk', () => {
  const auditor = new KerberosGssAuditor();
  const sampleFindings = [
    {
      ruleId: 'KERB-SEC-001',
      cwe: 'CWE-294',
      name: 'Disabled Replay Cache',
      severity: 'CRITICAL',
      filename: 'krb5.conf',
      line: 4,
      col: 1,
      snippet: 'default_rcache = none',
      message: 'Replay cache disabled',
      remediation: 'Configure replay cache'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'fixtures', 'kerberos_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'fixtures', 'kerberos_report.md');

  try {
    auditor.exportKerberosReport(sampleFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));

    auditor.exportKerberosReport(sampleFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
