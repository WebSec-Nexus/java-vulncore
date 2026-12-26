import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { HsmKeyAuditor, HSM_SECURITY_RULES } from '../src/hsm/hsm_key_auditor.mjs';

test('HsmKeyAuditor flags plaintext PINs in SunPKCS11 config and Java source (HSM-SEC-001)', () => {
  const p11Config = `
    name = CloudHsmProvider
    library = /opt/cloudhsm/lib/libcloudhsm_pkcs11.so
    slot = 1
    pin = 987654321
  `;

  const javaCode = `
    package com.example.hsm;
    import java.security.KeyStore;

    public class HsmSigner {
        private String tokenPin = "123456";

        public void init() {
            KeyStore.PasswordProtection pp = new KeyStore.PasswordProtection("HardcodedHsmPin123!".toCharArray());
        }
    }
  `;

  const auditor = new HsmKeyAuditor();
  const cfgFindings = auditor.auditConfig('sunpkcs11.cfg', p11Config);
  const srcFindings = auditor.auditSource(javaCode, 'HsmSigner.java');

  assert.ok(cfgFindings.length >= 1, `Expected cfg finding, got ${cfgFindings.length}`);
  assert.equal(cfgFindings[0].ruleId, HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.ruleId);
  assert.equal(cfgFindings[0].severity, 'CRITICAL');
  assert.equal(cfgFindings[0].cwe, 'CWE-798');

  assert.ok(srcFindings.length >= 1, `Expected src finding, got ${srcFindings.length}`);
  const pinSrcFinding = srcFindings.find(f => f.ruleId === HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.ruleId);
  assert.ok(pinSrcFinding);
  assert.equal(pinSrcFinding.severity, 'CRITICAL');
});

test('HsmKeyAuditor approves interactive CallbackHandlerProtection for HSM PIN access', () => {
  const javaCode = `
    package com.example.hsm;
    import java.security.KeyStore;
    import javax.security.auth.callback.CallbackHandler;

    public class SecureHsmSigner {
        public KeyStore.CallbackHandlerProtection createProtection(CallbackHandler handler) {
            return new KeyStore.CallbackHandlerProtection(handler);
        }
    }
  `;

  const auditor = new HsmKeyAuditor();
  const findings = auditor.auditSource(javaCode, 'SecureHsmSigner.java');
  assert.equal(findings.filter(f => f.ruleId === HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.ruleId).length, 0);
});

test('HsmKeyAuditor flags static session handles and unclosed PKCS#11 sessions (HSM-SEC-002)', () => {
  const javaCode = `
    package com.example.hsm;
    import sun.security.pkcs11.wrapper.PKCS11;

    public class ConcurrentHsmWorker {
        private static PKCS11 p11;

        public void executeHsmOp() {
            p11.C_OpenSession(1, 0, null, null);
            // Missing finally block or C_CloseSession
        }
    }
  `;

  const auditor = new HsmKeyAuditor();
  const findings = auditor.auditSource(javaCode, 'ConcurrentHsmWorker.java');

  const sessionFindings = findings.filter(f => f.ruleId === HSM_SECURITY_RULES.INSECURE_SESSION_HANDLING.ruleId);
  assert.ok(sessionFindings.length >= 1, `Expected session findings, got ${sessionFindings.length}`);
  assert.equal(sessionFindings[0].severity, 'HIGH');
  assert.equal(sessionFindings[0].cwe, 'CWE-324');
});

test('HsmKeyAuditor flags disabling FIPS mode and insecure CKA_EXTRACTABLE key attributes (HSM-SEC-003)', () => {
  const p11Config = `
    name = InsecureProvider
    library = /usr/lib/libpkcs11.so
    fips = false
    attributes = {
      CKA_EXTRACTABLE = true
    }
  `;

  const javaCode = `
    package com.example.hsm;

    public class KeyGenerator {
        public void configureTemplate(PKCS11Template template) {
            template.addAttribute(CKA_EXTRACTABLE, true);
            template.addAttribute(CKA_SENSITIVE, false);
        }
    }
  `;

  const auditor = new HsmKeyAuditor();
  const cfgFindings = auditor.auditConfig('insecure.cfg', p11Config);
  const srcFindings = auditor.auditSource(javaCode, 'KeyGenerator.java');

  assert.ok(cfgFindings.some(f => f.ruleId === HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.ruleId));
  assert.ok(srcFindings.some(f => f.ruleId === HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.ruleId));

  const fipsFinding = cfgFindings.find(f => f.ruleId === HSM_SECURITY_RULES.INSECURE_KEY_ATTRIBUTES.ruleId);
  assert.equal(fipsFinding.severity, 'HIGH');
  assert.equal(fipsFinding.cwe, 'CWE-327');
});

test('HsmKeyAuditor flags cloud HSM error catch blocks falling back to software keystore (HSM-SEC-004)', () => {
  const javaCode = `
    package com.example.hsm;
    import java.security.*;

    public class ResilientCryptoEngine {
        public KeyStore getActiveKeyStore() {
            try {
                KeyStore ks = KeyStore.getInstance("PKCS11");
                ks.load(null, null);
                return ks;
            } catch (ProviderException e) {
                // Insecure fallback to software JKS keystore!
                KeyStore soft = KeyStore.getInstance("JKS");
                return soft;
            }
        }
    }
  `;

  const auditor = new HsmKeyAuditor();
  const findings = auditor.auditSource(javaCode, 'ResilientCryptoEngine.java');

  const fallbackFindings = findings.filter(f => f.ruleId === HSM_SECURITY_RULES.CLOUD_HSM_SOFTWARE_FALLBACK.ruleId);
  assert.ok(fallbackFindings.length >= 1, `Expected software fallback finding, got ${fallbackFindings.length}`);
  assert.equal(fallbackFindings[0].severity, 'HIGH');
  assert.equal(fallbackFindings[0].cwe, 'CWE-326');
});

test('HsmKeyAuditor exports structured JSON and Markdown reports to disk', () => {
  const tmpDir = path.resolve('tests/fixtures/hsm_test_export');
  fs.mkdirSync(tmpDir, { recursive: true });

  const jsonReportPath = path.join(tmpDir, 'hsm-report.json');
  const mdReportPath = path.join(tmpDir, 'hsm-report.md');

  const mockFindings = [
    {
      ruleId: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.ruleId,
      cwe: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.cwe,
      name: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.name,
      severity: HSM_SECURITY_RULES.PLAINTEXT_PIN_EXPOSURE.severity,
      filename: 'pkcs11.cfg',
      line: 4,
      col: 1,
      snippet: 'pin = 123456',
      message: 'Plaintext PIN in SunPKCS11 config',
      remediation: 'Use CallbackHandlerProtection'
    }
  ];

  const auditor = new HsmKeyAuditor();
  auditor.exportHsmReport(mockFindings, jsonReportPath, 'json');
  auditor.exportHsmReport(mockFindings, mdReportPath, 'markdown');

  assert.ok(fs.existsSync(jsonReportPath));
  assert.ok(fs.existsSync(mdReportPath));

  const jsonContent = JSON.parse(fs.readFileSync(jsonReportPath, 'utf8'));
  assert.equal(jsonContent.subsystem, 'hsm-key-auditor');
  assert.equal(jsonContent.totalFindings, 1);

  const mdContent = fs.readFileSync(mdReportPath, 'utf8');
  assert.ok(mdContent.includes('# Hardware Security Module (HSM) & PKCS#11 Security Audit Report'));
  assert.ok(mdContent.includes('HSM-SEC-001'));

  // Cleanup
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
