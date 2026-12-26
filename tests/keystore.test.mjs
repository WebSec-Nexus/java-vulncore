import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { KeystoreSecurityVerifier, KEYSTORE_SECURITY_RULES } from '../src/keystore/keystore_security_verifier.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('KEYSTORE-SEC-001 flags legacy KeyStore.getInstance("JKS")', () => {
  const code = `
    import java.security.KeyStore;

    public class LegacyKeystoreLoader {
      public KeyStore loadStore() throws Exception {
        return KeyStore.getInstance("JKS");
      }
    }
  `;

  const verifier = new KeystoreSecurityVerifier();
  const findings = verifier.auditSource(code, 'LegacyKeystoreLoader.java');

  const ks001 = findings.filter(f => f.ruleId === 'KEYSTORE-SEC-001');
  assert.ok(ks001.length >= 1, `Expected KEYSTORE-SEC-001 finding, got ${ks001.length}`);
  assert.equal(ks001[0].severity, 'HIGH');
  assert.equal(ks001[0].cwe, 'CWE-327');
});

test('KEYSTORE-SEC-001 approves modern KeyStore.getInstance("PKCS12")', () => {
  const code = `
    import java.security.KeyStore;

    public class ModernKeystoreLoader {
      public KeyStore loadStore() throws Exception {
        return KeyStore.getInstance("PKCS12");
      }
    }
  `;

  const verifier = new KeystoreSecurityVerifier();
  const findings = verifier.auditSource(code, 'ModernKeystoreLoader.java');

  const ks001 = findings.filter(f => f.ruleId === 'KEYSTORE-SEC-001');
  assert.equal(ks001.length, 0, 'Must NOT flag when PKCS12 is used');
});

test('KEYSTORE-SEC-002 flags keystore.load with null password', () => {
  const code = `
    import java.security.KeyStore;
    import java.io.InputStream;

    public class UnverifiedKeystoreLoader {
      public void loadKeyStore(KeyStore ks, InputStream stream) throws Exception {
        ks.load(stream, null);
      }
    }
  `;

  const verifier = new KeystoreSecurityVerifier();
  const findings = verifier.auditSource(code, 'UnverifiedKeystoreLoader.java');

  const ks002 = findings.filter(f => f.ruleId === 'KEYSTORE-SEC-002');
  assert.ok(ks002.length >= 1, 'Expected KEYSTORE-SEC-002 finding for null password load');
  assert.equal(ks002[0].severity, 'HIGH');
  assert.equal(ks002[0].cwe, 'CWE-353');
});

test('KEYSTORE-SEC-002 approves keystore.load with non-null password', () => {
  const code = `
    import java.security.KeyStore;
    import java.io.InputStream;

    public class SafeKeystoreLoader {
      public void loadKeyStore(KeyStore ks, InputStream stream, char[] password) throws Exception {
        ks.load(stream, password);
      }
    }
  `;

  const verifier = new KeystoreSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafeKeystoreLoader.java');

  const ks002 = findings.filter(f => f.ruleId === 'KEYSTORE-SEC-002');
  assert.equal(ks002.length, 0, 'Must NOT flag when non-null password is provided');
});

test('KEYSTORE-SEC-003 flags hardcoded password in KeyStore.load', () => {
  const code = `
    import java.security.KeyStore;
    import java.io.InputStream;

    public class HardcodedStore {
      public void load(KeyStore ks, InputStream stream) throws Exception {
        ks.load(stream, "superSecretPassword123!".toCharArray());
      }
    }
  `;

  const verifier = new KeystoreSecurityVerifier();
  const findings = verifier.auditSource(code, 'HardcodedStore.java');

  const ks003 = findings.filter(f => f.ruleId === 'KEYSTORE-SEC-003');
  assert.ok(ks003.length >= 1, 'Expected KEYSTORE-SEC-003 finding for hardcoded password literal');
  assert.equal(ks003[0].severity, 'CRITICAL');
  assert.equal(ks003[0].cwe, 'CWE-798');
});

test('KEYSTORE-SEC-004 flags PasswordProtection without destroy() call', () => {
  const code = `
    import java.security.KeyStore;

    public class LeakingPasswordProtection {
      public KeyStore.PasswordProtection getProtection(char[] pwd) {
        KeyStore.PasswordProtection protection = new KeyStore.PasswordProtection(pwd);
        return protection;
      }
    }
  `;

  const verifier = new KeystoreSecurityVerifier();
  const findings = verifier.auditSource(code, 'LeakingPasswordProtection.java');

  const ks004 = findings.filter(f => f.ruleId === 'KEYSTORE-SEC-004');
  assert.ok(ks004.length >= 1, 'Expected KEYSTORE-SEC-004 finding for unzeroized password protection');
  assert.equal(ks004[0].severity, 'MEDIUM');
  assert.equal(ks004[0].cwe, 'CWE-404');
});

test('KEYSTORE-SEC-004 approves PasswordProtection when destroy() is invoked', () => {
  const code = `
    import java.security.KeyStore;

    public class SafePasswordProtection {
      public void useProtection(char[] pwd) {
        KeyStore.PasswordProtection protection = new KeyStore.PasswordProtection(pwd);
        try {
          // use protection
        } finally {
          protection.destroy();
        }
      }
    }
  `;

  const verifier = new KeystoreSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafePasswordProtection.java');

  const ks004 = findings.filter(f => f.ruleId === 'KEYSTORE-SEC-004');
  assert.equal(ks004.length, 0, 'Must NOT flag when protection.destroy() is called');
});

test('Keystore auditor inspects binary JKS keystore files by magic header', () => {
  const tmpJks = path.join(ROOT_DIR, 'tests', 'temp_legacy.jks');
  const buffer = Buffer.alloc(16);
  buffer.writeUInt32BE(0xFEEDFEED, 0); // JKS magic
  fs.writeFileSync(tmpJks, buffer);

  const verifier = new KeystoreSecurityVerifier();
  const findings = verifier.auditKeyStoreFile(tmpJks);

  assert.ok(findings.some(f => f.ruleId === 'KEYSTORE-SEC-001'));
  fs.unlinkSync(tmpJks);
});

test('Keystore auditor exports JSON and Markdown reports', () => {
  const verifier = new KeystoreSecurityVerifier();
  const dummyFindings = [{
    ruleId: 'KEYSTORE-SEC-001',
    cwe: 'CWE-327',
    name: 'Weak PBE Algorithm in KeyStore',
    severity: 'HIGH',
    filename: 'Store.java',
    line: 5,
    col: 3,
    snippet: 'KeyStore.getInstance("JKS")',
    message: 'Legacy JKS keystore instantiated',
    remediation: 'Use PKCS12'
  }];

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_keystore_report.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_keystore_report.md');

  verifier.exportKeystoreReport(dummyFindings, tmpJson, 'json');
  assert.ok(fs.existsSync(tmpJson));
  const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(parsed.subsystem, 'keystore-security-verifier');
  fs.unlinkSync(tmpJson);

  verifier.exportKeystoreReport(dummyFindings, tmpMd, 'markdown');
  assert.ok(fs.existsSync(tmpMd));
  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert.ok(mdContent.includes('Java KeyStore (JKS/PKCS#12) Security Verification Report'));
  fs.unlinkSync(tmpMd);
});
