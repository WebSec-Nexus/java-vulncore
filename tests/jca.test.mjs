import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { JcaProviderVerifier, JCA_SECURITY_RULES } from '../src/jca/jca_provider_verifier.mjs';

test('JcaProviderVerifier flags Security.insertProviderAt(..., 1) (JCA-SEC-001)', () => {
  const code = `
    import java.security.Security;
    import com.custom.crypto.MyProvider;

    public class AppInitializer {
      public void init() {
        Security.insertProviderAt(new MyProvider(), 1);
      }
    }
  `;

  const verifier = new JcaProviderVerifier();
  const findings = verifier.auditSource(code, 'AppInitializer.java');

  assert.ok(findings.length > 0, 'Expected findings for provider position hijacking');
  const f = findings.find(x => x.ruleId === 'JCA-SEC-001');
  assert.ok(f, 'Expected JCA-SEC-001 finding');
  assert.equal(f.severity, 'CRITICAL');
});

test('JcaProviderVerifier flags custom Provider missing JAR code signing check (JCA-SEC-002)', () => {
  const code = `
    import java.security.Provider;

    public class CustomCipherProvider extends Provider {
      public CustomCipherProvider() {
        super("CustomCipher", "1.0", "Custom Alg Provider");
        put("Cipher.AES", "com.custom.AESCipherSpi");
      }
    }
  `;

  const verifier = new JcaProviderVerifier();
  const findings = verifier.auditSource(code, 'CustomCipherProvider.java');

  const f = findings.find(x => x.ruleId === 'JCA-SEC-002');
  assert.ok(f, 'Expected JCA-SEC-002 finding for missing JAR certificate verification');
  assert.equal(f.severity, 'HIGH');
});

test('JcaProviderVerifier flags non-constant-time byte comparison in SignatureSpi (JCA-SEC-003)', () => {
  const code = `
    import java.security.SignatureSpi;
    import java.util.Arrays;

    public class FastSignatureSpi extends SignatureSpi {
      protected boolean engineVerify(byte[] sigBytes) {
        byte[] expected = computeExpected();
        return Arrays.equals(expected, sigBytes);
      }
    }
  `;

  const verifier = new JcaProviderVerifier();
  const findings = verifier.auditSource(code, 'FastSignatureSpi.java');

  const f = findings.find(x => x.ruleId === 'JCA-SEC-003');
  assert.ok(f, 'Expected JCA-SEC-003 finding for timing side channel in SignatureSpi');
  assert.equal(f.severity, 'HIGH');
});

test('JcaProviderVerifier flags java.security position 1 provider hijacking (JCA-SEC-001)', () => {
  const javaSecurity = `
    # Master security properties
    security.provider.1=org.unverified.thirdparty.WeakProvider
    security.provider.2=SUN
  `;

  const verifier = new JcaProviderVerifier();
  const findings = verifier.auditSecurityProperties(javaSecurity, 'java.security');

  const f = findings.find(x => x.ruleId === 'JCA-SEC-001');
  assert.ok(f, 'Expected JCA-SEC-001 finding for unverified position 1 provider');
});

test('JcaProviderVerifier flags java.util.Random in cryptographic context (JCA-SEC-004)', () => {
  const code = `
    import javax.crypto.CipherSpi;
    import java.util.Random;

    public class InsecureCipherSpi extends CipherSpi {
      public void engineInit() {
        Random rand = new Random();
        byte[] iv = new byte[16];
        rand.nextBytes(iv);
      }
    }
  `;

  const verifier = new JcaProviderVerifier();
  const findings = verifier.auditSource(code, 'InsecureCipherSpi.java');

  const f = findings.find(x => x.ruleId === 'JCA-SEC-004');
  assert.ok(f, 'Expected JCA-SEC-004 finding for java.util.Random in CipherSpi');
});

test('JcaProviderVerifier exports structured reports to disk', () => {
  const verifier = new JcaProviderVerifier();
  const sampleFindings = [
    {
      ruleId: 'JCA-SEC-001',
      cwe: 'CWE-327',
      name: 'Provider Position Hijacking',
      severity: 'CRITICAL',
      filename: 'java.security',
      line: 3,
      col: 1,
      snippet: 'security.provider.1=WeakProvider',
      message: 'Position 1 usurped',
      remediation: 'Use SUN or standard provider'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'fixtures', 'jca_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'fixtures', 'jca_report.md');

  try {
    verifier.exportJcaReport(sampleFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));

    verifier.exportJcaReport(sampleFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
