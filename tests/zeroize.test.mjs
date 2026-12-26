import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { SecretZeroizationVerifier, ZERO_SECURITY_RULES } from '../src/memory/secret_zeroization_verifier.mjs';

test('ZERO-SEC-001 flags immutable String for password and secretKey', () => {
  const code = `
    public class AuthenticationService {
      private String secretKey;

      public boolean login(String password, String masterToken) {
        String apiKey = fetchKey();
        return verify(password, apiKey, masterToken);
      }
    }
  `;

  const verifier = new SecretZeroizationVerifier();
  const findings = verifier.auditSource(code, 'AuthenticationService.java');

  const zero001Findings = findings.filter(f => f.ruleId === 'ZERO-SEC-001');
  assert.ok(zero001Findings.length >= 3, `Expected at least 3 ZERO-SEC-001 findings, got ${zero001Findings.length}`);
  
  const pwFinding = zero001Findings.find(f => f.snippet.includes('password'));
  assert.ok(pwFinding, 'Expected ZERO-SEC-001 finding for String password');
  assert.equal(pwFinding.severity, 'HIGH');
  assert.equal(pwFinding.cwe, 'CWE-244');

  const skFinding = zero001Findings.find(f => f.snippet.includes('secretKey'));
  assert.ok(skFinding, 'Expected ZERO-SEC-001 finding for String secretKey');
});

test('ZERO-SEC-001 approves char[] and byte[] mutable arrays without flagging', () => {
  const code = `
    public class SafeCredentialsHolder {
      private char[] password;
      private byte[] secretKey;

      public void process(char[] pwd, byte[] rawKey) {
        // Handled in mutable buffers
      }
    }
  `;

  const verifier = new SecretZeroizationVerifier();
  const findings = verifier.auditSource(code, 'SafeCredentialsHolder.java');

  const zero001Findings = findings.filter(f => f.ruleId === 'ZERO-SEC-001');
  assert.equal(zero001Findings.length, 0, 'ZERO-SEC-001 must NOT flag char[] or byte[] secrets');
});

test('ZERO-SEC-001 does not flag non-sensitive string identifiers like passwordFieldId or passwordLabel', () => {
  const code = `
    public class LoginFormUi {
      private String passwordFieldId = "pwd_input";
      private String passwordLabel = "Password:";
      private String passwordPattern = "^[A-Za-z0-9]{8,}$";
      private String passwordRegex = "[0-9]+";
      private String apiKeyHeader = "X-API-KEY";
    }
  `;

  const verifier = new SecretZeroizationVerifier();
  const findings = verifier.auditSource(code, 'LoginFormUi.java');

  const zero001Findings = findings.filter(f => f.ruleId === 'ZERO-SEC-001');
  assert.equal(zero001Findings.length, 0, 'ZERO-SEC-001 must NOT flag UI labels, field IDs, or regex patterns');
});

test('ZERO-SEC-002 flags char[] password without Arrays.fill zeroization in finally block', () => {
  const code = `
    public class InsecureKeyProcessor {
      public void decrypt(char[] password) {
        doCryptoOperation(password);
        // Missing try-finally zeroization!
      }
    }
  `;

  const verifier = new SecretZeroizationVerifier();
  const findings = verifier.auditSource(code, 'InsecureKeyProcessor.java');

  const f = findings.find(x => x.ruleId === 'ZERO-SEC-002');
  assert.ok(f, 'Expected ZERO-SEC-002 finding for missing secret zeroization');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-14');
  assert.match(f.message, /password/);
});

test('ZERO-SEC-002 approves char[] password with Arrays.fill(pwd, (char) 0) in finally block', () => {
  const code = `
    import java.util.Arrays;

    public class SecureKeyProcessor {
      public void decrypt(char[] password) {
        try {
          doCryptoOperation(password);
        } finally {
          Arrays.fill(password, (char) 0);
        }
      }
    }
  `;

  const verifier = new SecretZeroizationVerifier();
  const findings = verifier.auditSource(code, 'SecureKeyProcessor.java');

  const zero002 = findings.find(x => x.ruleId === 'ZERO-SEC-002');
  assert.equal(zero002, undefined, 'Must NOT flag ZERO-SEC-002 when secret is zeroized in finally block');
});

test('ZERO-SEC-003 flags static secret array persistence', () => {
  const code = `
    public class GlobalCryptoConfig {
      private static char[] masterSecret;
      public static byte[] privateKeyBytes;
    }
  `;

  const verifier = new SecretZeroizationVerifier();
  const findings = verifier.auditSource(code, 'GlobalCryptoConfig.java');

  const zero003Findings = findings.filter(f => f.ruleId === 'ZERO-SEC-003');
  assert.ok(zero003Findings.length >= 2, `Expected at least 2 ZERO-SEC-003 findings, got ${zero003Findings.length}`);
  assert.equal(zero003Findings[0].severity, 'MEDIUM');
  assert.equal(zero003Findings[0].cwe, 'CWE-244');
});

test('ZERO-SEC-004 flags stringification of secret array via new String(), Arrays.toString(), and logging', () => {
  const code = `
    import java.util.Arrays;
    import org.slf4j.Logger;
    import org.slf4j.LoggerFactory;

    public class LeakDemo {
      private static final Logger log = LoggerFactory.getLogger(LeakDemo.class);

      public void process(char[] password) {
        try {
          String s1 = new String(password);
          String s2 = Arrays.toString(password);
          String s3 = String.valueOf(password);
          log.info(password);
          System.out.println(password);
        } finally {
          Arrays.fill(password, (char) 0);
        }
      }
    }
  `;

  const verifier = new SecretZeroizationVerifier();
  const findings = verifier.auditSource(code, 'LeakDemo.java');

  const zero004Findings = findings.filter(f => f.ruleId === 'ZERO-SEC-004');
  assert.ok(zero004Findings.length >= 3, `Expected multiple ZERO-SEC-004 findings, got ${zero004Findings.length}`);
  assert.equal(zero004Findings[0].severity, 'MEDIUM');
  assert.equal(zero004Findings[0].cwe, 'CWE-316');

  // Also verify ZERO-SEC-002 is not raised because Arrays.fill is present in finally
  const zero002 = findings.find(f => f.ruleId === 'ZERO-SEC-002');
  assert.equal(zero002, undefined, 'ZERO-SEC-002 should not be raised when Arrays.fill is in finally');
});

test('Kotlin secret handling and zeroization tests', () => {
  const unsafeKt = `
    class AuthServiceKt {
      val apiKey: String = "sk_live_12345"

      fun authenticate(password: CharArray) {
        val s = String(password)
        println(password)
      }
    }
  `;

  const verifier = new SecretZeroizationVerifier();
  const unsafeFindings = verifier.auditSource(unsafeKt, 'AuthServiceKt.kt');

  assert.ok(unsafeFindings.some(f => f.ruleId === 'ZERO-SEC-001'), 'Expected ZERO-SEC-001 for String apiKey');
  assert.ok(unsafeFindings.some(f => f.ruleId === 'ZERO-SEC-002'), 'Expected ZERO-SEC-002 for un-zeroized CharArray password');
  assert.ok(unsafeFindings.some(f => f.ruleId === 'ZERO-SEC-004'), 'Expected ZERO-SEC-004 for String(password) or println(password)');

  const safeKt = `
    class SafeAuthServiceKt {
      fun authenticate(password: CharArray) {
        try {
          doVerify(password)
        } finally {
          password.fill('0')
        }
      }
    }
  `;

  const safeFindings = verifier.auditSource(safeKt, 'SafeAuthServiceKt.kt');
  const safe002 = safeFindings.find(f => f.ruleId === 'ZERO-SEC-002');
  assert.equal(safe002, undefined, 'Expected ZERO-SEC-002 to pass when password.fill(\'0\') is in finally block');
});

test('exportZeroizeReport exports valid JSON and Markdown reports', () => {
  const code = `
    public class SampleVuln {
      private String password;
      public static byte[] privateKeyBytes;
    }
  `;

  const verifier = new SecretZeroizationVerifier();
  const findings = verifier.auditSource(code, 'SampleVuln.java');

  const tmpDir = path.resolve('tmp', 'zeroize-test-output');
  const jsonPath = path.join(tmpDir, 'report.json');
  const mdPath = path.join(tmpDir, 'report.md');

  verifier.exportZeroizeReport(findings, jsonPath, 'json');
  assert.ok(fs.existsSync(jsonPath), 'JSON report must be written');
  const parsedJson = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
  assert.equal(parsedJson.scanner, 'java-vulncore');
  assert.equal(parsedJson.subsystem, 'secret-zeroization-verifier');
  assert.equal(parsedJson.totalFindings, findings.length);

  verifier.exportZeroizeReport(findings, mdPath, 'markdown');
  assert.ok(fs.existsSync(mdPath), 'Markdown report must be written');
  const mdContent = fs.readFileSync(mdPath, 'utf8');
  assert.ok(mdContent.includes('# Static Secret Zeroization & Native Heap Scavenging Security Report'));
  assert.ok(mdContent.includes('ZERO-SEC-001'));
  assert.ok(mdContent.includes('ZERO-SEC-003'));

  // Cleanup test directory
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('auditFile audits files from disk and returns empty array on nonexistent file', () => {
  const verifier = new SecretZeroizationVerifier();
  const nonExistent = verifier.auditFile('non_existent_file_xyz.java');
  assert.deepEqual(nonExistent, [], 'Nonexistent file should return empty array');

  const tmpFile = path.resolve('tmp', 'TempSecret.java');
  fs.mkdirSync(path.dirname(tmpFile), { recursive: true });
  fs.writeFileSync(tmpFile, 'public class TempSecret { private String secretKey = "abc"; }', 'utf8');

  const fileFindings = verifier.auditFile(tmpFile);
  assert.ok(fileFindings.some(f => f.ruleId === 'ZERO-SEC-001'), 'auditFile should detect findings on disk');

  fs.rmSync(tmpFile, { force: true });
});
