import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { AotCacheVerifier, AOT_SECURITY_RULES } from '../src/aot/aot_cache_verifier.mjs';

test('AotCacheVerifier flags mutable credentials and API keys cached in static context (AOT-SEC-001)', () => {
  const code = `
    public class CloudService {
        private static String API_KEY = "sk-live-992384729384712";
        private static String DB_PASSWORD = "SuperSecretPassword123!";

        static {
            String token = loadCredentials();
        }

        private static String loadCredentials() {
            return "secret-token";
        }
    }
  `;

  const verifier = new AotCacheVerifier();
  const findings = verifier.auditSource(code, 'CloudService.java');

  assert.ok(findings.length >= 2, `Expected at least 2 findings, got ${findings.length}`);
  const secFindings = findings.filter(f => f.ruleId === AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED.ruleId);
  assert.ok(secFindings.length >= 2);
  assert.equal(secFindings[0].severity, 'CRITICAL');
  assert.equal(secFindings[0].cwe, 'CWE-312');
  assert.ok(secFindings.some(f => f.snippet.includes('API_KEY') || f.snippet.includes('DB_PASSWORD') || f.snippet.includes('loadCredentials')));
});

test('AotCacheVerifier approves dynamic runtime secret retrieval without static baking', () => {
  const code = `
    public class SecureCloudService {
        public String getDynamicKey(SecretStore store) {
            return store.retrieveSecret("API_KEY");
        }
    }
  `;

  const verifier = new AotCacheVerifier();
  const findings = verifier.auditSource(code, 'SecureCloudService.java');
  assert.equal(findings.length, 0);
});

test('AotCacheVerifier flags PRNG and UUID pre-baking in static initializers (AOT-SEC-002)', () => {
  const code = `
    import java.security.SecureRandom;
    import java.util.Random;
    import java.util.UUID;

    public class SessionManager {
        private static SecureRandom rng = new SecureRandom();
        private static Random rand = new Random();
        private static UUID bootId = UUID.randomUUID();

        static {
            SecureRandom strong = SecureRandom.getInstanceStrong();
        }
    }
  `;

  const verifier = new AotCacheVerifier();
  const findings = verifier.auditSource(code, 'SessionManager.java');

  const prngFindings = findings.filter(f => f.ruleId === AOT_SECURITY_RULES.NON_DETERMINISTIC_SEED_BAKING.ruleId);
  assert.ok(prngFindings.length >= 3, `Expected at least 3 PRNG findings, got ${prngFindings.length}`);
  assert.equal(prngFindings[0].severity, 'HIGH');
  assert.equal(prngFindings[0].cwe, 'CWE-330');
});

test('AotCacheVerifier flags dynamic runtime host state captured in static initializers (AOT-SEC-003)', () => {
  const code = `
    import java.net.InetAddress;
    import java.time.Instant;

    public class NodeIdentity {
        private static String host;
        private static long startupTime;
        private static Instant startTime = Instant.now();

        static {
            try {
                host = InetAddress.getLocalHost().getHostName();
                startupTime = System.currentTimeMillis();
                String env = System.getenv("ENV_MODE");
            } catch (Exception e) {}
        }
    }
  `;

  const verifier = new AotCacheVerifier();
  const findings = verifier.auditSource(code, 'NodeIdentity.java');

  const envFindings = findings.filter(f => f.ruleId === AOT_SECURITY_RULES.DYNAMIC_RUNTIME_ENV_BAKING.ruleId);
  assert.ok(envFindings.length >= 3, `Expected at least 3 dynamic env findings, got ${envFindings.length}`);
  assert.equal(envFindings[0].severity, 'MEDIUM');
  assert.equal(envFindings[0].cwe, 'CWE-488');
});

test('AotCacheVerifier flags insecure Leyden AOT configuration options (AOT-SEC-004)', () => {
  const config = `
    # Leyden AOT JVM options
    -XX:AOTMode=create
    -XX:AOTCache=/tmp/application.aot
    -Xverify:none
    -XX:-VerifyAOTCache
    -XX:+AllowArchivingWithCustomClassLoaders
  `;

  const verifier = new AotCacheVerifier();
  const findings = verifier.auditAotConfig('jvm.options', config);

  assert.ok(findings.length >= 3, `Expected at least 3 findings, got ${findings.length}`);
  const aotConfigFindings = findings.filter(f => f.ruleId === AOT_SECURITY_RULES.INSECURE_AOT_CONFIG.ruleId);
  assert.ok(aotConfigFindings.length >= 3);
  assert.ok(aotConfigFindings.some(f => f.message.includes('bytecode verification')));
  assert.ok(aotConfigFindings.some(f => f.message.includes('-XX:-VerifyAOTCache')));
  assert.ok(aotConfigFindings.some(f => f.message.includes('temporary directory')));
});

test('AotCacheVerifier exports structured JSON and Markdown reports to disk', () => {
  const tmpDir = path.resolve('tests/fixtures/aot_test_export');
  fs.mkdirSync(tmpDir, { recursive: true });

  const jsonReportPath = path.join(tmpDir, 'aot-report.json');
  const mdReportPath = path.join(tmpDir, 'aot-report.md');

  const mockFindings = [
    {
      ruleId: AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED.ruleId,
      cwe: AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED.cwe,
      name: AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED.name,
      severity: AOT_SECURITY_RULES.MUTABLE_SECRETS_CACHED.severity,
      filename: 'AuthService.java',
      line: 12,
      col: 5,
      snippet: 'private static String API_KEY = "sk-..."',
      message: 'Static secret in AOT cache',
      remediation: 'Load secret at runtime'
    }
  ];

  const verifier = new AotCacheVerifier();
  verifier.exportAotReport(mockFindings, jsonReportPath, 'json');
  verifier.exportAotReport(mockFindings, mdReportPath, 'markdown');

  assert.ok(fs.existsSync(jsonReportPath));
  assert.ok(fs.existsSync(mdReportPath));

  const jsonContent = JSON.parse(fs.readFileSync(jsonReportPath, 'utf8'));
  assert.equal(jsonContent.subsystem, 'aot-cache-verifier');
  assert.equal(jsonContent.totalFindings, 1);

  const mdContent = fs.readFileSync(mdReportPath, 'utf8');
  assert.ok(mdContent.includes('# Java 25 Ahead-of-Time (AOT) Cache & Pre-Initialization Security Report'));
  assert.ok(mdContent.includes('AOT-SEC-001'));

  // Cleanup
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
