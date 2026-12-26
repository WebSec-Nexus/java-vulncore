import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  TrinoSecurityVerifier,
  TRINO_SECURITY_RULES,
  auditTrino,
  exportTrinoReport
} from '../src/trino/trino_security_verifier.mjs';

// ==========================================
// 1. TRINO-SEC-001 (CWE-285, CRITICAL) - Session Property Injection
// ==========================================

test('TRINO-SEC-001 flags dynamic setSessionProperty without allowlist in Java', () => {
  const verifier = new TrinoSecurityVerifier();
  const javaCode = `
    import io.trino.client.ClientSession;

    public class SessionManager {
      public ClientSession createSession(String dynamicProp, String userVal) {
        return ClientSession.builder()
          .server(java.net.URI.create("https://coordinator.trino:8443"))
          .setSessionProperty(dynamicProp, userVal)
          .build();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SessionManager.java');
  const f = findings.find(x => x.ruleId === 'TRINO-SEC-001');
  assert.ok(f, 'Should detect dynamic setSessionProperty');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.cwe, 'CWE-285');
});

test('TRINO-SEC-001 approves setSessionProperty when validated against ALLOWED_PROPERTIES', () => {
  const verifier = new TrinoSecurityVerifier();
  const javaCode = `
    import io.trino.client.ClientSession;
    import java.util.Set;

    public class SafeSessionManager {
      private static final Set<String> ALLOWED_SESSION_PROPERTIES = Set.of("query_max_run_time", "spill_enabled");

      public ClientSession createSession(String prop, String val) {
        if (!ALLOWED_SESSION_PROPERTIES.contains(prop)) {
          throw new IllegalArgumentException("Forbidden property");
        }
        return ClientSession.builder()
          .server(java.net.URI.create("https://coordinator.trino:8443"))
          .setSessionProperty(prop, val)
          .build();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SafeSessionManager.java');
  const f = findings.find(x => x.ruleId === 'TRINO-SEC-001');
  assert.equal(f, undefined, 'Should not flag allowlist validated session property');
});

test('TRINO-SEC-001 flags withExtraCredential without validation in Kotlin', () => {
  const verifier = new TrinoSecurityVerifier();
  const ktCode = `
    import io.trino.client.ClientSession

    class KotlinTrinoSession {
      fun build(customKey: String, customVal: String): ClientSession {
        return ClientSession.builder()
          .server(java.net.URI.create("https://trino.internal:8443"))
          .withExtraCredential(customKey, customVal)
          .build()
      }
    }
  `;
  const findings = verifier.auditSource(ktCode, 'KotlinTrinoSession.kt');
  const f = findings.find(x => x.ruleId === 'TRINO-SEC-001');
  assert.ok(f, 'Should detect dynamic withExtraCredential in Kotlin');
  assert.equal(f.severity, 'CRITICAL');
});

// ==========================================
// 2. TRINO-SEC-002 (CWE-89, HIGH) - Raw SQL Interpolation
// ==========================================

test('TRINO-SEC-002 flags raw SQL string concatenation in TrinoClient.execute()', () => {
  const verifier = new TrinoSecurityVerifier();
  const javaCode = `
    import io.trino.client.TrinoClient;

    public class CatalogService {
      public void queryCatalog(TrinoClient client, String catalogName) {
        String sql = "SHOW SCHEMAS FROM " + catalogName;
        client.execute(sql);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'CatalogService.java');
  const f = findings.find(x => x.ruleId === 'TRINO-SEC-002');
  assert.ok(f, 'Should detect raw SQL concatenation in Trino client');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-89');
});

test('TRINO-SEC-002 flags Kotlin string template in PrestoConnection statement', () => {
  const verifier = new TrinoSecurityVerifier();
  const ktCode = `
    import com.facebook.presto.jdbc.PrestoConnection

    class KotlinCatalogQuerier {
      fun runQuery(conn: PrestoConnection, schema: String) {
        val stmt = conn.createStatement()
        stmt.execute("SELECT * FROM \${schema}.orders")
      }
    }
  `;
  const findings = verifier.auditSource(ktCode, 'KotlinCatalogQuerier.kt');
  const f = findings.find(x => x.ruleId === 'TRINO-SEC-002');
  assert.ok(f, 'Should detect Kotlin string template SQL interpolation');
});

test('TRINO-SEC-002 approves parameterized PreparedStatement execution', () => {
  const verifier = new TrinoSecurityVerifier();
  const javaCode = `
    import java.sql.Connection;
    import java.sql.PreparedStatement;

    public class SafeQueryService {
      public void executeSafe(Connection conn, String schema) throws Exception {
        PreparedStatement stmt = conn.prepareStatement("SELECT * FROM orders WHERE schema_name = ?");
        stmt.setString(1, schema);
        stmt.execute();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SafeQueryService.java');
  const f = findings.find(x => x.ruleId === 'TRINO-SEC-002');
  assert.equal(f, undefined, 'Should not flag parameterized query execution');
});

// ==========================================
// 3. TRINO-SEC-003 (CWE-306, HIGH) - Plaintext Coordinator
// ==========================================

test('TRINO-SEC-003 flags plaintext HTTP coordinator URI in Java client', () => {
  const verifier = new TrinoSecurityVerifier();
  const javaCode = `
    import io.trino.client.ClientSession;
    import java.net.URI;

    public class InsecureTrinoClient {
      public ClientSession build() {
        return ClientSession.builder()
          .server(URI.create("http://trino-coordinator:8080"))
          .build();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'InsecureTrinoClient.java');
  const f = findings.find(x => x.ruleId === 'TRINO-SEC-003');
  assert.ok(f, 'Should detect plaintext HTTP coordinator URI');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-306');
});

test('TRINO-SEC-003 flags plaintext HTTP and authentication=none in config.properties', () => {
  const verifier = new TrinoSecurityVerifier();
  const tmpConfig = path.join(process.cwd(), 'tests', 'temp_trino_config.properties');
  fs.writeFileSync(tmpConfig, 'http-server.http.enabled=true\nhttp-server.https.enabled=false\nhttp-server.authentication.type=none\n', 'utf8');

  try {
    const findings = verifier.auditConfigFile(tmpConfig);
    const plainF = findings.find(x => x.ruleId === 'TRINO-SEC-003' && x.message.includes('plaintext HTTP'));
    const authF = findings.find(x => x.ruleId === 'TRINO-SEC-003' && x.message.includes('none'));
    assert.ok(plainF, 'Should flag plaintext HTTP in config.properties');
    assert.ok(authF, 'Should flag authentication=none in config.properties');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

// ==========================================
// 4. TRINO-SEC-004 (CWE-400, HIGH) - Unconstrained Memory
// ==========================================

test('TRINO-SEC-004 flags query_max_memory set to Integer.MAX_VALUE in Java', () => {
  const verifier = new TrinoSecurityVerifier();
  const javaCode = `
    import io.trino.client.ClientSession;

    public class UnboundedMemorySession {
      public ClientSession build() {
        return ClientSession.builder()
          .server(java.net.URI.create("https://trino:8443"))
          .setSessionProperty("query_max_memory", String.valueOf(Integer.MAX_VALUE))
          .build();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'UnboundedMemorySession.java');
  const f = findings.find(x => x.ruleId === 'TRINO-SEC-004');
  assert.ok(f, 'Should detect extreme query_max_memory');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-400');
});

test('TRINO-SEC-004 flags excessive query.max-memory in config.properties', () => {
  const verifier = new TrinoSecurityVerifier();
  const tmpConfig = path.join(process.cwd(), 'tests', 'temp_trino_memory.properties');
  fs.writeFileSync(tmpConfig, 'query.max-memory=100TB\n', 'utf8');

  try {
    const findings = verifier.auditConfigFile(tmpConfig);
    const f = findings.find(x => x.ruleId === 'TRINO-SEC-004');
    assert.ok(f, 'Should flag 100TB memory allocation in config.properties');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

// ==========================================
// 5. Exporter & Helper APIs
// ==========================================

test('TrinoSecurityVerifier exports JSON and Markdown reports', () => {
  const dummyFindings = [
    {
      ruleId: 'TRINO-SEC-001',
      cwe: 'CWE-285',
      name: 'Session Property Injection',
      severity: 'CRITICAL',
      filename: 'SessionManager.java',
      line: 8,
      snippet: 'setSessionProperty(dynamicProp, userVal)',
      message: 'Unvalidated property',
      remediation: 'Use allowlist'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'temp_trino_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'temp_trino_report.md');

  try {
    exportTrinoReport(dummyFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsed.subsystem, 'trino-security-verifier');
    assert.equal(parsed.totalFindings, 1);

    exportTrinoReport(dummyFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('# Presto & Trino Distributed Query Engine Security Audit Report'));
    assert.ok(mdContent.includes('TRINO-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});

test('auditTrino helper audits file and directory cleanly', () => {
  const results = auditTrino(path.join(process.cwd(), 'tests', 'fixtures', 'vulnerable'));
  assert.ok(Array.isArray(results));
});
