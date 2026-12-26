import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CassandraSecurityAuditor, CASSANDRA_SECURITY_RULES } from '../src/cassandra/cassandra_security_auditor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('CASS-SEC-001 flags CQL injection via dynamic concatenation in session.execute', () => {
  const code = `
    import com.datastax.oss.driver.api.core.CqlSession;

    public class UserRepository {
      public void findUser(CqlSession session, String username) {
        String query = "SELECT * FROM users WHERE username = '" + username + "'";
        session.execute(query);
      }
    }
  `;

  const auditor = new CassandraSecurityAuditor();
  const findings = auditor.auditSource(code, 'UserRepository.java');

  const c001 = findings.filter(f => f.ruleId === 'CASS-SEC-001');
  assert.ok(c001.length >= 1, `Expected CASS-SEC-001 finding, got ${c001.length}`);
  assert.equal(c001[0].severity, 'CRITICAL');
  assert.equal(c001[0].cwe, 'CWE-89');
});

test('CASS-SEC-001 flags CQL injection in SimpleStatement.newInstance', () => {
  const code = `
    import com.datastax.oss.driver.api.core.cql.SimpleStatement;

    public class DynamicCql {
      public SimpleStatement build(String filter) {
        return SimpleStatement.newInstance("SELECT * FROM items WHERE type = " + filter);
      }
    }
  `;

  const auditor = new CassandraSecurityAuditor();
  const findings = auditor.auditSource(code, 'DynamicCql.java');

  const c001 = findings.filter(f => f.ruleId === 'CASS-SEC-001');
  assert.ok(c001.length >= 1, `Expected CASS-SEC-001 finding, got ${c001.length}`);
  assert.equal(c001[0].severity, 'CRITICAL');
});

test('CASS-SEC-001 approves prepared statements with bind markers', () => {
  const code = `
    import com.datastax.oss.driver.api.core.CqlSession;
    import com.datastax.oss.driver.api.core.cql.PreparedStatement;

    public class SafeUserRepository {
      public void findUser(CqlSession session, String username) {
        PreparedStatement ps = session.prepare("SELECT * FROM users WHERE username = ?");
        session.execute(ps.bind(username));
      }
    }
  `;

  const auditor = new CassandraSecurityAuditor();
  const findings = auditor.auditSource(code, 'SafeUserRepository.java');

  const c001 = findings.filter(f => f.ruleId === 'CASS-SEC-001');
  assert.equal(c001.length, 0, 'Must NOT flag prepared statements');
});

test('CASS-SEC-002 flags ALLOW FILTERING in CQL query literal', () => {
  const code = `
    public class OrderService {
      public static final String GET_ORDERS = "SELECT * FROM orders WHERE status = 'PENDING' ALLOW FILTERING";
    }
  `;

  const auditor = new CassandraSecurityAuditor();
  const findings = auditor.auditSource(code, 'OrderService.java');

  const c002 = findings.filter(f => f.ruleId === 'CASS-SEC-002');
  assert.ok(c002.length >= 1, `Expected CASS-SEC-002 finding, got ${c002.length}`);
  assert.equal(c002[0].severity, 'HIGH');
  assert.equal(c002[0].cwe, 'CWE-400');
});

test('CASS-SEC-003 flags CqlSession.builder() without SSL context', () => {
  const code = `
    import com.datastax.oss.driver.api.core.CqlSession;

    public class ClusterConfig {
      public CqlSession init() {
        return CqlSession.builder().build();
      }
    }
  `;

  const auditor = new CassandraSecurityAuditor();
  const findings = auditor.auditSource(code, 'ClusterConfig.java');

  const c003 = findings.filter(f => f.ruleId === 'CASS-SEC-003');
  assert.ok(c003.length >= 1, `Expected CASS-SEC-003 finding, got ${c003.length}`);
  assert.equal(c003[0].severity, 'MEDIUM');
  assert.equal(c003[0].cwe, 'CWE-319');
});

test('CASS-SEC-003 flags spring.data.cassandra.ssl=false in configuration', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_cass_ssl.properties');
  fs.writeFileSync(tmpConfig, 'spring.data.cassandra.ssl=false\n', 'utf8');

  try {
    const auditor = new CassandraSecurityAuditor();
    const findings = auditor.auditConfigFile(tmpConfig);

    const c003 = findings.filter(f => f.ruleId === 'CASS-SEC-003');
    assert.ok(c003.length >= 1, `Expected CASS-SEC-003 finding, got ${c003.length}`);
    assert.equal(c003[0].severity, 'MEDIUM');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('CASS-SEC-004 flags synchronous resultSet.all() call', () => {
  const code = `
    import com.datastax.oss.driver.api.core.cql.ResultSet;
    import com.datastax.oss.driver.api.core.cql.Row;
    import java.util.List;

    public class BulkLoader {
      public List<Row> loadAll(ResultSet rs) {
        return rs.all();
      }
    }
  `;

  const auditor = new CassandraSecurityAuditor();
  const findings = auditor.auditSource(code, 'BulkLoader.java');

  const c004 = findings.filter(f => f.ruleId === 'CASS-SEC-004');
  assert.ok(c004.length >= 1, `Expected CASS-SEC-004 finding, got ${c004.length}`);
  assert.equal(c004[0].severity, 'HIGH');
  assert.equal(c004[0].cwe, 'CWE-770');
});

test('CASS-SEC-004 flags setPageSize(Integer.MAX_VALUE)', () => {
  const code = `
    import com.datastax.oss.driver.api.core.cql.SimpleStatement;

    public class StatementConfig {
      public void configure(SimpleStatement stmt) {
        stmt.setPageSize(Integer.MAX_VALUE);
      }
    }
  `;

  const auditor = new CassandraSecurityAuditor();
  const findings = auditor.auditSource(code, 'StatementConfig.java');

  const c004 = findings.filter(f => f.ruleId === 'CASS-SEC-004');
  assert.ok(c004.length >= 1, `Expected CASS-SEC-004 finding, got ${c004.length}`);
  assert.equal(c004[0].severity, 'HIGH');
});

test('CassandraSecurityAuditor exports structured reports to disk (.json and .md)', () => {
  const auditor = new CassandraSecurityAuditor();
  const mockFindings = [
    {
      ruleId: 'CASS-SEC-001',
      cwe: 'CWE-89',
      name: 'Cassandra / ScyllaDB CQL Injection via Dynamic String Concatenation',
      severity: 'CRITICAL',
      filename: 'UserRepository.java',
      line: 7,
      col: 9,
      snippet: 'session.execute("SELECT * FROM users WHERE name = " + username)',
      message: 'Dynamic string concatenation detected in Cassandra CQL execution method.',
      remediation: 'Use parameterized PreparedStatement.'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'temp_cass_report.json');
  const tmpMd = path.join(ROOT_DIR, 'temp_cass_report.md');

  try {
    auditor.exportCassandraReport(mockFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const data = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(data.subsystem, 'cassandra-security-auditor');
    assert.equal(data.summary.totalFindings, 1);

    auditor.exportCassandraReport(mockFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const md = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(md.includes('CASS-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
