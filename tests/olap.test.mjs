import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  OlapSecurityAuditor,
  OLAP_SECURITY_RULES,
  stripCommentsPreserveLines,
  extractStringLiteral,
  extractNumericLiteral,
  isDynamicSqlExpression
} from '../src/olap/olap_security_auditor.mjs';

test('OLAP-SEC-001 flags dynamic SQL query concatenation in druidClient.query and SqlQuerySpec', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class DruidQueryService {
      private final DruidClient druidClient;

      public DruidQueryService(DruidClient druidClient) {
        this.druidClient = druidClient;
      }

      public Object queryMetrics(String userFilter) {
        String sql = "SELECT * FROM metrics WHERE username = '" + userFilter + "'";
        SqlQuerySpec spec = new SqlQuerySpec("SELECT count(*) FROM telemetry WHERE device_id = '" + userFilter + "'");
        return druidClient.query(spec);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DruidQueryService.java');
  const sec001 = findings.filter(x => x.ruleId === 'OLAP-SEC-001');
  assert.ok(sec001.length >= 1, 'Should flag dynamic query in SqlQuerySpec and druidClient.query');
  assert.equal(sec001[0].severity, 'CRITICAL');
  assert.equal(sec001[0].cwe, 'CWE-89');
});

test('OLAP-SEC-001 flags dynamic SQL in ClickHouseStatement.executeQuery and ClickHouseClient', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class ClickHouseService {
      public void runQuery(ClickHouseStatement statement, ClickHouseClient client, ClickHouseNode server, String eventType) throws Exception {
        statement.executeQuery("SELECT * FROM analytics_events WHERE event_type = '" + eventType + "'");
        client.read(server).query("SELECT count() FROM logs WHERE service = '" + eventType + "'");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'ClickHouseService.java');
  const sec001 = findings.filter(x => x.ruleId === 'OLAP-SEC-001');
  assert.ok(sec001.length >= 2, 'Should flag dynamic query in ClickHouseStatement and ClickHouseClient.query');
  assert.equal(sec001[0].severity, 'CRITICAL');
});

test('OLAP-SEC-001 flags dynamic query via String.format in Druid and ClickHouse', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class QueryFormatService {
      public void execute(ClickHouseStatement statement, String table) throws Exception {
        statement.executeQuery(String.format("SELECT * FROM %s WHERE active = 1", table));
        SqlQuerySpec spec = new SqlQuerySpec(String.format("SELECT * FROM metrics WHERE id = '%s'", table));
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'QueryFormatService.java');
  const sec001 = findings.filter(x => x.ruleId === 'OLAP-SEC-001');
  assert.ok(sec001.length >= 1, 'Should flag String.format query concatenation');
});

test('OLAP-SEC-001 flags Kotlin string template interpolation in OLAP queries', () => {
  const auditor = new OlapSecurityAuditor();
  const kotlinCode = `
    class KotlinOlapService(private val druidClient: DruidClient) {
      fun getDeviceStats(deviceId: String): Any {
        val query = "SELECT * FROM druid.telemetry WHERE device = '\${deviceId}'"
        return druidClient.query(query)
      }
    }
  `;
  const findings = auditor.auditSource(kotlinCode, 'KotlinOlapService.kt');
  const sec001 = findings.filter(x => x.ruleId === 'OLAP-SEC-001');
  assert.ok(sec001.length >= 1, 'Should flag Kotlin string template interpolation in OLAP query');
});

test('OLAP-SEC-001 flags raw Druid ingestion spec concatenation', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class DruidIngestionService {
      public void submitIngestion(DruidClient client, String rawSourceJson) {
        IndexTask task = new IndexTask("{\\"type\\": \\"index\\", \\"spec\\": " + rawSourceJson + "}");
        client.postTask(task);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DruidIngestionService.java');
  const sec001 = findings.filter(x => x.ruleId === 'OLAP-SEC-001');
  assert.ok(sec001.length >= 1, 'Should flag raw ingestion spec dynamic concatenation');
});

test('OLAP-SEC-001 approves parameterized queries and static query literals', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class SafeOlapService {
      public void safeQuery(Connection conn, ClickHouseClient client, ClickHouseNode server, String eventType) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM analytics_events WHERE event_type = ?");
        ps.setString(1, eventType);
        ps.executeQuery();

        client.read(server)
          .query("SELECT count() FROM logs WHERE service = :service")
          .params(Collections.singletonMap("service", eventType));

        SqlQuerySpec spec = new SqlQuerySpec("SELECT * FROM telemetry WHERE status = 'OK'");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeOlapService.java');
  const sec001 = findings.filter(x => x.ruleId === 'OLAP-SEC-001');
  assert.equal(sec001.length, 0, 'Parameterized queries and static query literals should not trigger OLAP-SEC-001');
});

test('OLAP-SEC-002 flags unbounded batchSize > 100000 or Integer.MAX_VALUE', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class UnboundedScanConfig {
      public Query<ResultRow> buildScan(Druids.ScanQueryBuilder builder) {
        return builder
          .dataSource("telemetry")
          .batchSize(200000)
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'UnboundedScanConfig.java');
  const sec002 = findings.filter(x => x.ruleId === 'OLAP-SEC-002');
  assert.ok(sec002.length >= 1, 'Should flag batchSize(200000) > 100000');
  assert.equal(sec002[0].severity, 'HIGH');
  assert.equal(sec002[0].cwe, 'CWE-400');
});

test('OLAP-SEC-002 flags excessive maxRowsInMemory > 500000', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class HighMemoryScanConfig {
      public void configure(Druids.ScanQueryBuilder builder) {
        builder.maxRowsInMemory(1000000);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'HighMemoryScanConfig.java');
  const sec002 = findings.filter(x => x.ruleId === 'OLAP-SEC-002');
  assert.ok(sec002.length >= 1, 'Should flag maxRowsInMemory(1000000)');
});

test('OLAP-SEC-002 flags statement.setMaxRows(Integer.MAX_VALUE) and excessive fetchSize', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class UnboundedJdbcStatement {
      public void execute(ClickHouseStatement statement) throws Exception {
        statement.setMaxRows(Integer.MAX_VALUE);
        statement.setFetchSize(500000);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'UnboundedJdbcStatement.java');
  const sec002 = findings.filter(x => x.ruleId === 'OLAP-SEC-002');
  assert.ok(sec002.length >= 2, 'Should flag setMaxRows(Integer.MAX_VALUE) and setFetchSize(500000)');
});

test('OLAP-SEC-002 flags ScanQuery builder missing limit()', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class MissingLimitScan {
      public ScanQuery createScan() {
        return Druids.newScanQueryBuilder()
          .dataSource("massive_events")
          .intervals("2026-01-01/P1D")
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'MissingLimitScan.java');
  const sec002 = findings.filter(x => x.ruleId === 'OLAP-SEC-002');
  assert.ok(sec002.length >= 1, 'Should flag ScanQuery builder without limit()');
});

test('OLAP-SEC-002 approves bounded batchSize, maxRowsInMemory, and scan limit', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class SafeScanConfig {
      public ScanQuery createScan() {
        return Druids.newScanQueryBuilder()
          .dataSource("massive_events")
          .intervals("2026-01-01/P1D")
          .limit(1000)
          .batchSize(5000)
          .maxRowsInMemory(50000)
          .build();
      }

      public void safeStatement(ClickHouseStatement statement) throws Exception {
        statement.setMaxRows(1000);
        statement.setFetchSize(500);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeScanConfig.java');
  const sec002 = findings.filter(x => x.ruleId === 'OLAP-SEC-002');
  assert.equal(sec002.length, 0, 'Bounded batchSize, maxRowsInMemory, and statement rows should pass OLAP-SEC-002');
});

test('OLAP-SEC-003 flags NoopEscalator and druid.escalator.type=noop in code and properties', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class DruidAuthConfig {
      public void setupEscalator(Properties props) {
        props.put("druid.escalator.type", "noop");
        Escalator escalator = new NoopEscalator();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DruidAuthConfig.java');
  const sec003 = findings.filter(x => x.ruleId === 'OLAP-SEC-003');
  assert.ok(sec003.length >= 1, 'Should flag NoopEscalator and escalator.type=noop');
  assert.equal(sec003[0].severity, 'HIGH');
  assert.equal(sec003[0].cwe, 'CWE-306');
});

test('OLAP-SEC-003 flags empty authenticatorChain in properties', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class DruidAuthProperties {
      public void configure(Properties props) {
        props.put("druid.auth.authenticatorChain", "[]");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DruidAuthProperties.java');
  const sec003 = findings.filter(x => x.ruleId === 'OLAP-SEC-003');
  assert.ok(sec003.length >= 1, 'Should flag empty authenticatorChain');
});

test('OLAP-SEC-003 approves basic or kerberos escalator configuration', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class SecureDruidAuthConfig {
      public void setupEscalator(Properties props) {
        props.put("druid.escalator.type", "basic");
        props.put("druid.auth.authenticatorChain", "[\\\"basic\\\"]");
        Escalator escalator = new BasicEscalator("system", "druid-internal", "s3cr3t");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SecureDruidAuthConfig.java');
  const sec003 = findings.filter(x => x.ruleId === 'OLAP-SEC-003');
  assert.equal(sec003.length, 0, 'Basic/Kerberos escalator and authenticators should pass OLAP-SEC-003');
});

test('OLAP-SEC-004 flags plaintext ClickHouse port 8123 and 9000 in JDBC URL', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class ClickHouseJdbcConfig {
      public DataSource getDataSource() {
        ClickHouseDataSource ds = new ClickHouseDataSource("jdbc:clickhouse://analytics.corp.internal:8123/default");
        String tcpUrl = "jdbc:clickhouse://db.internal:9000/metrics";
        return ds;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'ClickHouseJdbcConfig.java');
  const sec004 = findings.filter(x => x.ruleId === 'OLAP-SEC-004');
  assert.ok(sec004.length >= 2, 'Should flag plaintext HTTP (8123) and native TCP (9000) ports');
  assert.equal(sec004[0].severity, 'HIGH');
  assert.equal(sec004[0].cwe, 'CWE-319');
});

test('OLAP-SEC-004 flags ssl=false, sslmode=none, and ClickHouseNode.of("http://...")', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class ClickHouseClientConfig {
      public void configure(Properties props) {
        String url = "jdbc:clickhouse://analytics.corp.internal:8443/default?ssl=false";
        props.put("ssl", "false");
        props.put("sslmode", "none");
        ClickHouseNode node = ClickHouseNode.of("http://clickhouse.internal:8123");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'ClickHouseClientConfig.java');
  const sec004 = findings.filter(x => x.ruleId === 'OLAP-SEC-004');
  assert.ok(sec004.length >= 3, 'Should flag ssl=false, sslmode=none, and http:// scheme');
});

test('OLAP-SEC-004 approves secure ClickHouse ports (8443/9440) with ssl=true and https://', () => {
  const auditor = new OlapSecurityAuditor();
  const javaCode = `
    public class SecureClickHouseConfig {
      public void configure(Properties props) {
        String httpsUrl = "jdbc:clickhouse://analytics.corp.internal:8443/default?ssl=true";
        String tcpSslUrl = "jdbc:clickhouse://analytics.corp.internal:9440/default?ssl=true";
        props.put("ssl", "true");
        props.put("sslmode", "strict");
        ClickHouseNode node = ClickHouseNode.of("https://clickhouse.internal:8443");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SecureClickHouseConfig.java');
  const sec004 = findings.filter(x => x.ruleId === 'OLAP-SEC-004');
  assert.equal(sec004.length, 0, 'TLS ports and ssl=true should not trigger OLAP-SEC-004');
});

test('auditConfigFile inspects .properties, .yml, and .xml configs for OLAP vulnerabilities', () => {
  const auditor = new OlapSecurityAuditor();
  const tmpDir = path.join(process.cwd(), 'temp', 'test_olap_config');
  fs.mkdirSync(tmpDir, { recursive: true });

  const propsFile = path.join(tmpDir, 'runtime.properties');
  fs.writeFileSync(propsFile, `
    druid.escalator.type=noop
    druid.auth.authenticatorChain=[]
    druid.query.scan.maxRowsInMemory=800000
    spring.datasource.url=jdbc:clickhouse://ch-server:8123/analytics
    clickhouse.ssl=false
  `, 'utf8');

  const xmlFile = path.join(tmpDir, 'clickhouse-client.xml');
  fs.writeFileSync(xmlFile, `
    <config>
      <port>8123</port>
      <secure>0</secure>
    </config>
  `, 'utf8');

  const propFindings = auditor.auditConfigFile(propsFile);
  assert.ok(propFindings.some(f => f.ruleId === 'OLAP-SEC-003'), 'Properties should flag OLAP-SEC-003');
  assert.ok(propFindings.some(f => f.ruleId === 'OLAP-SEC-002'), 'Properties should flag OLAP-SEC-002');
  assert.ok(propFindings.some(f => f.ruleId === 'OLAP-SEC-004'), 'Properties should flag OLAP-SEC-004');

  const xmlFindings = auditor.auditConfigFile(xmlFile);
  assert.ok(xmlFindings.some(f => f.ruleId === 'OLAP-SEC-004'), 'XML should flag OLAP-SEC-004 for plaintext/disabled secure');

  // Clean up temporary files
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('exportOlapReport produces valid JSON and Markdown reports', () => {
  const auditor = new OlapSecurityAuditor();
  const mockFindings = [
    {
      ruleId: 'OLAP-SEC-001',
      cwe: 'CWE-89',
      name: OLAP_SECURITY_RULES.RAW_INGESTION_SQL_CONCATENATION.name,
      severity: 'CRITICAL',
      filename: 'DruidQuery.java',
      line: 15,
      col: 1,
      snippet: 'druidClient.query("SELECT * FROM m WHERE id = " + id);',
      message: 'Dynamic SQL query concatenation',
      remediation: 'Use parameterized queries'
    },
    {
      ruleId: 'OLAP-SEC-004',
      cwe: 'CWE-319',
      name: OLAP_SECURITY_RULES.MISSING_CLICKHOUSE_TLS.name,
      severity: 'HIGH',
      filename: 'ClickHouse.java',
      line: 22,
      col: 1,
      snippet: 'jdbc:clickhouse://localhost:8123/db',
      message: 'Plaintext ClickHouse port',
      remediation: 'Use port 8443 with ssl=true'
    }
  ];

  const tmpDir = path.join(process.cwd(), 'temp', 'test_olap_report');
  fs.mkdirSync(tmpDir, { recursive: true });

  const jsonPath = path.join(tmpDir, 'olap_report.json');
  const mdPath = path.join(tmpDir, 'olap_report.md');

  const jsonContent = auditor.exportOlapReport(mockFindings, jsonPath, 'json');
  assert.ok(fs.existsSync(jsonPath), 'JSON report file should be written');
  const parsed = JSON.parse(jsonContent);
  assert.equal(parsed.subsystem, 'olap-security-auditor');
  assert.equal(parsed.critical, 1);
  assert.equal(parsed.high, 1);
  assert.equal(parsed.totalFindings, 2);

  const mdContent = auditor.exportOlapReport(mockFindings, mdPath, 'markdown');
  assert.ok(fs.existsSync(mdPath), 'Markdown report file should be written');
  assert.ok(mdContent.includes('# Apache Druid & ClickHouse OLAP Security Audit Report'));
  assert.ok(mdContent.includes('OLAP-SEC-001'));
  assert.ok(mdContent.includes('OLAP-SEC-004'));

  // Clean up
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('auditProject audits directory containing multiple files recursively', () => {
  const auditor = new OlapSecurityAuditor();
  const tmpProjectDir = path.join(process.cwd(), 'temp', 'test_olap_project');
  fs.mkdirSync(path.join(tmpProjectDir, 'src'), { recursive: true });

  fs.writeFileSync(path.join(tmpProjectDir, 'src', 'App.java'), `
    public class App {
      public void run(ClickHouseStatement stmt, String input) throws Exception {
        stmt.executeQuery("SELECT * FROM events WHERE id = " + input);
      }
    }
  `, 'utf8');

  fs.writeFileSync(path.join(tmpProjectDir, 'runtime.properties'), `
    druid.escalator.type=noop
  `, 'utf8');

  const findings = auditor.auditProject(tmpProjectDir);
  assert.ok(findings.length >= 2, 'Should detect findings across java files and config files in project');
  assert.ok(findings.some(f => f.ruleId === 'OLAP-SEC-001'), 'Project scan should find OLAP-SEC-001');
  assert.ok(findings.some(f => f.ruleId === 'OLAP-SEC-003'), 'Project scan should find OLAP-SEC-003');

  fs.rmSync(tmpProjectDir, { recursive: true, force: true });
});

test('helper functions behave correctly', () => {
  const stripped = stripCommentsPreserveLines('// single comment\nint x = 1; /* block */ int y = 2;');
  assert.ok(!stripped.includes('// single comment'));
  assert.ok(!stripped.includes('/* block */'));
  assert.ok(stripped.includes('int x = 1;'));

  const litNode = { type: 'Literal', literalType: 'string', value: 'hello' };
  assert.equal(extractStringLiteral(litNode), 'hello');

  const numNode = { type: 'Literal', literalType: 'number', value: 12345 };
  assert.equal(extractNumericLiteral(numNode), 12345);

  const binNode = {
    type: 'BinaryExpression',
    operator: '+',
    left: { type: 'Literal', literalType: 'string', value: 'SELECT ' },
    right: { type: 'Identifier', name: 'user' }
  };
  assert.equal(isDynamicSqlExpression(binNode), true);
});
