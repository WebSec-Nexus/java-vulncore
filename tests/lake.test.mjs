import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { LakeTableAuditor, LAKE_SECURITY_RULES } from '../src/lake/lake_table_auditor.mjs';

test('LAKE-SEC-001 flags hardcoded AWS credentials in Iceberg catalog properties', () => {
  const auditor = new LakeTableAuditor();
  const javaCode = `
    public class IcebergCatalogConfig {
      public Map<String, String> getCatalogProperties() {
        Map<String, String> properties = new HashMap<>();
        properties.put("s3.access-key-id", "AKIAIOSFODNN7EXAMPLE");
        properties.put("s3.secret-access-key", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
        return properties;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'IcebergCatalogConfig.java');
  const f = findings.filter(x => x.ruleId === 'LAKE-SEC-001');
  assert.ok(f.length >= 1, 'Should flag hardcoded AWS credentials');
  assert.equal(f[0].severity, 'CRITICAL');
  assert.equal(f[0].cwe, 'CWE-798');
});

test('LAKE-SEC-001 approves dynamic credential resolution via environment variables or IAM roles', () => {
  const auditor = new LakeTableAuditor();
  const javaCode = `
    public class SafeCatalogConfig {
      public Map<String, String> getCatalogProperties() {
        Map<String, String> properties = new HashMap<>();
        properties.put("s3.access-key-id", System.getenv("AWS_ACCESS_KEY_ID"));
        properties.put("client.credentials-provider", "software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider");
        return properties;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeCatalogConfig.java');
  const f = findings.filter(x => x.ruleId === 'LAKE-SEC-001');
  assert.equal(f.length, 0, 'Dynamic credentials should not trigger LAKE-SEC-001');
});

test('LAKE-SEC-002 flags unvalidated table location path traversal', () => {
  const auditor = new LakeTableAuditor();
  const javaCode = `
    public class TableManager {
      public void overrideLocation(TableMetadata.Builder builder, String userInput) {
        builder.setLocation("../../../etc/passwd");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'TableManager.java');
  const f = findings.find(x => x.ruleId === 'LAKE-SEC-002');
  assert.ok(f, 'Should flag path traversal in table location');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-22');
});

test('LAKE-SEC-003 flags plaintext http:// REST catalog URI and disabled SSL verification', () => {
  const auditor = new LakeTableAuditor();
  const javaCode = `
    public class RestCatalogInit {
      public RESTCatalog createCatalog() {
        RESTCatalog catalog = new RESTCatalog();
        Map<String, String> props = new HashMap<>();
        props.put("uri", "http://rest-catalog.internal:8181");
        props.put("rest.client.ssl.insecure", "true");
        catalog.initialize("demo", props);
        return catalog;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'RestCatalogInit.java');
  const f = findings.filter(x => x.ruleId === 'LAKE-SEC-003');
  assert.ok(f.length >= 1, 'Should flag plaintext http REST catalog and insecure SSL');
  assert.equal(f[0].severity, 'HIGH');
  assert.equal(f[0].cwe, 'CWE-306');
});

test('LAKE-SEC-004 flags asOfTime without projection or partition filter', () => {
  const auditor = new LakeTableAuditor();
  const javaCode = `
    public class TimeTravelScanner {
      public void scanHistory(Table table, long timestamp) {
        table.newScan()
          .asOfTime(timestamp)
          .planFiles();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'TimeTravelScanner.java');
  const f = findings.find(x => x.ruleId === 'LAKE-SEC-004');
  assert.ok(f, 'Should flag unconstrained asOfTime scan');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-400');
});

test('LAKE-SEC-004 approves asOfTime with explicit partition filter', () => {
  const auditor = new LakeTableAuditor();
  const javaCode = `
    public class SafeTimeTravelScanner {
      public void scanHistory(Table table, long timestamp) {
        table.newScan()
          .filter(Expressions.equal("dt", "2026-11-11"))
          .select("id", "status")
          .asOfTime(timestamp)
          .planFiles();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeTimeTravelScanner.java');
  const f = findings.filter(x => x.ruleId === 'LAKE-SEC-004');
  assert.equal(f.length, 0, 'Filtered scan should pass');
});

test('auditConfigFile detects cloud secrets in application.properties and exportLakeReport works', () => {
  const auditor = new LakeTableAuditor();
  const tmpConfig = path.join(process.cwd(), 'temp', 'test_lake.properties');
  fs.mkdirSync(path.dirname(tmpConfig), { recursive: true });
  fs.writeFileSync(tmpConfig, `
    spark.hadoop.fs.s3a.access.key=AKIAIOSFODNN7EXAMPLE
    spark.hadoop.fs.s3a.secret.key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
    catalog-impl.uri=http://iceberg-rest:8181
  `, 'utf8');

  try {
    const findings = auditor.auditConfigFile(tmpConfig);
    assert.ok(findings.some(f => f.ruleId === 'LAKE-SEC-001'), 'S3A secret in config flagged');
    assert.ok(findings.some(f => f.ruleId === 'LAKE-SEC-003'), 'Plaintext REST catalog URI flagged');

    const jsonReport = auditor.exportLakeReport(findings);
    const parsed = JSON.parse(jsonReport);
    assert.equal(parsed.subsystem, 'lake-table-auditor');
    assert.ok(parsed.totalFindings >= 2);

    const mdReport = auditor.exportLakeReport(findings, null, 'markdown');
    assert.ok(mdReport.includes('# Apache Iceberg & Delta Lake Security Audit Report'));
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('auditSource handles Kotlin Iceberg catalog configuration code', () => {
  const auditor = new LakeTableAuditor();
  const ktCode = `
    class KotlinLakeCatalog {
      fun configureCatalog(): Map<String, String> {
        val props = mutableMapOf<String, String>()
        props["s3.access-key-id"] = "AKIAIOSFODNN7EXAMPLE"
        props["s3.secret-access-key"] = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        return props
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'KotlinLakeCatalog.kt');
  assert.ok(findings.some(f => f.ruleId === 'LAKE-SEC-001'));
});
