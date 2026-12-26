import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { StreamSecurityAuditor, STREAM_SECURITY_RULES } from '../src/stream/stream_security_auditor.mjs';

test('STREAM-SEC-001 flags enableGenericTypes on StreamExecutionEnvironment', () => {
  const auditor = new StreamSecurityAuditor();
  const javaCode = `
    public class FlinkJob {
      public static void main(String[] args) throws Exception {
        StreamExecutionEnvironment env = StreamExecutionEnvironment.getExecutionEnvironment();
        env.getConfig().enableGenericTypes();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'FlinkJob.java');
  const f = findings.find(x => x.ruleId === 'STREAM-SEC-001');
  assert.ok(f, 'Should flag enableGenericTypes()');
  assert.equal(f.severity, 'CRITICAL');
});

test('STREAM-SEC-001 flags setRegistrationRequired(false) in Flink config', () => {
  const auditor = new StreamSecurityAuditor();
  const javaCode = `
    public class InsecureConfig {
      public void configure(ExecutionConfig config) {
        config.setRegistrationRequired(false);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'InsecureConfig.java');
  const f = findings.find(x => x.ruleId === 'STREAM-SEC-001');
  assert.ok(f, 'Should flag setRegistrationRequired(false)');
});

test('STREAM-SEC-001 flags registerTypeWithKryoSerializer using JavaSerializer', () => {
  const auditor = new StreamSecurityAuditor();
  const javaCode = `
    public class CustomSerializerSetup {
      public void setup(ExecutionConfig config) {
        config.registerTypeWithKryoSerializer(OrderEvent.class, JavaSerializer.class);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'CustomSerializerSetup.java');
  const f = findings.find(x => x.ruleId === 'STREAM-SEC-001');
  assert.ok(f, 'Should flag JavaSerializer usage in custom Kryo serializer registration');
});

test('STREAM-SEC-001 approves explicit disableGenericTypes and setRegistrationRequired(true)', () => {
  const auditor = new StreamSecurityAuditor();
  const javaCode = `
    public class SafeFlinkJob {
      public static void main(String[] args) {
        StreamExecutionEnvironment env = StreamExecutionEnvironment.getExecutionEnvironment();
        env.getConfig().disableGenericTypes();
        env.getConfig().setRegistrationRequired(true);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeFlinkJob.java');
  const f = findings.filter(x => x.ruleId === 'STREAM-SEC-001');
  assert.equal(f.length, 0, 'Safe configuration should not be flagged');
});

test('STREAM-SEC-002 flags unencrypted checkpoint storage in temporary paths', () => {
  const auditor = new StreamSecurityAuditor();
  const javaCode = `
    public class CheckpointConfig {
      public void setup(StreamExecutionEnvironment env) {
        env.getCheckpointConfig().setCheckpointStorage("file:///tmp/flink-checkpoints");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'CheckpointConfig.java');
  const f = findings.find(x => x.ruleId === 'STREAM-SEC-002');
  assert.ok(f, 'Should flag unencrypted temporary checkpoint storage');
  assert.equal(f.severity, 'HIGH');
});

test('STREAM-SEC-003 flags dynamic Class.forName inside TypeSerializerSnapshot', () => {
  const auditor = new StreamSecurityAuditor();
  const javaCode = `
    public class DynamicSerializerSnapshot implements TypeSerializerSnapshot<CustomEvent> {
      public TypeSerializer<CustomEvent> restoreSerializer() {
        String typeName = getSnapshotData();
        Class<?> clazz = Class.forName(typeName);
        return (TypeSerializer<CustomEvent>) clazz.getDeclaredConstructor().newInstance();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DynamicSerializerSnapshot.java');
  const f = findings.find(x => x.ruleId === 'STREAM-SEC-003');
  assert.ok(f, 'Should flag dynamic reflection in state evolution');
});

test('STREAM-SEC-004 flags EmbeddedRocksDBStateBackend without managed memory or PredefinedOptions', () => {
  const auditor = new StreamSecurityAuditor();
  const javaCode = `
    public class UnboundedRocksDBJob {
      public void configureBackend(StreamExecutionEnvironment env) {
        EmbeddedRocksDBStateBackend backend = new EmbeddedRocksDBStateBackend();
        env.setStateBackend(backend);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'UnboundedRocksDBJob.java');
  const f = findings.find(x => x.ruleId === 'STREAM-SEC-004');
  assert.ok(f, 'Should flag unbounded RocksDB instantiation');
});

test('STREAM-SEC-004 approves EmbeddedRocksDBStateBackend when PredefinedOptions or managed memory is set', () => {
  const auditor = new StreamSecurityAuditor();
  const javaCode = `
    public class BoundedRocksDBJob {
      public void configureBackend(StreamExecutionEnvironment env) {
        EmbeddedRocksDBStateBackend backend = new EmbeddedRocksDBStateBackend();
        backend.setPredefinedOptions(PredefinedOptions.SPINNING_DISK_OPTIMIZED);
        env.setStateBackend(backend);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'BoundedRocksDBJob.java');
  const f = findings.filter(x => x.ruleId === 'STREAM-SEC-004');
  assert.equal(f.length, 0, 'Bounded RocksDB should not be flagged');
});

test('auditConfigFile detects unencrypted checkpoints and disabled managed memory in flink-conf.yaml', () => {
  const auditor = new StreamSecurityAuditor();
  const tmpFile = path.join('tmp', 'test-flink-conf.yaml');
  fs.mkdirSync('tmp', { recursive: true });
  fs.writeFileSync(tmpFile, `
state.checkpoints.dir: file:///tmp/flink-checkpoints
state.backend.rocksdb.memory.managed: false
pipeline.generic-types: true
  `, 'utf8');

  try {
    const findings = auditor.auditConfigFile(tmpFile);
    assert.ok(findings.some(f => f.ruleId === 'STREAM-SEC-001'), 'Should flag pipeline.generic-types: true');
    assert.ok(findings.some(f => f.ruleId === 'STREAM-SEC-002'), 'Should flag unencrypted checkpoints dir');
    assert.ok(findings.some(f => f.ruleId === 'STREAM-SEC-004'), 'Should flag memory.managed: false');
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('auditSource handles Kotlin streaming code correctly', () => {
  const auditor = new StreamSecurityAuditor();
  const ktCode = `
    class KotlinFlinkPipeline {
      fun configure(env: StreamExecutionEnvironment) {
        env.config.enableGenericTypes()
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'KotlinFlinkPipeline.kt');
  assert.ok(findings.some(f => f.ruleId === 'STREAM-SEC-001'));
});

test('exportStreamReport generates valid JSON and Markdown reports', () => {
  const auditor = new StreamSecurityAuditor();
  const findings = [{
    ruleId: 'STREAM-SEC-001',
    cwe: 'CWE-502',
    name: 'Unsafe Kryo Serialization',
    severity: 'CRITICAL',
    filename: 'TestPipeline.java',
    line: 12,
    col: 1,
    snippet: 'env.getConfig().enableGenericTypes()',
    message: 'Generic types enabled',
    remediation: 'Disable generic types'
  }];

  const jsonOut = path.join('tmp', 'stream-report.json');
  const mdOut = path.join('tmp', 'stream-report.md');

  try {
    auditor.exportStreamReport(findings, jsonOut, 'json');
    assert.ok(fs.existsSync(jsonOut));
    const jsonContent = JSON.parse(fs.readFileSync(jsonOut, 'utf8'));
    assert.equal(jsonContent.summary.critical, 1);

    auditor.exportStreamReport(findings, mdOut, 'markdown');
    assert.ok(fs.existsSync(mdOut));
    const mdContent = fs.readFileSync(mdOut, 'utf8');
    assert.ok(mdContent.includes('STREAM-SEC-001'));
  } finally {
    if (fs.existsSync(jsonOut)) fs.unlinkSync(jsonOut);
    if (fs.existsSync(mdOut)) fs.unlinkSync(mdOut);
  }
});

test('auditFile audits files from disk and returns empty array on nonexistent file', () => {
  const auditor = new StreamSecurityAuditor();
  assert.deepEqual(auditor.auditFile('nonexistent-stream-file.java'), []);
});
