import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { KafkaStreamAuditor, KAFKA_SECURITY_RULES } from '../src/kafka/kafka_stream_auditor.mjs';

test('KAFKA-SEC-001 flags specific.avro.reader=false and GenericDatumReader without schema', () => {
  const auditor = new KafkaStreamAuditor();
  const javaCode = `
    public class KafkaConsumerConfig {
      public Properties createProperties() {
        Properties props = new Properties();
        props.put("bootstrap.servers", "localhost:9092");
        props.put("specific.avro.reader", "false");
        props.put("auto.register.schemas", "true");
        return props;
      }

      public Object readDatum(byte[] data) {
        GenericDatumReader reader = new GenericDatumReader();
        return reader;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'KafkaConsumerConfig.java');
  const f1 = findings.filter(x => x.ruleId === 'KAFKA-SEC-001');
  assert.ok(f1.length >= 2, 'Should flag specific.avro.reader=false and GenericDatumReader');
  assert.equal(f1[0].severity, 'CRITICAL');
  assert.equal(f1[0].cwe, 'CWE-502');
});

test('KAFKA-SEC-001 approves specific.avro.reader=true and hardened SpecificDatumReader', () => {
  const auditor = new KafkaStreamAuditor();
  const javaCode = `
    public class SafeKafkaConsumerConfig {
      public Properties createProperties() {
        Properties props = new Properties();
        props.put("bootstrap.servers", "broker.prod:9092");
        props.put(KafkaAvroDeserializerConfig.SPECIFIC_AVRO_READER_CONFIG, true);
        props.put("auto.register.schemas", false);
        return props;
      }

      public Object readDatum(byte[] data) {
        SpecificDatumReader<CustomerRecord> reader = new SpecificDatumReader<>(CustomerRecord.class);
        return reader;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeKafkaConsumerConfig.java');
  const f = findings.filter(x => x.ruleId === 'KAFKA-SEC-001');
  assert.equal(f.length, 0, 'Hardened Avro reader should not trigger KAFKA-SEC-001');
});

test('KAFKA-SEC-002 flags PLAINTEXT security protocol and plaintext Schema Registry http URL', () => {
  const auditor = new KafkaStreamAuditor();
  const javaCode = `
    public class InsecureKafkaCluster {
      public Properties buildProps() {
        Properties props = new Properties();
        props.put("security.protocol", "PLAINTEXT");
        props.put("schema.registry.url", "http://registry.internal:8081");
        props.put("ssl.endpoint.identification.algorithm", "");
        return props;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'InsecureKafkaCluster.java');
  const f2 = findings.filter(x => x.ruleId === 'KAFKA-SEC-002');
  assert.ok(f2.length >= 2, 'Should flag PLAINTEXT, http:// registry, and empty endpoint algorithm');
  assert.equal(f2[0].severity, 'HIGH');
  assert.equal(f2[0].cwe, 'CWE-306');
});

test('KAFKA-SEC-002 approves SASL_SSL with HTTPS Schema Registry and endpoint verification', () => {
  const auditor = new KafkaStreamAuditor();
  const javaCode = `
    public class SecureKafkaCluster {
      public Properties buildProps() {
        Properties props = new Properties();
        props.put("security.protocol", "SASL_SSL");
        props.put("sasl.mechanism", "SCRAM-SHA-512");
        props.put("schema.registry.url", "https://registry.prod.domain:8081");
        props.put("ssl.endpoint.identification.algorithm", "https");
        return props;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SecureKafkaCluster.java');
  const f2 = findings.filter(x => x.ruleId === 'KAFKA-SEC-002');
  assert.equal(f2.length, 0, 'Encrypted and authenticated config should pass');
});

test('KAFKA-SEC-003 flags sensitive state store materialized with unencrypted changelog', () => {
  const auditor = new KafkaStreamAuditor();
  const javaCode = `
    public class UserTokenStreamTopology {
      public void buildTopology(StreamsBuilder builder) {
        KStream<String, String> tokenStream = builder.stream("user-events");
        tokenStream.groupByKey()
          .aggregate(
            () -> "",
            (k, v, agg) -> agg + v,
            Materialized.as("user-credential-token-store")
          );
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'UserTokenStreamTopology.java');
  const f3 = findings.find(x => x.ruleId === 'KAFKA-SEC-003');
  assert.ok(f3, 'Should flag sensitive state store with plaintext changelog topic');
  assert.equal(f3.severity, 'HIGH');
  assert.equal(f3.cwe, 'CWE-312');
});

test('KAFKA-SEC-003 approves non-sensitive state store or store with withLoggingDisabled()', () => {
  const auditor = new KafkaStreamAuditor();
  const javaCode = `
    public class SafeTopology {
      public void buildTopology(StreamsBuilder builder) {
        KStream<String, Long> countStream = builder.stream("page-views");
        countStream.groupByKey()
          .count(Materialized.as("page-view-counts"));

        Materialized.as("secret-temp-store").withLoggingDisabled();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeTopology.java');
  const f3 = findings.filter(x => x.ruleId === 'KAFKA-SEC-003');
  assert.equal(f3.length, 0, 'Non-sensitive store or logging disabled should pass');
});

test('KAFKA-SEC-004 flags TimeWindows.ofSizeWithNoGrace and unbounded window retention', () => {
  const auditor = new KafkaStreamAuditor();
  const javaCode = `
    public class UnboundedWindowAggregation {
      public void aggregate(KStream<String, Order> stream) {
        stream.groupByKey()
          .windowedBy(TimeWindows.ofSizeWithNoGrace(Duration.ofDays(400)))
          .count();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'UnboundedWindowAggregation.java');
  const f4 = findings.find(x => x.ruleId === 'KAFKA-SEC-004');
  assert.ok(f4, 'Should flag ofSizeWithNoGrace and excessive window retention');
  assert.equal(f4.severity, 'HIGH');
  assert.equal(f4.cwe, 'CWE-400');
});

test('KAFKA-SEC-004 approves bounded TimeWindows.ofSizeAndGrace() with short retention', () => {
  const auditor = new KafkaStreamAuditor();
  const javaCode = `
    public class BoundedWindowAggregation {
      public void aggregate(KStream<String, Order> stream) {
        stream.groupByKey()
          .windowedBy(TimeWindows.ofSizeAndGrace(Duration.ofMinutes(5), Duration.ofSeconds(30)))
          .count();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'BoundedWindowAggregation.java');
  const f4 = findings.filter(x => x.ruleId === 'KAFKA-SEC-004');
  assert.equal(f4.length, 0, 'Bounded grace window should not trigger KAFKA-SEC-004');
});

test('auditConfigFile detects Kafka properties vulnerabilities and exportKafkaReport works', () => {
  const auditor = new KafkaStreamAuditor();
  const tmpConfig = path.join(process.cwd(), 'temp', 'test_kafka.properties');
  fs.mkdirSync(path.dirname(tmpConfig), { recursive: true });
  fs.writeFileSync(tmpConfig, `
    spring.kafka.bootstrap-servers=localhost:9092
    spring.kafka.security.protocol=PLAINTEXT
    schema.registry.url=http://schema-registry:8081
    specific.avro.reader=false
    statestore.cache.max.bytes=20000000000
  `, 'utf8');

  try {
    const findings = auditor.auditConfigFile(tmpConfig);
    assert.ok(findings.some(f => f.ruleId === 'KAFKA-SEC-001'), 'Config specific.avro.reader=false flagged');
    assert.ok(findings.some(f => f.ruleId === 'KAFKA-SEC-002'), 'Config PLAINTEXT flagged');
    assert.ok(findings.some(f => f.ruleId === 'KAFKA-SEC-004'), 'Config unbounded cache bytes flagged');

    const jsonReport = auditor.exportKafkaReport(findings);
    const parsed = JSON.parse(jsonReport);
    assert.equal(parsed.subsystem, 'kafka-stream-auditor');
    assert.ok(parsed.totalFindings >= 3);

    const mdReport = auditor.exportKafkaReport(findings, null, 'markdown');
    assert.ok(mdReport.includes('# Apache Kafka Streams & Schema Registry Security Audit Report'));
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('auditSource handles Kotlin Kafka topology source code', () => {
  const auditor = new KafkaStreamAuditor();
  const ktCode = `
    class KotlinKafkaService {
      fun configure(): Properties {
        val props = Properties()
        props["specific.avro.reader"] = "false"
        props["security.protocol"] = "PLAINTEXT"
        return props
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'KotlinKafkaService.kt');
  assert.ok(findings.some(f => f.ruleId === 'KAFKA-SEC-001'));
  assert.ok(findings.some(f => f.ruleId === 'KAFKA-SEC-002'));
});
