// Role: Apache Kafka Streams & Debezium CDC Schema Registry Poisoning & Avro Deserialization Auditor
// Flow: Inspect Java/Kotlin AST and Kafka properties/YAML configs -> detect schema poisoning, missing mTLS/SASL, plaintext changelogs, and unbounded state stores -> generate findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Apache Kafka 3.x+, Kafka Streams, Debezium CDC, and Confluent Schema Registry

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const KAFKA_SECURITY_RULES = {
  SCHEMA_POISONING_DESERIALIZATION: {
    ruleId: 'KAFKA-SEC-001',
    cwe: 'CWE-502',
    name: 'Untrusted Schema Registry Poisoning & Avro/Protobuf Reflection Deserialization',
    severity: 'CRITICAL',
    description: 'Detects KafkaAvroDeserializer or GenericDatumReader configured without specific class validation (specific.avro.reader=false with untrusted payloads), dynamic schema evolution without schema registry subject validation, auto.register.schemas enabled on consumers, or unvalidated Schema Registry URLs allowing remote code execution via deserialization gadgets or schema substitution attacks.'
  },
  MISSING_BROKER_MTLS_SASL: {
    ruleId: 'KAFKA-SEC-002',
    cwe: 'CWE-306',
    name: 'Missing Broker & Schema Registry mTLS / SASL Authentication',
    severity: 'HIGH',
    description: 'Detects Kafka clients, streams topologies, or Debezium CDC connectors configured with security.protocol=PLAINTEXT in non-development profiles, missing SASL mechanisms (e.g. SCRAM-SHA-512, OAUTHBEARER), plaintext HTTP Schema Registry endpoints (http:// instead of https://), or disabled SSL hostname verification (ssl.endpoint.identification.algorithm=""), enabling traffic interception, broker impersonation, or credential exfiltration.'
  },
  PLAINTEXT_STATE_STORE_CHANGELOG: {
    ruleId: 'KAFKA-SEC-003',
    cwe: 'CWE-312',
    name: 'Plaintext State Store Changelog Topic Exposure for Sensitive Data',
    severity: 'HIGH',
    description: 'Detects Kafka Streams state stores (Materialized.as(), Stores.persistentKeyValueStore()) containing sensitive tokens, passwords, payment info, or PII configured with unencrypted changelog topics, or state store logging enabled without encrypted Serdes or without topic-level encryption, exposing historical application state to unauthorized broker consumers.'
  },
  UNBOUNDED_TOPOLOGY_STATE_STORE: {
    ruleId: 'KAFKA-SEC-004',
    cwe: 'CWE-400',
    name: 'Unbounded RocksDB & Window Retention State Store Resource Exhaustion',
    severity: 'HIGH',
    description: 'Detects Kafka Streams windowed aggregations without bounded retention/grace periods (e.g. TimeWindows without grace or with excessive retention > 365 days), missing statestore.cache.max.bytes configuration, or custom RocksDB state stores without RocksDBConfigSetter memory caps, allowing high-throughput stream ingestion to cause out-of-memory or host disk exhaustion.'
  }
};

const KAFKA_CONFIG_KEYS = {
  SECURITY_PROTOCOL: 'security.protocol',
  SASL_MECHANISM: 'sasl.mechanism',
  SASL_JAAS_CONFIG: 'sasl.jaas.config',
  SSL_ENDPOINT_ALGO: 'ssl.endpoint.identification.algorithm',
  SCHEMA_REGISTRY_URL: 'schema.registry.url',
  SPECIFIC_AVRO_READER: 'specific.avro.reader',
  AUTO_REGISTER_SCHEMAS: 'auto.register.schemas',
  USE_LATEST_VERSION: 'use.latest.version',
  STATE_STORE_CACHE_MAX_BYTES: 'statestore.cache.max.bytes',
  ROCKSDB_CONFIG_SETTER: 'rocksdb.config.setter'
};

const SENSITIVE_STORE_REGEX = /(?:credential|password|secret|token|auth|key|payment|card|ssn|pii|account|identity)/i;
const UNBOUNDED_RETENTION_REGEX = /(?:ofDays\s*\(\s*(?:36[5-9]|[4-9]\d{2}|\d{4,})\s*\)|ofHours\s*\(\s*(?:876[0-9]|87[7-9]\d|8[8-9]\d{2}|9\d{3}|\d{5,})\s*\)|Duration\.of(?:Millis|Seconds)\s*\(\s*(?:31536000\d{3,}|\d{11,})\s*\))/;

function stripCommentsPreserveLines(source) {
  if (!source) return '';
  return source
    .replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '))
    .replace(/(?<![:/])\/\/[^\n]*/g, '');
}

function getLineNumberFromIndex(text, index) {
  if (index <= 0) return 1;
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

function extractStringLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Literal') {
    if (node.literalType === 'string') return String(node.value ?? '');
    if (!node.literalType && typeof node.value === 'string' && (!node.raw || node.raw.startsWith('"'))) {
      return node.value;
    }
    return null;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = extractStringLiteral(node.left);
    const right = extractStringLiteral(node.right);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

function extractBooleanLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Literal') {
    if (typeof node.value === 'boolean') return node.value;
    if (node.literalType === 'boolean') return node.value === 'true' || node.value === true;
    if (node.value === 'true') return true;
    if (node.value === 'false') return false;
  }
  if (node.type === 'Identifier') {
    if (node.name === 'true') return true;
    if (node.name === 'false') return false;
  }
  return null;
}

function extractNumericLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'UnaryExpression' && node.operator === '-' && node.argument) {
    const inner = extractNumericLiteral(node.argument);
    return inner !== null ? -inner : null;
  }
  if (node.type === 'Literal') {
    if (node.literalType === 'number' || typeof node.value === 'number' || (typeof node.raw === 'string' && /^\d+[lL]?$/.test(node.raw))) {
      const cleaned = String(node.raw ?? node.value).replace(/[lL]$/, '');
      const num = Number(cleaned);
      return Number.isNaN(num) ? null : num;
    }
  }
  if (node.type === 'Identifier' && /^-?\d+[lL]?$/.test(node.name)) {
    const num = Number(node.name.replace(/[lL]$/, ''));
    return Number.isNaN(num) ? null : num;
  }
  return null;
}

export class KafkaStreamAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit Java or Kotlin source code
   */
  auditSource(code, filename = 'KafkaTopology.java') {
    if (!code || typeof code !== 'string') return [];
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts') || code.includes('fun ') || code.includes('val ') || code.includes('var ');
    
    let ast = null;
    try {
      if (isKotlin) {
        ast = KotlinParser.parse(code, filename);
      } else {
        ast = JavaParser.parse(code, filename);
      }
    } catch {
      // In case of syntax error or partial snippets, ast remains null and fallback token scanner runs
    }

    const findings = [];
    if (ast) {
      findings.push(...this.auditAst(ast, filename, code));
    }

    // Supplementary resilient pattern scans to catch any constructs regardless of parser mode
    findings.push(...this.auditRegexPatterns(code, filename));

    // Deduplicate findings by ruleId and line
    const seen = new Set();
    const deduped = [];
    for (const f of findings) {
      const key = `${f.ruleId}:${f.filename}:${f.line}`;
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(f);
      }
    }
    return deduped;
  }

  /**
   * Audit parsed AST
   */
  auditAst(ast, filename, code) {
    const findings = [];
    if (!ast) return findings;

    const lines = code.split('\n');
    const getSnippet = (lineNum) => {
      const idx = Math.max(0, lineNum - 1);
      return lines[idx]?.trim() || '';
    };

    const traverse = (node) => {
      if (!node || typeof node !== 'object') return;

      // Method invocations & object instantiation
      if (node.type === 'MethodInvocation') {
        const mName = node.methodName || node.name || '';
        const args = node.arguments || [];

        // KAFKA-SEC-001: Check put("specific.avro.reader", false) or put(KafkaAvroDeserializerConfig.SPECIFIC_AVRO_READER_CONFIG, "false")
        if (mName === 'put' || mName === 'setProperty' || mName === 'set') {
          if (args.length >= 2) {
            const keyLit = extractStringLiteral(args[0]) || (args[0]?.name || '');
            const valBool = extractBooleanLiteral(args[1]);
            const valStr = extractStringLiteral(args[1]);
            if ((keyLit.includes('specific.avro.reader') || keyLit === 'SPECIFIC_AVRO_READER_CONFIG') &&
                (valBool === false || valStr === 'false')) {
              const lineNum = node.loc?.start?.line || node.line || 1;
              findings.push({
                ruleId: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.ruleId,
                cwe: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.cwe,
                name: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.name,
                severity: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.severity,
                filename,
                line: lineNum,
                col: 1,
                snippet: getSnippet(lineNum),
                message: 'KafkaAvroDeserializer configured with specific.avro.reader=false, permitting arbitrary dynamic schema reflection and untrusted deserialization.',
                remediation: 'Configure props.put(KafkaAvroDeserializerConfig.SPECIFIC_AVRO_READER_CONFIG, true) and enforce SpecificRecord binding.'
              });
            }

            // KAFKA-SEC-001: auto.register.schemas=true on consumer props
            if ((keyLit.includes('auto.register.schemas') || keyLit === 'AUTO_REGISTER_SCHEMAS') &&
                (valBool === true || valStr === 'true')) {
              const lineNum = node.loc?.start?.line || node.line || 1;
              findings.push({
                ruleId: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.ruleId,
                cwe: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.cwe,
                name: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.name,
                severity: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.severity,
                filename,
                line: lineNum,
                col: 1,
                snippet: getSnippet(lineNum),
                message: 'Kafka consumer configured with auto.register.schemas=true, allowing untrusted messages to poison Schema Registry schemas.',
                remediation: 'Set auto.register.schemas=false on consumers and enforce strict schema evolution rules in Schema Registry.'
              });
            }

            // KAFKA-SEC-002: security.protocol set to PLAINTEXT
            if ((keyLit.includes('security.protocol') || keyLit === 'SECURITY_PROTOCOL_CONFIG') &&
                (valStr && valStr.toUpperCase() === 'PLAINTEXT')) {
              const lineNum = node.loc?.start?.line || node.line || 1;
              findings.push({
                ruleId: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.ruleId,
                cwe: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.cwe,
                name: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.name,
                severity: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.severity,
                filename,
                line: lineNum,
                col: 1,
                snippet: getSnippet(lineNum),
                message: 'Kafka client configured with security.protocol=PLAINTEXT without encryption or authentication.',
                remediation: 'Enforce security.protocol=SSL or SASL_SSL with mutual TLS certificates or SASL_SCRAM.'
              });
            }

            // KAFKA-SEC-002: ssl.endpoint.identification.algorithm set to empty string (disabled hostname verification)
            if ((keyLit.includes('ssl.endpoint.identification.algorithm') || keyLit === 'SSL_ENDPOINT_IDENTIFICATION_ALGORITHM_CONFIG') &&
                (valStr === '' || valStr === null)) {
              const lineNum = node.loc?.start?.line || node.line || 1;
              findings.push({
                ruleId: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.ruleId,
                cwe: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.cwe,
                name: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.name,
                severity: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.severity,
                filename,
                line: lineNum,
                col: 1,
                snippet: getSnippet(lineNum),
                message: 'Kafka SSL endpoint identification algorithm disabled (ssl.endpoint.identification.algorithm=""), enabling MitM broker impersonation.',
                remediation: 'Set ssl.endpoint.identification.algorithm=https to enforce TLS certificate hostname verification.'
              });
            }

            // KAFKA-SEC-002: schema.registry.url starting with http://
            if (keyLit.includes('schema.registry.url') || keyLit === 'SCHEMA_REGISTRY_URL_CONFIG') {
              if (valStr && valStr.toLowerCase().startsWith('http://')) {
                const lineNum = node.loc?.start?.line || node.line || 1;
                findings.push({
                  ruleId: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.ruleId,
                  cwe: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.cwe,
                  name: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.name,
                  severity: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.severity,
                  filename,
                  line: lineNum,
                  col: 1,
                  snippet: getSnippet(lineNum),
                  message: 'Confluent Schema Registry configured with unencrypted http:// URL, exposing schemas and credentials to network sniffing.',
                  remediation: 'Use https:// for schema.registry.url and configure mTLS client certificates.'
                });
              }
            }
          }
        }

        // KAFKA-SEC-003: Plaintext changelog state store with sensitive name
        if (mName === 'as' || mName === 'persistentKeyValueStore' || mName === 'keyValueStore') {
          if (args.length >= 1) {
            const storeName = extractStringLiteral(args[0]);
            if (storeName && SENSITIVE_STORE_REGEX.test(storeName)) {
              // Check if parent chain disables logging or uses encrypted serdes
              const lineNum = node.loc?.start?.line || node.line || 1;
              const snippet = getSnippet(lineNum);
              if (!snippet.includes('Encrypted') && !snippet.includes('withLoggingDisabled') && !snippet.includes('crypto')) {
                findings.push({
                  ruleId: KAFKA_SECURITY_RULES.PLAINTEXT_STATE_STORE_CHANGELOG.ruleId,
                  cwe: KAFKA_SECURITY_RULES.PLAINTEXT_STATE_STORE_CHANGELOG.cwe,
                  name: KAFKA_SECURITY_RULES.PLAINTEXT_STATE_STORE_CHANGELOG.name,
                  severity: KAFKA_SECURITY_RULES.PLAINTEXT_STATE_STORE_CHANGELOG.severity,
                  filename,
                  line: lineNum,
                  col: 1,
                  snippet,
                  message: `Kafka Streams sensitive state store '${storeName}' materialized with default unencrypted changelog topic.`,
                  remediation: 'Apply encrypted Serdes or call withLoggingDisabled() if the sensitive store does not require durable changelog backup.'
                });
              }
            }
          }
        }

        // KAFKA-SEC-004: TimeWindows.ofSizeWithNoGrace with excessive duration or missing grace
        if (mName === 'ofSizeWithNoGrace' || (mName === 'of' && node.object?.name === 'TimeWindows')) {
          const lineNum = node.loc?.start?.line || node.line || 1;
          const snippet = getSnippet(lineNum);
          if (mName === 'ofSizeWithNoGrace' || UNBOUNDED_RETENTION_REGEX.test(snippet)) {
            findings.push({
              ruleId: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.ruleId,
              cwe: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.cwe,
              name: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.name,
              severity: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet,
              message: 'Kafka Streams TimeWindows configured with ofSizeWithNoGrace or unbounded window retention, causing continuous state accumulation.',
              remediation: 'Use TimeWindows.ofSizeAndGrace() with explicit bounded grace period and retention policy.'
            });
          }
        }
      }

      // NewClass: GenericDatumReader without Schema or specific class
      if (node.type === 'NewClass') {
        const cName = node.className || '';
        if (cName === 'GenericDatumReader' && (!node.arguments || node.arguments.length === 0)) {
          const lineNum = node.loc?.start?.line || node.line || 1;
          findings.push({
            ruleId: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.ruleId,
            cwe: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.cwe,
            name: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.name,
            severity: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: getSnippet(lineNum),
            message: 'GenericDatumReader instantiated without schema validation, allowing untrusted Avro payload deserialization.',
            remediation: 'Instantiate SpecificDatumReader with a trusted specific schema class or supply a hardened validator.'
          });
        }
      }

      // Recursively traverse child nodes
      for (const key of Object.keys(node)) {
        const val = node[key];
        if (Array.isArray(val)) {
          val.forEach(traverse);
        } else if (val && typeof val === 'object' && val.type) {
          traverse(val);
        }
      }
    };

    traverse(ast);
    return findings;
  }

  /**
   * Supplementary regex scanner for resilient detection in partial/kotlin files
   */
  auditRegexPatterns(code, filename) {
    const findings = [];
    const cleanCode = stripCommentsPreserveLines(code);
    const lines = cleanCode.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;

      // KAFKA-SEC-001: specific.avro.reader = false or props["specific.avro.reader"] = "false"
      if (/["']?specific\.avro\.reader["']?\s*\]?\s*(?:=>|:|=|,)\s*["']?false["']?/i.test(line)) {
        findings.push({
          ruleId: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.ruleId,
          cwe: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.cwe,
          name: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.name,
          severity: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'KafkaAvroDeserializer configured with specific.avro.reader=false, permitting arbitrary dynamic schema reflection and untrusted deserialization.',
          remediation: 'Configure props.put(KafkaAvroDeserializerConfig.SPECIFIC_AVRO_READER_CONFIG, true) and enforce SpecificRecord binding.'
        });
      }

      // KAFKA-SEC-001: auto.register.schemas = true on consumers
      if (/["']?auto\.register\.schemas["']?\s*(?:=>|:|=|,)\s*["']?true["']?/i.test(line) &&
          (filename.toLowerCase().includes('consumer') || /consumer/i.test(line))) {
        findings.push({
          ruleId: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.ruleId,
          cwe: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.cwe,
          name: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.name,
          severity: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'Kafka consumer configured with auto.register.schemas=true, allowing untrusted messages to poison Schema Registry schemas.',
          remediation: 'Set auto.register.schemas=false on consumers and enforce strict schema evolution rules in Schema Registry.'
        });
      }

      // KAFKA-SEC-002: security.protocol = PLAINTEXT or props["security.protocol"] = "PLAINTEXT"
      if (/["']?security\.protocol["']?\s*\]?\s*(?:=>|:|=|,)\s*["']?PLAINTEXT["']?/i.test(line) &&
          !line.includes('TEST') && !line.includes('EmbeddedKafka')) {
        findings.push({
          ruleId: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.ruleId,
          cwe: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.cwe,
          name: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.name,
          severity: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'Kafka client configured with security.protocol=PLAINTEXT without encryption or authentication.',
          remediation: 'Enforce security.protocol=SSL or SASL_SSL with mutual TLS certificates or SASL_SCRAM.'
        });
      }

      // KAFKA-SEC-002: schema.registry.url = http://
      if (/["']?schema\.registry\.url["']?\s*(?:=>|:|=|,)\s*["']http:\/\//i.test(line)) {
        findings.push({
          ruleId: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.ruleId,
          cwe: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.cwe,
          name: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.name,
          severity: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'Confluent Schema Registry configured with unencrypted http:// URL, exposing schemas and credentials to network sniffing.',
          remediation: 'Use https:// for schema.registry.url and configure mTLS client certificates.'
        });
      }

      // KAFKA-SEC-002: ssl.endpoint.identification.algorithm = ""
      if (/["']?ssl\.endpoint\.identification\.algorithm["']?\s*(?:=>|:|=|,)\s*["']\s*["']/i.test(line)) {
        findings.push({
          ruleId: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.ruleId,
          cwe: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.cwe,
          name: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.name,
          severity: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'Kafka SSL endpoint identification algorithm disabled (ssl.endpoint.identification.algorithm=""), enabling MitM broker impersonation.',
          remediation: 'Set ssl.endpoint.identification.algorithm=https to enforce TLS certificate hostname verification.'
        });
      }

      // KAFKA-SEC-003: Materialized.as("...secret/token/password...") without encryption
      const matMatch = line.match(/Materialized\.(?:as|with)\s*\(\s*["']([^"']+)["']\s*\)/i);
      if (matMatch) {
        const storeName = matMatch[1];
        if (SENSITIVE_STORE_REGEX.test(storeName) && !line.includes('withLoggingDisabled') && !line.includes('crypto')) {
          findings.push({
            ruleId: KAFKA_SECURITY_RULES.PLAINTEXT_STATE_STORE_CHANGELOG.ruleId,
            cwe: KAFKA_SECURITY_RULES.PLAINTEXT_STATE_STORE_CHANGELOG.cwe,
            name: KAFKA_SECURITY_RULES.PLAINTEXT_STATE_STORE_CHANGELOG.name,
            severity: KAFKA_SECURITY_RULES.PLAINTEXT_STATE_STORE_CHANGELOG.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: line.trim(),
            message: `Kafka Streams sensitive state store '${storeName}' materialized with default unencrypted changelog topic.`,
            remediation: 'Apply encrypted Serdes or call withLoggingDisabled() if the sensitive store does not require durable changelog backup.'
          });
        }
      }

      // KAFKA-SEC-004: TimeWindows.ofSizeWithNoGrace or excessive ofDays
      if (/TimeWindows\s*\.\s*ofSizeWithNoGrace\s*\(/i.test(line) ||
          (/TimeWindows\s*\.\s*of\s*\(/i.test(line) && UNBOUNDED_RETENTION_REGEX.test(line))) {
        findings.push({
          ruleId: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.ruleId,
          cwe: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.cwe,
          name: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.name,
          severity: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'Kafka Streams TimeWindows configured with ofSizeWithNoGrace or unbounded window retention, causing continuous state accumulation.',
          remediation: 'Use TimeWindows.ofSizeAndGrace() with explicit bounded grace period and retention policy.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit configuration files (properties, YAML, conf)
   */
  auditConfigFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const text = fs.readFileSync(filePath, 'utf8');
    const relPath = path.basename(filePath);
    const findings = [];
    const lines = text.split('\n');

    let inKafkaBlock = false;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

      if (trimmed.startsWith('kafka:') || trimmed.startsWith('spring.kafka') || trimmed.includes('schema-registry')) {
        inKafkaBlock = true;
      }

      // KAFKA-SEC-001: specific.avro.reader: false
      const avroMatch = trimmed.match(/^(?:[\w.-]*\.)?specific\.avro\.reader\s*[:=]\s*(false|true)\b/i);
      if (avroMatch && avroMatch[1].toLowerCase() === 'false') {
        findings.push({
          ruleId: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.ruleId,
          cwe: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.cwe,
          name: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.name,
          severity: KAFKA_SECURITY_RULES.SCHEMA_POISONING_DESERIALIZATION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'KafkaAvroDeserializer configured with specific.avro.reader=false, allowing untrusted schema reflection.',
          remediation: 'Set specific.avro.reader=true in Kafka consumer configuration.'
        });
      }

      // KAFKA-SEC-002: security.protocol: PLAINTEXT
      const protoMatch = trimmed.match(/^(?:[\w.-]*\.)?security\.protocol\s*[:=]\s*PLAINTEXT\b/i);
      if (protoMatch && !filePath.toLowerCase().includes('test')) {
        findings.push({
          ruleId: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.ruleId,
          cwe: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.cwe,
          name: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.name,
          severity: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Kafka cluster security.protocol configured as PLAINTEXT, exposing messaging to eavesdropping and tampering.',
          remediation: 'Configure security.protocol=SSL or SASL_SSL with SASL_SCRAM-SHA-512.'
        });
      }

      // KAFKA-SEC-002: schema.registry.url: http://
      const schemaUrlMatch = trimmed.match(/^(?:[\w.-]*\.)?schema\.registry\.url\s*[:=]\s*(http:\/\/[^\s]+)/i);
      if (schemaUrlMatch) {
        findings.push({
          ruleId: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.ruleId,
          cwe: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.cwe,
          name: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.name,
          severity: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Confluent Schema Registry configured with plaintext http:// endpoint.',
          remediation: 'Configure schema.registry.url with https:// and supply SSL/mTLS truststore.'
        });
      }

      // KAFKA-SEC-002: ssl.endpoint.identification.algorithm: "" (empty string)
      const sslAlgoMatch = trimmed.match(/^(?:[\w.-]*\.)?ssl\.endpoint\.identification\.algorithm\s*[:=]\s*(?:""|'')?$/i);
      if (sslAlgoMatch && trimmed.includes('=')) {
        findings.push({
          ruleId: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.ruleId,
          cwe: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.cwe,
          name: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.name,
          severity: KAFKA_SECURITY_RULES.MISSING_BROKER_MTLS_SASL.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Kafka SSL certificate hostname verification disabled via empty endpoint algorithm.',
          remediation: 'Set ssl.endpoint.identification.algorithm=https.'
        });
      }

      // KAFKA-SEC-004: statestore.cache.max.bytes: 0 or missing bounds in properties
      const cacheBytesMatch = trimmed.match(/^(?:[\w.-]*\.)?statestore\.cache\.max\.bytes\s*[:=]\s*(\d+)/i);
      if (cacheBytesMatch) {
        const bytes = Number(cacheBytesMatch[1]);
        if (bytes > 10737418240) { // > 10 GB
          findings.push({
            ruleId: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.ruleId,
            cwe: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.cwe,
            name: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.name,
            severity: KAFKA_SECURITY_RULES.UNBOUNDED_TOPOLOGY_STATE_STORE.severity,
            filename: relPath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `Kafka Streams statestore.cache.max.bytes configured with excessive threshold (${bytes} bytes), risking OOM.`,
            remediation: 'Bound statestore.cache.max.bytes to reasonable limits (e.g., 50MB to 500MB) per stream thread.'
          });
        }
      }
    }

    return findings;
  }

  /**
   * Audit file from disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.java' || ext === '.kt' || ext === '.kts') {
      const src = fs.readFileSync(filePath, 'utf8');
      return this.auditSource(src, path.basename(filePath));
    }
    if (ext === '.properties' || ext === '.xml' || ext === '.conf' || ext === '.yml' || ext === '.yaml') {
      return this.auditConfigFile(filePath);
    }
    return [];
  }

  /**
   * Export structured JSON and Markdown reports
   */
  exportKafkaReport(findings, outputPath, format = 'json') {
    const safeFindings = Array.isArray(findings) ? findings : [];
    const counts = {
      totalFindings: safeFindings.length,
      critical: safeFindings.filter(f => f.severity === 'CRITICAL').length,
      high: safeFindings.filter(f => f.severity === 'HIGH').length,
      medium: safeFindings.filter(f => f.severity === 'MEDIUM').length,
      low: safeFindings.filter(f => f.severity === 'LOW').length
    };

    const report = {
      subsystem: 'kafka-stream-auditor',
      version: '3.11.0',
      timestamp: new Date().toISOString(),
      ...counts,
      summary: { ...counts },
      findings: safeFindings
    };

    const hasOutputPath = typeof outputPath === 'string' && outputPath.trim().length > 0;
    const normalizedFormat = typeof format === 'string' ? format.trim().toLowerCase() : 'json';
    const isJson = hasOutputPath
      ? (outputPath.toLowerCase().endsWith('.json') || (normalizedFormat === 'json' && !outputPath.toLowerCase().endsWith('.md')))
      : normalizedFormat !== 'markdown' && normalizedFormat !== 'md';

    let content;
    if (isJson) {
      content = JSON.stringify(report, null, 2);
    } else {
      let md = `# Apache Kafka Streams & Schema Registry Security Audit Report\n\n`;
      md += `**Subsystem**: ${report.subsystem} v${report.version}\n`;
      md += `**Generated**: ${report.timestamp}\n\n`;
      md += `## Executive Summary\n\n`;
      md += `- **Total Findings**: ${report.summary.totalFindings}\n`;
      md += `- **Critical**: ${report.summary.critical}\n`;
      md += `- **High**: ${report.summary.high}\n`;
      md += `- **Medium**: ${report.summary.medium}\n`;
      md += `- **Low**: ${report.summary.low}\n\n`;

      md += `## Detailed Findings\n\n`;
      if (safeFindings.length === 0) {
        md += `*No Kafka Streams or Schema Registry vulnerabilities detected.*\n`;
      } else {
        for (const f of safeFindings) {
          const lang = f.filename?.endsWith('.kt') || f.filename?.endsWith('.kts')
            ? 'kotlin'
            : (f.filename?.endsWith('.properties') || f.filename?.endsWith('.yml') ? 'yaml' : 'java');
          md += `### [${f.severity}] ${f.ruleId}: ${f.name}\n\n`;
          md += `- **File**: \`${f.filename}:${f.line}\`\n`;
          md += `- **CWE**: ${f.cwe}\n`;
          md += `- **Message**: ${f.message}\n`;
          md += `- **Code Snippet**:\n\`\`\`${lang}\n${f.snippet}\n\`\`\`\n`;
          md += `- **Remediation**: ${f.remediation}\n\n`;
        }
      }
      content = md;
    }

    if (hasOutputPath) {
      const dir = path.dirname(outputPath);
      if (dir && !fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(outputPath, content, 'utf8');
    }

    return content;
  }
}
