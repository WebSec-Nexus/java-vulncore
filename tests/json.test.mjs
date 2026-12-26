import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { JsonParserAuditor, JSON_SECURITY_RULES } from '../src/json/json_parser_auditor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('JSON-SEC-001 flags recursive JSON tree traversal without depth limit', () => {
  const code = `
    import com.fasterxml.jackson.databind.JsonNode;

    public class RecursiveJsonWalker {
      public void traverseNode(JsonNode node) {
        if (node.isObject() || node.isArray()) {
          for (JsonNode child : node) {
            traverseNode(child);
          }
        }
      }
    }
  `;

  const auditor = new JsonParserAuditor();
  const findings = auditor.auditSource(code, 'RecursiveJsonWalker.java');

  const json001 = findings.filter(f => f.ruleId === 'JSON-SEC-001');
  assert.ok(json001.length >= 1, `Expected JSON-SEC-001 finding, got ${json001.length}`);
  assert.equal(json001[0].severity, 'HIGH');
  assert.equal(json001[0].cwe, 'CWE-674');
});

test('JSON-SEC-001 approves recursive JSON traversal with depth limit guard', () => {
  const code = `
    import com.fasterxml.jackson.databind.JsonNode;

    public class SafeJsonWalker {
      private static final int MAX_DEPTH = 50;

      public void traverseNode(JsonNode node, int depth) {
        if (depth > MAX_DEPTH) {
          throw new IllegalArgumentException("Maximum JSON nesting depth exceeded");
        }
        for (JsonNode child : node) {
          traverseNode(child, depth + 1);
        }
      }
    }
  `;

  const auditor = new JsonParserAuditor();
  const findings = auditor.auditSource(code, 'SafeJsonWalker.java');

  const json001 = findings.filter(f => f.ruleId === 'JSON-SEC-001');
  assert.equal(json001.length, 0, 'Must NOT flag when depth check is present');
});

test('JSON-SEC-002 flags ObjectMapper instantiation without StreamReadConstraints', () => {
  const code = `
    import com.fasterxml.jackson.databind.ObjectMapper;

    public class JsonFactoryConfig {
      public ObjectMapper createMapper() {
        return new ObjectMapper();
      }
    }
  `;

  const auditor = new JsonParserAuditor();
  const findings = auditor.auditSource(code, 'JsonFactoryConfig.java');

  const json002 = findings.filter(f => f.ruleId === 'JSON-SEC-002');
  assert.ok(json002.length >= 1, `Expected JSON-SEC-002 finding, got ${json002.length}`);
  assert.equal(json002[0].severity, 'HIGH');
  assert.equal(json002[0].cwe, 'CWE-770');
});

test('JSON-SEC-002 approves ObjectMapper when StreamReadConstraints are configured', () => {
  const code = `
    import com.fasterxml.jackson.databind.ObjectMapper;
    import com.fasterxml.jackson.core.StreamReadConstraints;

    public class SafeJsonConfig {
      public ObjectMapper createMapper() {
        StreamReadConstraints constraints = StreamReadConstraints.builder()
          .maxStringLength(5_000_000)
          .maxNestingDepth(1000)
          .build();
        return new ObjectMapper();
      }
    }
  `;

  const auditor = new JsonParserAuditor();
  const findings = auditor.auditSource(code, 'SafeJsonConfig.java');

  const json002 = findings.filter(f => f.ruleId === 'JSON-SEC-002');
  assert.equal(json002.length, 0, 'Must NOT flag when StreamReadConstraints are present');
});

test('JSON-SEC-003 flags enableDefaultTyping and LaissezFaireSubTypeValidator', () => {
  const code = `
    import com.fasterxml.jackson.databind.ObjectMapper;
    import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;

    public class PolymorphicJsonService {
      public void setup(ObjectMapper mapper) {
        mapper.enableDefaultTyping();
        mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance);
      }
    }
  `;

  const auditor = new JsonParserAuditor();
  const findings = auditor.auditSource(code, 'PolymorphicJsonService.java');

  const json003 = findings.filter(f => f.ruleId === 'JSON-SEC-003');
  assert.ok(json003.length >= 1, `Expected JSON-SEC-003 finding, got ${json003.length}`);
  assert.equal(json003[0].severity, 'CRITICAL');
  assert.equal(json003[0].cwe, 'CWE-502');
});

test('JSON-SEC-003 flags @JsonTypeInfo with Id.CLASS without @JsonSubTypes', () => {
  const code = `
    import com.fasterxml.jackson.annotation.JsonTypeInfo;

    @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS, include = JsonTypeInfo.As.PROPERTY)
    public interface PayloadItem {
      String getId();
    }
  `;

  const auditor = new JsonParserAuditor();
  const findings = auditor.auditSource(code, 'PayloadItem.java');

  const json003 = findings.filter(f => f.ruleId === 'JSON-SEC-003');
  assert.ok(json003.length >= 1, `Expected JSON-SEC-003 finding, got ${json003.length}`);
});

test('JSON-SEC-003 approves @JsonTypeInfo with explicit @JsonSubTypes', () => {
  const code = `
    import com.fasterxml.jackson.annotation.JsonTypeInfo;
    import com.fasterxml.jackson.annotation.JsonSubTypes;

    @JsonTypeInfo(use = JsonTypeInfo.Id.NAME, include = JsonTypeInfo.As.PROPERTY)
    @JsonSubTypes({
      @JsonSubTypes.Type(value = TextMessage.class, name = "text")
    })
    public interface SafePayloadItem {
      String getId();
    }
  `;

  const auditor = new JsonParserAuditor();
  const findings = auditor.auditSource(code, 'SafePayloadItem.java');

  const json003 = findings.filter(f => f.ruleId === 'JSON-SEC-003');
  assert.equal(json003.length, 0, 'Must NOT flag when @JsonSubTypes is present');
});

test('JSON-SEC-004 flags USE_BIG_DECIMAL_FOR_FLOATS without bounds and raw getBigDecimal', () => {
  const code = `
    import com.fasterxml.jackson.databind.ObjectMapper;
    import com.fasterxml.jackson.databind.DeserializationFeature;
    import com.fasterxml.jackson.core.JsonParser;
    import java.math.BigDecimal;

    public class FinancialService {
      public void configure(ObjectMapper mapper, JsonParser parser) throws Exception {
        mapper.enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);
        BigDecimal val = parser.getBigDecimal();
      }
    }
  `;

  const auditor = new JsonParserAuditor();
  const findings = auditor.auditSource(code, 'FinancialService.java');

  const json004 = findings.filter(f => f.ruleId === 'JSON-SEC-004');
  assert.ok(json004.length >= 1, `Expected JSON-SEC-004 finding, got ${json004.length}`);
  assert.equal(json004[0].severity, 'HIGH');
  assert.equal(json004[0].cwe, 'CWE-400');
});

test('JsonParserAuditor exports JSON and Markdown audit reports', () => {
  const auditor = new JsonParserAuditor();
  const findings = [
    {
      ruleId: 'JSON-SEC-003',
      cwe: 'CWE-502',
      name: 'Polymorphic Type Deserialization Bypass',
      severity: 'CRITICAL',
      filename: 'Service.java',
      line: 25,
      remediation: 'Use BasicPolymorphicTypeValidator allowlist'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_json_report.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_json_report.md');

  auditor.exportJsonReport(findings, tmpJson, 'json');
  auditor.exportJsonReport(findings, tmpMd, 'markdown');

  assert.ok(fs.existsSync(tmpJson));
  assert.ok(fs.existsSync(tmpMd));

  const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(jsonContent.subsystem, 'json-auditor');
  assert.equal(jsonContent.totalFindings, 1);

  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert.ok(mdContent.includes('JSON-SEC-003'));

  fs.unlinkSync(tmpJson);
  fs.unlinkSync(tmpMd);
});
