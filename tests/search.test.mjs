import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { SearchSecurityVerifier, SEARCH_SECURITY_RULES } from '../src/search/search_security_verifier.mjs';

test('SOLR-SEC-001 flags raw unescaped input in SolrQuery.setQuery()', () => {
  const verifier = new SearchSecurityVerifier();
  const javaCode = `
    public class ProductSearchService {
      public QueryResponse search(SolrClient client, String userInput) throws Exception {
        SolrQuery query = new SolrQuery();
        query.setQuery("title:" + userInput);
        return client.query(query);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'ProductSearchService.java');
  const f = findings.find(x => x.ruleId === 'SOLR-SEC-001');
  assert.ok(f, 'Should flag dynamic query string concatenation in setQuery()');
  assert.equal(f.severity, 'HIGH');
});

test('SOLR-SEC-001 approves queries when ClientUtils.escapeQueryChars is used', () => {
  const verifier = new SearchSecurityVerifier();
  const javaCode = `
    public class SafeSearchService {
      public QueryResponse search(SolrClient client, String userInput) throws Exception {
        SolrQuery query = new SolrQuery();
        String escaped = ClientUtils.escapeQueryChars(userInput);
        query.setQuery("title:" + escaped);
        return client.query(query);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SafeSearchService.java');
  const f = findings.filter(x => x.ruleId === 'SOLR-SEC-001');
  assert.equal(f.length, 0, 'Should approve escaped query strings');
});

test('SOLR-SEC-002 flags dynamic Painless script score string interpolation', () => {
  const verifier = new SearchSecurityVerifier();
  const javaCode = `
    public class RankingService {
      public SearchRequest buildRankedQuery(String userWeight) {
        Script script = new Script(ScriptType.INLINE, "painless", "doc['score'].value * " + userWeight, Collections.emptyMap());
        ScriptScoreFunctionBuilder builder = ScoreFunctionBuilders.scriptFunction(script);
        return new SearchRequest();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'RankingService.java');
  const f = findings.find(x => x.ruleId === 'SOLR-SEC-002');
  assert.ok(f, 'Should flag dynamic string concatenation in Painless Script');
  assert.equal(f.severity, 'CRITICAL');
});

test('SOLR-SEC-003 flags unconstrained deep pagination in query.setRows()', () => {
  const verifier = new SearchSecurityVerifier();
  const javaCode = `
    public class ExportAllService {
      public void exportAll(SolrQuery query) {
        query.setRows(Integer.MAX_VALUE);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'ExportAllService.java');
  const f = findings.find(x => x.ruleId === 'SOLR-SEC-003');
  assert.ok(f, 'Should flag Integer.MAX_VALUE in setRows()');
  assert.equal(f.severity, 'MEDIUM');
});

test('SOLR-SEC-004 flags cleartext HttpHost "http" scheme in Elasticsearch client', () => {
  const verifier = new SearchSecurityVerifier();
  const javaCode = `
    public class EsClientConfig {
      public RestClient createClient() {
        return RestClient.builder(new HttpHost("es-node.internal", 9200, "http")).build();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'EsClientConfig.java');
  const f = findings.find(x => x.ruleId === 'SOLR-SEC-004');
  assert.ok(f, 'Should flag cleartext http scheme in HttpHost');
  assert.equal(f.severity, 'HIGH');
});

test('SOLR-SEC-004 flags unencrypted elasticsearch.uris in application.properties', () => {
  const verifier = new SearchSecurityVerifier();
  const props = `
    spring.elasticsearch.uris=http://localhost:9200
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_es.properties');
  fs.writeFileSync(tmpPath, props, 'utf8');
  try {
    const findings = verifier.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'SOLR-SEC-004');
    assert.ok(f, 'Should flag http:// in spring.elasticsearch.uris');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('SearchSecurityVerifier exports JSON and Markdown reports accurately', () => {
  const verifier = new SearchSecurityVerifier();
  const sampleFindings = [
    {
      ruleId: 'SOLR-SEC-001',
      cwe: 'CWE-89',
      name: 'Raw Lucene Query Syntax Injection',
      severity: 'HIGH',
      filename: 'SearchController.java',
      line: 30,
      col: 1,
      snippet: 'query.setQuery("q=" + rawInput);',
      message: 'Unescaped Lucene query injection.',
      remediation: 'Use ClientUtils.escapeQueryChars().'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'temp_search_report.json');
  const tmpMd = path.join(process.cwd(), 'temp_search_report.md');

  try {
    verifier.exportSearchReport(sampleFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsed.subsystem, 'search-security-verifier');
    assert.equal(parsed.summary.high, 1);

    verifier.exportSearchReport(sampleFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('Apache Solr & Elasticsearch Lucene Query Injection'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
