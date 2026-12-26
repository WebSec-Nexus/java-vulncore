import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { GraphSecurityAuditor, GRAPH_SECURITY_RULES } from '../src/graph/graph_security_auditor.mjs';

test('GRAPH-SEC-001 flags raw Cypher string concatenation in session.run', () => {
  const auditor = new GraphSecurityAuditor();
  const javaCode = `
    public class UserRepository {
      public Record findUser(Session session, String username) {
        return session.run("MATCH (u:User {name: '" + username + "'}) RETURN u").single();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'UserRepository.java');
  const f = findings.find(x => x.ruleId === 'GRAPH-SEC-001');
  assert.ok(f, 'Should flag Cypher query string concatenation');
  assert.equal(f.severity, 'CRITICAL');
});

test('GRAPH-SEC-001 flags Gremlin client.submit with dynamic script concatenation', () => {
  const auditor = new GraphSecurityAuditor();
  const javaCode = `
    public class GremlinSearchService {
      public ResultSet queryGraph(Client client, String userInput) {
        return client.submit("g.V().has('name', '" + userInput + "').out()");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'GremlinSearchService.java');
  const f = findings.find(x => x.ruleId === 'GRAPH-SEC-001');
  assert.ok(f, 'Should flag dynamic Gremlin submission');
});

test('GRAPH-SEC-001 does not flag parameterized Cypher queries', () => {
  const auditor = new GraphSecurityAuditor();
  const javaCode = `
    public class SafeUserRepository {
      public Record findUser(Session session, String username) {
        String query = "MATCH (u:User {name: $name}) RETURN u";
        return session.run(query, Values.parameters("name", username)).single();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeUserRepository.java');
  const f = findings.filter(x => x.ruleId === 'GRAPH-SEC-001');
  assert.equal(f.length, 0, 'Parameterized queries should not be flagged');
});

test('GRAPH-SEC-002 flags unbounded Cypher variable length relationships', () => {
  const auditor = new GraphSecurityAuditor();
  const javaCode = `
    public class FriendRecommendation {
      public Result findFriends(Session session) {
        return session.run("MATCH (p:Person)-[:FRIENDS_WITH*]->(f:Person) RETURN f");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'FriendRecommendation.java');
  const f = findings.find(x => x.ruleId === 'GRAPH-SEC-002');
  assert.ok(f, 'Should flag unbounded variable-length relationship traversal');
  assert.equal(f.severity, 'HIGH');
});

test('GRAPH-SEC-002 flags unbounded Gremlin repeat without times or limit', () => {
  const auditor = new GraphSecurityAuditor();
  const javaCode = `
    public class GremlinTraverser {
      public void traverse(GraphTraversalSource g) {
        g.V().repeat(__.out("knows")).iterate();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'GremlinTraverser.java');
  const f = findings.find(x => x.ruleId === 'GRAPH-SEC-002');
  assert.ok(f, 'Should flag unbounded Gremlin repeat traversal');
});

test('GRAPH-SEC-002 does not flag bounded Cypher relationships with upper limits', () => {
  const auditor = new GraphSecurityAuditor();
  const javaCode = `
    public class BoundedGraphQuery {
      public Result findFriends(Session session) {
        return session.run("MATCH (p:Person)-[:FRIENDS_WITH*1..4]->(f:Person) RETURN f");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'BoundedGraphQuery.java');
  const f = findings.filter(x => x.ruleId === 'GRAPH-SEC-002');
  assert.equal(f.length, 0, 'Bounded relationships should not trigger traversal DoS');
});

test('GRAPH-SEC-003 flags Neo4j driver Config configured with withoutEncryption', () => {
  const auditor = new GraphSecurityAuditor();
  const javaCode = `
    public class Neo4jDriverFactory {
      public Driver createDriver() {
        Config config = Config.builder().withoutEncryption().build();
        return GraphDatabase.driver("bolt://localhost:7687", AuthTokens.basic("neo4j", "pass"), config);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'Neo4jDriverFactory.java');
  const f = findings.find(x => x.ruleId === 'GRAPH-SEC-003');
  assert.ok(f, 'Should flag withoutEncryption');
  assert.equal(f.severity, 'HIGH');
});

test('GRAPH-SEC-004 flags privileged APOC export procedure execution', () => {
  const auditor = new GraphSecurityAuditor();
  const javaCode = `
    public class DataExporter {
      public void exportAll(Session session, String filePath) {
        session.run("CALL apoc.export.file.all('" + filePath + "', {})");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DataExporter.java');
  const f = findings.find(x => x.ruleId === 'GRAPH-SEC-004');
  assert.ok(f, 'Should flag apoc.export.file procedure execution');
  assert.equal(f.severity, 'HIGH');
});

test('auditConfigFile detects unencrypted bolt:// and unrestricted APOC procedures', () => {
  const auditor = new GraphSecurityAuditor();
  const tmpProps = path.join(process.cwd(), 'tests', 'temp_neo4j_app.properties');
  const content = `
spring.neo4j.uri=bolt://neo4j-cluster.internal:7687
dbms.security.procedures.unrestricted=apoc.*
  `.trim();

  fs.writeFileSync(tmpProps, content, 'utf8');
  try {
    const findings = auditor.auditConfigFile(tmpProps);
    assert.ok(findings.some(x => x.ruleId === 'GRAPH-SEC-003'), 'Should flag bolt:// scheme');
    assert.ok(findings.some(x => x.ruleId === 'GRAPH-SEC-004'), 'Should flag unrestricted APOC');
  } finally {
    if (fs.existsSync(tmpProps)) fs.unlinkSync(tmpProps);
  }
});

test('auditSource handles Kotlin Graph repository correctly', () => {
  const auditor = new GraphSecurityAuditor();
  const ktCode = `
    class KotlinGraphService(private val session: Session) {
      fun queryDynamic(term: String) {
        session.run("MATCH (n {name: '" + term + "'}) RETURN n")
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'KotlinGraphService.kt');
  const f = findings.find(x => x.ruleId === 'GRAPH-SEC-001');
  assert.ok(f, 'Should audit Kotlin Cypher query');
});

test('exportGraphReport generates valid JSON and Markdown reports', () => {
  const auditor = new GraphSecurityAuditor();
  const mockFindings = [
    {
      ruleId: 'GRAPH-SEC-001',
      cwe: 'CWE-89',
      name: 'Raw Cypher & Gremlin Graph Query String Injection',
      severity: 'CRITICAL',
      filename: 'UserRepository.java',
      line: 12,
      col: 1,
      snippet: 'session.run("MATCH (u:User {name: \'" + username + "\'}) RETURN u")',
      message: 'Dynamic string concatenation detected in Cypher query.'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'temp_graph_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'temp_graph_report.md');

  try {
    auditor.exportGraphReport(mockFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsed.subsystem, 'graph-security-auditor');
    assert.equal(parsed.summary.critical, 1);

    auditor.exportGraphReport(mockFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('Neo4j & Apache TinkerPop Gremlin Graph Security Audit Report'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
