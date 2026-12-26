import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GraphqlSecurityAuditor, GRAPHQL_SECURITY_RULES } from '../src/graphql/graphql_security_auditor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('GRAPHQL-SEC-001 flags GraphQL.newGraphQL builder without MaxQueryDepthInstrumentation', () => {
  const code = `
    import graphql.GraphQL;
    import graphql.schema.GraphQLSchema;

    public class GraphqlProvider {
      public GraphQL createGraphQL(GraphQLSchema schema) {
        return GraphQL.newGraphQL(schema).build();
      }
    }
  `;

  const auditor = new GraphqlSecurityAuditor();
  const findings = auditor.auditSource(code, 'GraphqlProvider.java');

  const gql001 = findings.filter(f => f.ruleId === 'GRAPHQL-SEC-001');
  assert.ok(gql001.length >= 1, `Expected GRAPHQL-SEC-001 finding, got ${gql001.length}`);
  assert.equal(gql001[0].severity, 'HIGH');
  assert.equal(gql001[0].cwe, 'CWE-400');
});

test('GRAPHQL-SEC-001 approves GraphQL.newGraphQL with MaxQueryDepthInstrumentation', () => {
  const code = `
    import graphql.GraphQL;
    import graphql.schema.GraphQLSchema;
    import graphql.analysis.MaxQueryDepthInstrumentation;

    public class SafeGraphqlProvider {
      public GraphQL createGraphQL(GraphQLSchema schema) {
        return GraphQL.newGraphQL(schema)
          .instrumentation(new MaxQueryDepthInstrumentation(15))
          .build();
      }
    }
  `;

  const auditor = new GraphqlSecurityAuditor();
  const findings = auditor.auditSource(code, 'SafeGraphqlProvider.java');

  const gql001 = findings.filter(f => f.ruleId === 'GRAPHQL-SEC-001');
  assert.equal(gql001.length, 0, 'Must NOT flag when MaxQueryDepthInstrumentation is configured');
});

test('GRAPHQL-SEC-002 flags GraphQL schema introspection enabled in config', () => {
  const config = `
    graphql.tools.introspection-enabled=true
  `;

  const tmpFile = path.join(ROOT_DIR, 'tests', 'temp_graphql_config.properties');
  fs.writeFileSync(tmpFile, config, 'utf8');

  try {
    const auditor = new GraphqlSecurityAuditor();
    const findings = auditor.auditConfigFile(tmpFile);

    assert.ok(findings.some(f => f.ruleId === 'GRAPHQL-SEC-002'), 'Expected GRAPHQL-SEC-002 finding');
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('GRAPHQL-SEC-002 flags Introspection.enabled(true) in source code', () => {
  const code = `
    import graphql.introspection.Introspection;

    public class SchemaConfig {
      public void setup() {
        Introspection.enabled(true);
      }
    }
  `;

  const auditor = new GraphqlSecurityAuditor();
  const findings = auditor.auditSource(code, 'SchemaConfig.java');

  const gql002 = findings.filter(f => f.ruleId === 'GRAPHQL-SEC-002');
  assert.ok(gql002.length >= 1, 'Expected GRAPHQL-SEC-002 for Introspection.enabled(true)');
});

test('GRAPHQL-SEC-003 flags cyclic fragment recursion in schema', () => {
  const schema = `
    type User {
      id: ID!
      name: String!
      friends: [User]
    }

    fragment UserFrag on User {
      id
      name
      friends {
        ...UserFrag
      }
    }
  `;

  const tmpFile = path.join(ROOT_DIR, 'tests', 'temp_schema.graphqls');
  fs.writeFileSync(tmpFile, schema, 'utf8');

  try {
    const auditor = new GraphqlSecurityAuditor();
    const findings = auditor.auditFile(tmpFile);

    assert.ok(findings.some(f => f.ruleId === 'GRAPHQL-SEC-003'), 'Expected GRAPHQL-SEC-003 for cyclic fragment recursion');
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('GRAPHQL-SEC-003 flags DataLoaderOptions without setMaxBatchSize', () => {
  const code = `
    import org.dataloader.DataLoader;
    import org.dataloader.DataLoaderOptions;

    public class UserLoader {
      public DataLoader<String, User> createLoader() {
        DataLoaderOptions options = DataLoaderOptions.newOptions();
        return new DataLoader<>(batchLoader, options);
      }
    }
  `;

  const auditor = new GraphqlSecurityAuditor();
  const findings = auditor.auditSource(code, 'UserLoader.java');

  const gql003 = findings.filter(f => f.ruleId === 'GRAPHQL-SEC-003');
  assert.ok(gql003.length >= 1, 'Expected GRAPHQL-SEC-003 for unconstrained DataLoaderOptions');
});

test('GRAPHQL-SEC-004 flags Netflix DGS @DgsMutation without authorization annotations', () => {
  const code = `
    import com.netflix.graphql.dgs.DgsComponent;
    import com.netflix.graphql.dgs.DgsMutation;

    @DgsComponent
    public class AccountDataFetcher {
      @DgsMutation
      public Boolean deleteUser(String userId) {
        return userRepository.deleteById(userId);
      }
    }
  `;

  const auditor = new GraphqlSecurityAuditor();
  const findings = auditor.auditSource(code, 'AccountDataFetcher.java');

  const gql004 = findings.filter(f => f.ruleId === 'GRAPHQL-SEC-004');
  assert.ok(gql004.length >= 1, 'Expected GRAPHQL-SEC-004 finding for unannotated @DgsMutation');
  assert.equal(gql004[0].severity, 'CRITICAL');
});

test('GRAPHQL-SEC-004 approves @DgsMutation with @PreAuthorize', () => {
  const code = `
    import com.netflix.graphql.dgs.DgsComponent;
    import com.netflix.graphql.dgs.DgsMutation;
    import org.springframework.security.access.prepost.PreAuthorize;

    @DgsComponent
    public class SecureAccountDataFetcher {
      @DgsMutation
      @PreAuthorize("hasRole('ADMIN')")
      public Boolean deleteUser(String userId) {
        return userRepository.deleteById(userId);
      }
    }
  `;

  const auditor = new GraphqlSecurityAuditor();
  const findings = auditor.auditSource(code, 'SecureAccountDataFetcher.java');

  const gql004 = findings.filter(f => f.ruleId === 'GRAPHQL-SEC-004');
  assert.equal(gql004.length, 0, 'Must NOT flag when @PreAuthorize is attached');
});

test('GraphqlSecurityAuditor exports JSON and Markdown reports', () => {
  const auditor = new GraphqlSecurityAuditor();
  const findings = [
    {
      ruleId: 'GRAPHQL-SEC-001',
      cwe: 'CWE-400',
      name: 'Unbounded GraphQL Query Depth',
      severity: 'HIGH',
      filename: 'GraphqlConfig.java',
      line: 12,
      col: 1,
      snippet: 'GraphQL.newGraphQL(schema).build()',
      message: 'Missing depth instrumentation',
      remediation: 'Add MaxQueryDepthInstrumentation'
    }
  ];

  const jsonPath = path.join(ROOT_DIR, 'tests', 'temp_gql_report.json');
  const mdPath = path.join(ROOT_DIR, 'tests', 'temp_gql_report.md');

  try {
    auditor.exportGraphqlReport(findings, jsonPath, 'json');
    auditor.exportGraphqlReport(findings, mdPath, 'markdown');

    assert.ok(fs.existsSync(jsonPath));
    assert.ok(fs.existsSync(mdPath));

    const jsonParsed = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
    assert.equal(jsonParsed.totalFindings, 1);
    assert.equal(jsonParsed.findings[0].ruleId, 'GRAPHQL-SEC-001');

    const mdContent = fs.readFileSync(mdPath, 'utf8');
    assert.ok(mdContent.includes('# GraphQL Security Audit Report'));
    assert.ok(mdContent.includes('GRAPHQL-SEC-001'));
  } finally {
    if (fs.existsSync(jsonPath)) fs.unlinkSync(jsonPath);
    if (fs.existsSync(mdPath)) fs.unlinkSync(mdPath);
  }
});
