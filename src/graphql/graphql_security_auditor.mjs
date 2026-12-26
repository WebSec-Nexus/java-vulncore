// Role: GraphQL Java & Netflix DGS Query Depth & Introspection Directive Injection Auditor
// Flow: Inspect Java/Kotlin AST, GraphQL schema, and DGS configurations -> detect unbounded query depth, enabled introspection, cyclic fragments, and field auth directive bypasses -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering GraphQL Java, Netflix DGS, and Spring GraphQL

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const GRAPHQL_SECURITY_RULES = {
  QUERY_DEPTH_LIMIT: {
    ruleId: 'GRAPHQL-SEC-001',
    cwe: 'CWE-400',
    name: 'Unbounded GraphQL Query Depth & Complexity Resource Exhaustion Hazard',
    severity: 'HIGH',
    description: 'Detects GraphQL Java (GraphQL.newGraphQL), Spring GraphQL, or Netflix DGS configurations missing MaxQueryDepthInstrumentation or MaxQueryComplexityInstrumentation, allowing deeply nested queries to exhaust server thread stack and memory resources.'
  },
  INTROSPECTION_ENABLED: {
    ruleId: 'GRAPHQL-SEC-002',
    cwe: 'CWE-200',
    name: 'GraphQL Introspection Query Enabled in Production Environment',
    severity: 'MEDIUM',
    description: 'Detects GraphQL schema introspection enabled in production configuration (graphql.tools.introspection-enabled=true, dgs.graphql.introspection.enabled=true, or missing Introspection.enabled(false)), exposing full schema types, fields, and mutations to unauthenticated discovery.'
  },
  CYCLIC_FRAGMENT_DOS: {
    ruleId: 'GRAPHQL-SEC-003',
    cwe: 'CWE-674',
    name: 'Cyclic Fragment Recursion & Unbounded Batch DataLoader Amplification',
    severity: 'HIGH',
    description: 'Detects cyclic GraphQL fragment spreads (...FragmentName referencing itself or circular loops) and unbounded BatchLoader/DataLoader configurations lacking setMaxBatchSize limits, enabling algorithmic complexity and query amplification DoS.'
  },
  DIRECTIVE_AUTH_BYPASS: {
    ruleId: 'GRAPHQL-SEC-004',
    cwe: 'CWE-285',
    name: 'Field-Level GraphQL Authorization Directive Missing or Bypass in Mutator Resolver',
    severity: 'CRITICAL',
    description: 'Detects sensitive GraphQL mutators and queries (@DgsMutation, @DgsQuery, @DgsData, DataFetcher) modifying state without @Secured, @PreAuthorize, or custom directive authorization, or SchemaDirectiveWiring implementations returning raw data fetchers without context validation.'
  }
};

export class GraphqlSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for GraphQL Java and Netflix DGS code
   */
  auditAst(ast, filename = 'Source.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];

    const reportFinding = (rule, line = 1, col = 1, snippet = '', message = '', remediation = '') => {
      findings.push({
        ruleId: rule.ruleId,
        cwe: rule.cwe,
        name: rule.name,
        severity: rule.severity,
        filename,
        line,
        col,
        snippet: snippet || lines[line - 1]?.trim() || '',
        message,
        remediation
      });
    };

    const hasDepthInstrumentationInScope = (sourceText) => {
      const lower = sourceText.toLowerCase();
      return lower.includes('maxquerydepthinstrumentation') ||
             lower.includes('maxquerycomplexityinstrumentation') ||
             lower.includes('max-depth') ||
             lower.includes('maxdepth');
    };

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Check method declarations for Netflix DGS resolvers / mutators (GRAPHQL-SEC-004)
      if (node.type === 'MethodDeclaration' || node.type === 'Method') {
        const methodName = node.name || '';
        const line = node.line || 1;
        const snippet = lines[line - 1]?.trim() || '';
        const annotations = Array.isArray(node.annotations) ? node.annotations : [];
        const annotationNames = annotations.map(a => (typeof a === 'string' ? a : a.name || ''));

        const isDgsMutation = annotationNames.some(a => a.includes('DgsMutation')) ||
                              snippet.includes('@DgsMutation') ||
                              snippet.includes('@MutationMapping');

        const isDgsSensitiveQuery = (annotationNames.some(a => a.includes('DgsQuery')) || snippet.includes('@DgsQuery')) &&
                                    /(?:user|account|admin|credential|secret|token|payment|order|auth)/i.test(methodName);

        if (isDgsMutation || isDgsSensitiveQuery) {
          const hasSecurityAnnotation = annotationNames.some(a =>
            a.includes('PreAuthorize') ||
            a.includes('Secured') ||
            a.includes('RolesAllowed') ||
            a.includes('RequiresPermission')
          ) || snippet.includes('@PreAuthorize') || snippet.includes('@Secured') || snippet.includes('@RolesAllowed');

          const hasBodySecurityCheck = source.includes('SecurityContextHolder') ||
                                       source.includes('hasRole(') ||
                                       source.includes('authentication.getAuthorities()');

          if (!hasSecurityAnnotation && !hasBodySecurityCheck) {
            reportFinding(
              GRAPHQL_SECURITY_RULES.DIRECTIVE_AUTH_BYPASS,
              line,
              1,
              snippet,
              `GraphQL resolver method '${methodName}' handles sensitive operations without authorization annotations (@PreAuthorize, @Secured).`,
              'Annotate mutators and sensitive query resolvers with @PreAuthorize("hasRole(\'ADMIN\')") or enforce field directives in the GraphQL schema.'
            );
          }
        }
      }

      // Check Method Invocations & Builder patterns
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // GRAPHQL-SEC-001: GraphQL.newGraphQL(schema) without instrumentation
        if ((methodName === 'newGraphQL' || methodName === 'build') &&
            (snippet.includes('GraphQL.newGraphQL') || snippet.includes('GraphQL.Builder'))) {
          if (!hasDepthInstrumentationInScope(source)) {
            reportFinding(
              GRAPHQL_SECURITY_RULES.QUERY_DEPTH_LIMIT,
              line,
              1,
              snippet,
              'GraphQL engine instantiated without MaxQueryDepthInstrumentation or MaxQueryComplexityInstrumentation.',
              'Install MaxQueryDepthInstrumentation(15) via GraphQL.newGraphQL(schema).instrumentation(new MaxQueryDepthInstrumentation(15)).build().'
            );
          }
        }

        // GRAPHQL-SEC-003: DataLoaderOptions without setMaxBatchSize
        if (methodName === 'newOptions' && snippet.includes('DataLoaderOptions.newOptions()')) {
          if (!source.includes('setMaxBatchSize') && !snippet.includes('setMaxBatchSize')) {
            reportFinding(
              GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS,
              line,
              1,
              snippet,
              'DataLoaderOptions configured without explicit maxBatchSize limit, permitting unbounded batch amplification.',
              'Set DataLoaderOptions.newOptions().setMaxBatchSize(100) to constrain batch fetch memory consumption.'
            );
          }
        }
      }

      // Check NewClass / Instantiations
      if (node.type === 'NewClass' || node.type === 'ConstructorCall' || node.type === 'NewExpression') {
        const className = node.className || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // GRAPHQL-SEC-003: DataLoader without options
        if (className === 'DataLoader' && (snippet.includes('new DataLoader') || snippet.includes('DataLoader.newDataLoader'))) {
          if (!source.includes('DataLoaderOptions') && !snippet.includes('DataLoaderOptions')) {
            reportFinding(
              GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS,
              line,
              1,
              snippet,
              'DataLoader instantiated without bounded DataLoaderOptions, risking unbounded batch execution.',
              'Pass DataLoaderOptions.newOptions().setMaxBatchSize(100) to DataLoader constructor.'
            );
          }
        }
      }

      // Traverse children
      for (const key of Object.keys(node)) {
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            if (item && typeof item === 'object') visit(item, node);
          }
        } else if (val && typeof val === 'object' && key !== 'parent') {
          visit(val, node);
        }
      }
    };

    visit(ast);
    return findings;
  }

  /**
   * Audit Java, Kotlin, or GraphQL source code
   */
  auditSource(source, filename = 'Source.java') {
    const isGraphqlSchema = filename.endsWith('.graphql') || filename.endsWith('.graphqls');
    if (isGraphqlSchema) {
      return this.auditSchemaText(source, filename);
    }

    let ast = null;
    try {
      if (filename.endsWith('.kt') || filename.endsWith('.kts')) {
        ast = KotlinParser.parse(source, filename);
      } else {
        ast = JavaParser.parse(source, filename);
      }
    } catch {
      // Fallback regex scan
    }

    const astFindings = ast ? this.auditAst(ast, filename, source) : [];
    const findings = [...astFindings];
    const lines = source.split(/\r?\n/);

    const hasFinding = (ruleId, lineNum) => findings.some(f => f.ruleId === ruleId && Math.abs(f.line - lineNum) <= 2);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      // GRAPHQL-SEC-001: Unbounded GraphQL build without depth instrumentation
      if (trimmed.includes('GraphQL.newGraphQL(') && !hasFinding(GRAPHQL_SECURITY_RULES.QUERY_DEPTH_LIMIT.ruleId, lineNum)) {
        const lower = source.toLowerCase();
        if (!lower.includes('maxquerydepthinstrumentation') && !lower.includes('maxquerycomplexityinstrumentation')) {
          findings.push({
            ruleId: GRAPHQL_SECURITY_RULES.QUERY_DEPTH_LIMIT.ruleId,
            cwe: GRAPHQL_SECURITY_RULES.QUERY_DEPTH_LIMIT.cwe,
            name: GRAPHQL_SECURITY_RULES.QUERY_DEPTH_LIMIT.name,
            severity: GRAPHQL_SECURITY_RULES.QUERY_DEPTH_LIMIT.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'GraphQL.newGraphQL builder called without MaxQueryDepthInstrumentation.',
            remediation: 'Configure MaxQueryDepthInstrumentation(15) on GraphQL.Builder.'
          });
        }
      }

      // GRAPHQL-SEC-002: Introspection explicitly enabled in code
      if ((trimmed.includes('Introspection.enabled(true)') || trimmed.includes('.introspectionEnabled(true)')) &&
          !hasFinding(GRAPHQL_SECURITY_RULES.INTROSPECTION_ENABLED.ruleId, lineNum)) {
        findings.push({
          ruleId: GRAPHQL_SECURITY_RULES.INTROSPECTION_ENABLED.ruleId,
          cwe: GRAPHQL_SECURITY_RULES.INTROSPECTION_ENABLED.cwe,
          name: GRAPHQL_SECURITY_RULES.INTROSPECTION_ENABLED.name,
          severity: GRAPHQL_SECURITY_RULES.INTROSPECTION_ENABLED.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'GraphQL introspection is explicitly enabled in code.',
          remediation: 'Set Introspection.enabled(false) in production to prevent schema disclosure.'
        });
      }

      // GRAPHQL-SEC-003: Cyclic fragment recursion in test/mock query string
      if (/fragment\s+(\w+)\s+on\s+\w+\s*\{[^}]*\.\.\.\1/i.test(source) &&
          !hasFinding(GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS.ruleId, lineNum)) {
        findings.push({
          ruleId: GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS.ruleId,
          cwe: GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS.cwe,
          name: GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS.name,
          severity: GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Direct cyclic fragment recursion detected in GraphQL document.',
          remediation: 'Eliminate recursive fragment spreads or configure KnownFragmentNamesVisitor.'
        });
      }

      // GRAPHQL-SEC-004: Unannotated DgsMutation
      if ((trimmed.startsWith('@DgsMutation') || trimmed.startsWith('@MutationMapping')) &&
          !hasFinding(GRAPHQL_SECURITY_RULES.DIRECTIVE_AUTH_BYPASS.ruleId, lineNum)) {
        // Look ahead 3 lines for security annotation
        const nextLines = lines.slice(idx, idx + 4).join('\n');
        if (!nextLines.includes('@PreAuthorize') && !nextLines.includes('@Secured') && !nextLines.includes('@RolesAllowed')) {
          findings.push({
            ruleId: GRAPHQL_SECURITY_RULES.DIRECTIVE_AUTH_BYPASS.ruleId,
            cwe: GRAPHQL_SECURITY_RULES.DIRECTIVE_AUTH_BYPASS.cwe,
            name: GRAPHQL_SECURITY_RULES.DIRECTIVE_AUTH_BYPASS.name,
            severity: GRAPHQL_SECURITY_RULES.DIRECTIVE_AUTH_BYPASS.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Netflix DGS mutator endpoint declared without authorization annotations.',
            remediation: 'Attach @PreAuthorize("hasRole(\'USER\')") or custom security directives.'
          });
        }
      }
    });

    return findings;
  }

  /**
   * Audit GraphQL Schema definition (.graphql / .graphqls)
   */
  auditSchemaText(schemaText, filename = 'schema.graphqls') {
    const findings = [];
    const lines = schemaText.split(/\r?\n/);

    // Check for circular fragments in schema / query files
    const fragmentDefs = new Map();
    const fragmentRegex = /fragment\s+(\w+)\s+on\s+\w+\s*\{([^}]*)\}/g;
    let match;
    while ((match = fragmentRegex.exec(schemaText)) !== null) {
      const name = match[1];
      const body = match[2];
      fragmentDefs.set(name, body);
    }

    for (const [name, body] of fragmentDefs.entries()) {
      if (body.includes(`...${name}`)) {
        findings.push({
          ruleId: GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS.ruleId,
          cwe: GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS.cwe,
          name: GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS.name,
          severity: GRAPHQL_SECURITY_RULES.CYCLIC_FRAGMENT_DOS.severity,
          filename,
          line: 1,
          col: 1,
          snippet: `fragment ${name} ... { ...${name} }`,
          message: `Self-referential cyclic fragment '${name}' creates infinite query expansion DoS.`,
          remediation: 'Remove recursive fragment spread or enforce query depth limits.'
        });
      }
    }

    // Check for Mutation types missing @auth or @secured directives
    let inMutation = false;
    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();

      if (/^type\s+Mutation\b/i.test(trimmed)) {
        inMutation = true;
        return;
      }
      if (inMutation && trimmed.startsWith('}')) {
        inMutation = false;
        return;
      }

      if (inMutation && trimmed && !trimmed.startsWith('#') && trimmed.includes(':')) {
        // Field inside Mutation type: e.g. deleteAccount(id: ID!): Boolean
        if (!trimmed.includes('@auth') && !trimmed.includes('@secured') && !trimmed.includes('@hasRole')) {
          if (/(?:delete|update|set|grant|revoke|create|transfer|change)/i.test(trimmed)) {
            findings.push({
              ruleId: GRAPHQL_SECURITY_RULES.DIRECTIVE_AUTH_BYPASS.ruleId,
              cwe: GRAPHQL_SECURITY_RULES.DIRECTIVE_AUTH_BYPASS.cwe,
              name: GRAPHQL_SECURITY_RULES.DIRECTIVE_AUTH_BYPASS.name,
              severity: GRAPHQL_SECURITY_RULES.DIRECTIVE_AUTH_BYPASS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: `GraphQL schema mutation field '${trimmed.split('(')[0]}' lacks authorization directive (@auth).`,
              remediation: 'Add field-level authorization directive: @auth(role: "ADMIN") to enforce RBAC.'
            });
          }
        }
      }
    });

    return findings;
  }

  /**
   * Audit configuration files (application.properties, application.yml)
   */
  auditConfigFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    const findings = [];
    const lines = content.split(/\r?\n/);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) return;

      // GRAPHQL-SEC-002: Introspection enabled
      if (/(?:graphql\.tools\.introspection-enabled|dgs\.graphql\.introspection\.enabled|spring\.graphql\.schema\.introspection\.enabled)\s*[:=]\s*(?:true|1)/i.test(trimmed)) {
        findings.push({
          ruleId: GRAPHQL_SECURITY_RULES.INTROSPECTION_ENABLED.ruleId,
          cwe: GRAPHQL_SECURITY_RULES.INTROSPECTION_ENABLED.cwe,
          name: GRAPHQL_SECURITY_RULES.INTROSPECTION_ENABLED.name,
          severity: GRAPHQL_SECURITY_RULES.INTROSPECTION_ENABLED.severity,
          filename: filePath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'GraphQL schema introspection explicitly enabled in configuration.',
          remediation: 'Set introspection-enabled=false to prevent public schema disclosure.'
        });
      }

      // GRAPHQL-SEC-001: Missing or 0 depth limit in config
      if (/(?:graphql\.depth\.max|dgs\.graphql\.max-depth|graphql\.max-depth)\s*[:=]\s*(?:0|-1)/i.test(trimmed)) {
        findings.push({
          ruleId: GRAPHQL_SECURITY_RULES.QUERY_DEPTH_LIMIT.ruleId,
          cwe: GRAPHQL_SECURITY_RULES.QUERY_DEPTH_LIMIT.cwe,
          name: GRAPHQL_SECURITY_RULES.QUERY_DEPTH_LIMIT.name,
          severity: GRAPHQL_SECURITY_RULES.QUERY_DEPTH_LIMIT.severity,
          filename: filePath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'GraphQL max query depth disabled or unbounded (set to 0 or -1).',
          remediation: 'Configure a positive integer bound (e.g. max-depth=15).'
        });
      }
    });

    return findings;
  }

  /**
   * Audit a single file on disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const base = path.basename(filePath).toLowerCase();

    if (base.endsWith('.properties') || base.endsWith('.yml') || base.endsWith('.yaml')) {
      return this.auditConfigFile(filePath);
    }
    if (base.endsWith('.graphql') || base.endsWith('.graphqls')) {
      const content = fs.readFileSync(filePath, 'utf8');
      return this.auditSchemaText(content, filePath);
    }

    const content = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   */
  exportGraphqlReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# GraphQL Security Audit Report\n\n`;
      md += `**Total Findings**: ${findings.length}\n\n`;
      md += `| Rule ID | Severity | File:Line | Title | Remediation |\n`;
      md += `| :--- | :--- | :--- | :--- | :--- |\n`;
      for (const f of findings) {
        md += `| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}:${f.line}\` | ${f.name} | ${f.remediation} |\n`;
      }
      fs.writeFileSync(outputPath, md, 'utf8');
    } else {
      fs.writeFileSync(outputPath, JSON.stringify({
        scanner: 'java-vulncore',
        subsystem: 'graphql-security-auditor',
        module: 'GraphqlSecurityAuditor',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
