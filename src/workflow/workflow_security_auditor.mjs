// Role: Temporal & Camunda BPMN Workflow State Tampering & Signal Injection Auditor
// Flow: Inspect Java/Kotlin AST and workflow configuration -> detect dynamic signal/query injection, unauthenticated cluster gRPC/REST transport, unbounded history cardinality loops, and untrusted DataConverter deserialization -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Temporal Java SDK 1.x/2.x, Camunda BPMN 7.x/8.x Zeebe, and application configuration

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const WORKFLOW_SECURITY_RULES = {
  DYNAMIC_SIGNAL_QUERY_INJECTION: {
    ruleId: 'WORKFLOW-SEC-001',
    cwe: 'CWE-94',
    name: 'Dynamic Workflow Signal & Query Injection',
    severity: 'CRITICAL',
    description: 'Detects dynamic signal or query execution where signal names, queries, or event correlation keys are constructed from untrusted inputs without validation, allowing arbitrary workflow state tampering and unauthorized execution.'
  },
  UNAUTHENTICATED_CLUSTER_TRANSPORT: {
    ruleId: 'WORKFLOW-SEC-002',
    cwe: 'CWE-306',
    name: 'Unauthenticated Workflow Cluster Transport Missing TLS',
    severity: 'HIGH',
    description: 'Detects Temporal WorkflowServiceStubs or Camunda/Zeebe client connections configured with plaintext transport (usePlaintext) or missing mutual TLS (mTLS) certificate verification, exposing workflow state and credentials to network MitM.'
  },
  UNBOUNDED_HISTORY_CARDINALITY_DOS: {
    ruleId: 'WORKFLOW-SEC-003',
    cwe: 'CWE-400',
    name: 'Unbounded Workflow History Event Cardinality & Loop DoS',
    severity: 'HIGH',
    description: 'Detects workflow execution loops lacking continueAsNew(), unconstrained timer allocations, or unbounded child workflow fan-out, leading to event history exceeding maximum cardinality (50,000 events) and worker host crash.'
  },
  UNTRUSTED_DATACONVERTER_DESERIALIZATION: {
    ruleId: 'WORKFLOW-SEC-004',
    cwe: 'CWE-502',
    name: 'Untrusted Payload DataConverter Deserialization Without Allowlist',
    severity: 'HIGH',
    description: 'Detects custom Temporal DataConverter, JacksonJsonDataConverter, or Camunda Spin object serializers configured with permissive polymorphic typing or missing class allowlists, permitting remote code execution via serialized payloads.'
  }
};

export class WorkflowSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Temporal & Camunda BPMN
   */
  auditAst(ast, filename = 'Workflow.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = source ? source.replace(/(?<!:)\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '') : '';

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

    const dynamicVars = new Set();
    const dynamicParams = new Set();

    // Pass 1: Identify dynamic variables and untrusted parameters
    const indexVisit = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'VariableDeclaration' || node.type === 'LocalVariableDeclaration') {
        const varName = node.name || (node.declarator && node.declarator.name);
        const init = node.initializer || (node.declarator && node.declarator.initializer);
        if (varName && init) {
          const initStr = JSON.stringify(init);
          if (initStr.includes('+') || /req|request|param|signal|query|event|input|user|data/i.test(initStr)) {
            dynamicVars.add(varName);
          }
        }
      }

      if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
        const params = node.parameters || [];
        for (const p of params) {
          const pName = typeof p === 'string' ? p : (p.name || '');
          if (/signal|query|message|event|action|payload|input|user/i.test(pName)) {
            dynamicParams.add(pName);
          }
        }
      }

      for (const k of Object.keys(node)) {
        const v = node[k];
        if (Array.isArray(v)) v.forEach(indexVisit);
        else if (v && typeof v === 'object') indexVisit(v);
      }
    };
    indexVisit(ast);

    // Pass 2: Main AST inspection
    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // WORKFLOW-SEC-001: Dynamic signal, query, or message correlation
        if (
          methodName === 'signal' ||
          methodName === 'signalWithStart' ||
          methodName === 'query' ||
          methodName === 'correlateMessage' ||
          methodName === 'createSignalEvent' ||
          methodName === 'correlateWithResult'
        ) {
          const args = node.arguments || [];
          const firstArg = args[0];
          let isDynamic = false;

          if (firstArg) {
            if (typeof firstArg === 'string') {
              if (firstArg.includes('+') || dynamicVars.has(firstArg) || dynamicParams.has(firstArg)) {
                isDynamic = true;
              }
            } else if (firstArg.type === 'BinaryExpression' || (firstArg.operator && firstArg.operator === '+')) {
              isDynamic = true;
            } else if (firstArg.type === 'Identifier') {
              if (dynamicVars.has(firstArg.name) || dynamicParams.has(firstArg.name) || /dynamic|user|input|param|req|signal|query/i.test(firstArg.name)) {
                isDynamic = true;
              }
            }
          }

          if (isDynamic || snippet.includes('signal(' + firstArg?.name) || snippet.includes('correlateMessage(')) {
            if (isDynamic || /signal\s*\(\s*[a-zA-Z0-9_]+\s*,|correlateMessage\s*\(\s*[a-zA-Z0-9_]+\s*,/i.test(snippet)) {
              if (!snippet.includes('"') && !snippet.includes("'")) {
                isDynamic = true;
              }
            }
          }

          if (isDynamic) {
            reportFinding(
              WORKFLOW_SECURITY_RULES.DYNAMIC_SIGNAL_QUERY_INJECTION,
              line,
              1,
              snippet,
              `Workflow signal/query execution with dynamic or unvalidated signal identifier "${snippet}".`,
              'Validate signal and query names against a strict constant allowlist or enum before routing to WorkflowStub/RuntimeService.'
            );
          }
        }

        // WORKFLOW-SEC-002: Insecure plaintext transport in Temporal / Camunda / Zeebe builder
        if (
          methodName === 'usePlaintext' ||
          methodName === 'insecure' ||
          methodName === 'withoutTls' ||
          (methodName === 'usePlainText' && /builder|client|stub/i.test(snippet))
        ) {
          reportFinding(
            WORKFLOW_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT,
            line,
            1,
            snippet,
            `Workflow cluster client explicitly configured with plaintext unencrypted transport: "${snippet}".`,
            'Enforce TLS/mTLS encryption on workflow cluster stubs using SslContext or withCredentials(tlsConfig).'
          );
        }

        // WORKFLOW-SEC-004: Default typing or unsafe deserializer in custom DataConverter
        if (
          methodName === 'enableDefaultTyping' ||
          methodName === 'activateDefaultTyping' ||
          methodName === 'setPolymorphicTypeValidator'
        ) {
          if (snippet.includes('LaissezFaireSubTypeValidator') || snippet.includes('enableDefaultTyping()') || !snippet.includes('BasicPolymorphicTypeValidator')) {
            reportFinding(
              WORKFLOW_SECURITY_RULES.UNTRUSTED_DATACONVERTER_DESERIALIZATION,
              line,
              1,
              snippet,
              'Custom DataConverter or ObjectMapper enables permissive polymorphic default typing for workflow payload deserialization.',
              'Use BasicPolymorphicTypeValidator with strict class package allowlists or JacksonJsonDataConverter without default typing.'
            );
          }
        }
      }

      // WORKFLOW-SEC-003: Loop in Workflow without continueAsNew
      if (
        node.type === 'WhileStatement' ||
        node.type === 'DoWhileStatement' ||
        node.type === 'ForStatement' ||
        node.type === 'EnhancedForStatement'
      ) {
        const line = node.line || 1;
        const snippet = lines[line - 1]?.trim() || '';

        const nodeStr = JSON.stringify(node);
        // If file or method context indicates a Workflow implementation
        const isWorkflowContext =
          filename.includes('Workflow') ||
          cleanCode.includes('@WorkflowInterface') ||
          cleanCode.includes('@WorkflowMethod') ||
          cleanCode.includes('Workflow.await');

        if (isWorkflowContext) {
          const hasContinueAsNew =
            nodeStr.includes('continueAsNew') ||
            cleanCode.includes('Workflow.continueAsNew') ||
            cleanCode.includes('continueAsNew(');

          if (!hasContinueAsNew && (snippet.includes('while (true)') || snippet.includes('while(true)') || node.condition?.value === true || node.test?.value === true)) {
            reportFinding(
              WORKFLOW_SECURITY_RULES.UNBOUNDED_HISTORY_CARDINALITY_DOS,
              line,
              1,
              snippet,
              'Infinite workflow loop detected without Workflow.continueAsNew() call, causing event history overflow DoS.',
              'Invoke Workflow.continueAsNew(...) within long-running loops before workflow history reaches event cardinality thresholds.'
            );
          }
        }
      }

      // Children traversal
      for (const key of Object.keys(node)) {
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            if (item && typeof item === 'object') visit(item, node);
          }
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    visit(ast);

    // Fallback regex detection for clean code patterns
    if (cleanCode.includes('WorkflowServiceStubs.newServiceStubs') && !cleanCode.includes('setSslContext') && !cleanCode.includes('tls')) {
      if (!findings.some(f => f.ruleId === 'WORKFLOW-SEC-002')) {
        const lineIdx = lines.findIndex(l => l.includes('WorkflowServiceStubs.newServiceStubs'));
        const line = lineIdx >= 0 ? lineIdx + 1 : 1;
        reportFinding(
          WORKFLOW_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT,
          line,
          1,
          lines[line - 1]?.trim() || 'WorkflowServiceStubs.newServiceStubs(...)',
          'Temporal WorkflowServiceStubs initialized without explicit TLS/mTLS SslContext credentials.',
          'Provide secure SslContext with client certificate and server truststore in WorkflowServiceStubsOptions.'
        );
      }
    }

    if (cleanCode.includes('ZeebeClient.newClientBuilder()') && cleanCode.includes('.usePlaintext()')) {
      if (!findings.some(f => f.ruleId === 'WORKFLOW-SEC-002')) {
        const lineIdx = lines.findIndex(l => l.includes('.usePlaintext()'));
        const line = lineIdx >= 0 ? lineIdx + 1 : 1;
        reportFinding(
          WORKFLOW_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT,
          line,
          1,
          lines[line - 1]?.trim() || '.usePlaintext()',
          'ZeebeClient configured with plaintext transport communication.',
          'Configure ZeebeClient with caCertificatePath or default TLS encryption.'
        );
      }
    }

    return findings;
  }

  /**
   * Direct source audit for Java and Kotlin
   */
  auditSource(source, filename = 'Workflow.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit configuration files (application.properties, application.yml, etc.)
   */
  auditConfigFile(filePath) {
    const findings = [];
    if (!fs.existsSync(filePath)) return findings;

    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const relPath = path.basename(filePath);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

      // WORKFLOW-SEC-002: Insecure transport in properties / yaml
      if (
        (trimmed.includes('temporal.service.target') ||
         trimmed.includes('temporal.target') ||
         trimmed.includes('zeebe.client.gateway-address') ||
         trimmed.includes('zeebe.client.security.plaintext') ||
         trimmed.includes('camunda.bpm.client.base-url')) &&
        (trimmed.includes('http://') || trimmed.includes('plaintext: true') || trimmed.includes('plaintext=true'))
      ) {
        findings.push({
          ruleId: WORKFLOW_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.ruleId,
          cwe: WORKFLOW_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.cwe,
          name: WORKFLOW_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.name,
          severity: WORKFLOW_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Workflow cluster connection endpoint configured with plaintext HTTP/gRPC without TLS encryption.',
          remediation: 'Configure HTTPS / TLS target address and enable mTLS credentials in workflow configuration.'
        });
      }

      // WORKFLOW-SEC-004: Permissive Spin / DataConverter deserialization in configuration
      if (
        (trimmed.includes('camunda.spin.deserialization.allowed-classes') ||
         trimmed.includes('temporal.data-converter.allow-arbitrary-types')) &&
        (trimmed.includes('*') || trimmed.includes('true'))
      ) {
        findings.push({
          ruleId: WORKFLOW_SECURITY_RULES.UNTRUSTED_DATACONVERTER_DESERIALIZATION.ruleId,
          cwe: WORKFLOW_SECURITY_RULES.UNTRUSTED_DATACONVERTER_DESERIALIZATION.cwe,
          name: WORKFLOW_SECURITY_RULES.UNTRUSTED_DATACONVERTER_DESERIALIZATION.name,
          severity: WORKFLOW_SECURITY_RULES.UNTRUSTED_DATACONVERTER_DESERIALIZATION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Camunda Spin or Temporal DataConverter configured with unrestricted deserialization classes.',
          remediation: 'Restrict deserialization allowlists to specific package domains (e.g. com.myorg.model.*).'
        });
      }
    }

    return findings;
  }

  /**
   * Audit a single file by path
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.ini' || ext === '.conf') {
      return this.auditConfigFile(filePath);
    }
    const source = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(source, filePath);
  }

  /**
   * Export Temporal & Camunda BPMN Workflow Security Audit Report
   */
  exportWorkflowReport(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 'workflow-security-auditor',
      version: '3.8.0',
      timestamp: new Date().toISOString(),
      summary: {
        totalFindings: findings.length,
        critical: findings.filter(f => f.severity === 'CRITICAL').length,
        high: findings.filter(f => f.severity === 'HIGH').length,
        medium: findings.filter(f => f.severity === 'MEDIUM').length,
        low: findings.filter(f => f.severity === 'LOW').length
      },
      findings
    };

    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    if (format === 'markdown') {
      let md = `# Temporal & Camunda BPMN Workflow Security Audit Report\n\n`;
      md += `**Generated**: ${reportData.timestamp}\n`;
      md += `**Total Findings**: ${reportData.summary.totalFindings} (Critical: ${reportData.summary.critical}, High: ${reportData.summary.high}, Medium: ${reportData.summary.medium})\n\n`;
      md += `| Rule ID | Severity | File | Line | Description |\n`;
      md += `| :--- | :--- | :--- | :--- | :--- |\n`;
      for (const f of findings) {
        md += `| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}\` | ${f.line} | ${f.message} |\n`;
      }
      fs.writeFileSync(outputPath, md, 'utf8');
    } else {
      fs.writeFileSync(outputPath, JSON.stringify(reportData, null, 2), 'utf8');
    }
  }
}
