// Role: Apache Pulsar & RabbitMQ AMQP Message Routing & Dead Letter Queue Injection Auditor
// Flow: Inspect Java/Kotlin AST and messaging configurations -> detect dynamic routing key injection, DLQ poison pill redelivery loops, unencrypted multi-tenant payloads, and plaintext broker endpoints -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering RabbitMQ, Apache Pulsar, and Spring AMQP

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const AMQP_SECURITY_RULES = {
  ROUTING_KEY_INJECTION: {
    ruleId: 'AMQP-SEC-001',
    cwe: 'CWE-940',
    name: 'Dynamic AMQP / Pulsar Routing Key Injection & Message Misrouting',
    severity: 'HIGH',
    description: 'Detects unvalidated user inputs or HTTP request parameters concatenated into AMQP routing keys or Pulsar topics (rabbitTemplate.convertAndSend, channel.basicPublish, pulsarClient.newProducer().topic(...)) without strict pattern validation, allowing attackers to hijack exchanges or misroute messages to unauthorized queues.'
  },
  DLQ_POISON_PILL_LOOP: {
    ruleId: 'AMQP-SEC-002',
    cwe: 'CWE-835',
    name: 'Unacknowledged Dead-Letter Queue (DLQ) Infinite Poison Pill Redelivery Loop',
    severity: 'HIGH',
    description: 'Detects message listeners or consumer error handlers configured with unconstrained requeue (requeue = true, channel.basicNack(..., false, true), defaultRequeueRejected=true) without maximum retry limits or dead-letter exchange (DLX) routing, causing infinite consumer crash loops and broker buffer exhaustion.'
  },
  MISSING_PAYLOAD_ENCRYPTION: {
    ruleId: 'AMQP-SEC-003',
    cwe: 'CWE-311',
    name: 'Missing End-to-End Payload Encryption in Multi-Tenant Messaging',
    severity: 'HIGH',
    description: 'Detects Apache Pulsar or RabbitMQ message producers transmitting sensitive data (PII, credentials, payment tokens) in multi-tenant namespaces without end-to-end message payload encryption (cryptoKeyReader, messageCrypto, or custom AES-GCM cipher).'
  },
  PLAINTEXT_BROKER_TRANSPORT: {
    ruleId: 'AMQP-SEC-004',
    cwe: 'CWE-319',
    name: 'Plaintext AMQP / Pulsar Broker Endpoint Connection Fallback',
    severity: 'MEDIUM',
    description: 'Detects message broker connection configurations using unencrypted plaintext protocols (amqp:// instead of amqps://, pulsar:// instead of pulsar+ssl://, ssl.enabled=false, or useTls(false)), exposing message payloads, credentials, and headers to network eavesdropping.'
  }
};

export class AmqpSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security verification for AMQP and Pulsar messaging
   */
  auditAst(ast, filename = 'Source.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = source.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');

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

    const hasRoutingKeyValidationInScope = (text) => {
      return text.includes('ROUTING_KEY_PATTERN') ||
             text.includes('TOPIC_PATTERN') ||
             text.includes('^[a-zA-Z0-9._-]+$') ||
             text.includes('isValidRoutingKey') ||
             text.includes('validateTopic') ||
             text.includes('allowedTopics.contains') ||
             text.includes('allowedRoutingKeys.contains');
    };

    const hasRetryBackoffInScope = (text) => {
      return text.includes('maxAttempts') ||
             text.includes('RetryTemplate') ||
             text.includes('backOff') ||
             text.includes('BackOffExecution') ||
             text.includes('SimpleRetryPolicy') ||
             text.includes('DeadLetterPublishingRecoverer') ||
             text.includes('requeue = false') ||
             text.includes('requeue: false') ||
             text.includes('defaultRequeueRejected: false');
    };

    const hasEncryptionInScope = (text) => {
      return text.includes('cryptoKeyReader') ||
             text.includes('CryptoKeyReader') ||
             text.includes('messageCrypto') ||
             text.includes('enableEncryption') ||
             text.includes('addEncryptionKey') ||
             text.includes('encrypt(') ||
             text.includes('AESGCM') ||
             text.includes('Cipher');
    };

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Method Invocations
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // AMQP-SEC-001: RabbitTemplate.convertAndSend(exchange, dynamicRoutingKey, msg) or Channel.basicPublish
        if ((methodName === 'convertAndSend' || methodName === 'send' || methodName === 'basicPublish') &&
            (snippet.includes('rabbitTemplate') || snippet.includes('RabbitTemplate') || snippet.includes('channel') || snippet.includes('Channel'))) {
          const hasConcatOrDynamic = snippet.includes('+') || snippet.includes('${') || snippet.includes('request.') || snippet.includes('param') || snippet.includes('header') || snippet.includes('user');
          if (hasConcatOrDynamic && !hasRoutingKeyValidationInScope(cleanCode)) {
            reportFinding(
              AMQP_SECURITY_RULES.ROUTING_KEY_INJECTION,
              line,
              node.col || 1,
              snippet,
              `Dynamic AMQP routing key concatenation detected in ${methodName}() without strict whitelist or regex validation.`,
              'Validate dynamic routing keys against an explicit whitelist of allowed queues/topics or sanitize with a strict regex (^[a-zA-Z0-9._-]+$).'
            );
          }
        }

        // AMQP-SEC-001: Pulsar Producer.topic(dynamicTopic)
        if (methodName === 'topic' && (snippet.includes('newProducer') || snippet.includes('ProducerBuilder') || snippet.includes('pulsarClient'))) {
          const hasDynamic = snippet.includes('+') || snippet.includes('user') || snippet.includes('request.') || snippet.includes('tenant');
          if (hasDynamic && !hasRoutingKeyValidationInScope(cleanCode)) {
            reportFinding(
              AMQP_SECURITY_RULES.ROUTING_KEY_INJECTION,
              line,
              node.col || 1,
              snippet,
              'Dynamic Apache Pulsar topic name constructed from unvalidated inputs.',
              'Ensure destination Pulsar topics and tenant namespaces are validated against pre-configured whitelists.'
            );
          }
        }

        // AMQP-SEC-002: basicNack or basicReject with requeue=true
        if ((methodName === 'basicNack' || methodName === 'basicReject') &&
            snippet.includes('true') &&
            !hasRetryBackoffInScope(cleanCode)) {
          reportFinding(
            AMQP_SECURITY_RULES.DLQ_POISON_PILL_LOOP,
            line,
            node.col || 1,
            snippet,
            `AMQP channel.${methodName} called with requeue=true without retry limit or dead-letter routing.`,
            'Route failed poison pill messages to a Dead-Letter Queue (DLQ) or employ DeadLetterPublishingRecoverer with exponential backoff rather than infinite requeue.'
          );
        }

        // AMQP-SEC-003: Sensitive producer message without cryptoKeyReader
        const lowerSnippet = snippet.toLowerCase();
        if ((methodName === 'send' || methodName === 'newMessage' || methodName === 'convertAndSend' || methodName === 'value') &&
            (lowerSnippet.includes('password') || lowerSnippet.includes('secret') || lowerSnippet.includes('credential') || lowerSnippet.includes('ssn') || lowerSnippet.includes('creditcard') || lowerSnippet.includes('token')) &&
            !hasEncryptionInScope(cleanCode)) {
          reportFinding(
            AMQP_SECURITY_RULES.MISSING_PAYLOAD_ENCRYPTION,
            line,
            node.col || 1,
            snippet,
            'Sensitive message payload transmitted via messaging broker without end-to-end payload encryption.',
            'Configure Pulsar ProducerBuilder.cryptoKeyReader(...) or encrypt sensitive payloads with AES-256-GCM before publishing.'
          );
        }

        // AMQP-SEC-004: ConnectionFactory.setUri("amqp://...") or serviceUrl("pulsar://...")
        if ((methodName === 'setUri' || methodName === 'setHost' || methodName === 'serviceUrl') &&
            (snippet.includes('amqp://') || snippet.includes('pulsar://')) &&
            !snippet.includes('amqps://') && !snippet.includes('pulsar+ssl://')) {
          reportFinding(
            AMQP_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT,
            line,
            node.col || 1,
            snippet,
            `Plaintext messaging broker endpoint configured via ${methodName}().`,
            'Use encrypted broker endpoints: amqps:// with TLS for RabbitMQ, or pulsar+ssl:// for Apache Pulsar.'
          );
        }
      }

      // Check Class Declarations and Annotations
      if (node.type === 'ClassDeclaration' || node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
        const annotations = node.annotations || [];
        for (const ann of annotations) {
          const annName = ann.name || '';
          const line = ann.line || node.line || 1;
          const snippet = lines[line - 1]?.trim() || '';

          // AMQP-SEC-002: @RabbitListener with defaultRequeueRejected = true
          if (annName === 'RabbitListener' || annName.endsWith('RabbitListener')) {
            const rawAnn = snippet;
            if (rawAnn.includes('defaultRequeueRejected') && rawAnn.includes('true') && !hasRetryBackoffInScope(cleanCode)) {
              reportFinding(
                AMQP_SECURITY_RULES.DLQ_POISON_PILL_LOOP,
                line,
                1,
                snippet,
                '@RabbitListener annotated with defaultRequeueRejected=true lacking Dead Letter Queue recovery.',
                'Set defaultRequeueRejected="false" and configure an explicit DeadLetterPublishingRecoverer.'
              );
            }
          }
        }
      }

      // Traverse children
      for (const key of Object.keys(node)) {
        if (key === 'parent' || key === 'tokens') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            visit(item, node);
          }
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    visit(ast);

    // Fallback source-level scan for connection URLs & properties
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      if (lineText.includes('amqp://') && !lineText.includes('amqps://') && !findings.some(f => f.line === i + 1 && f.ruleId === 'AMQP-SEC-004')) {
        reportFinding(
          AMQP_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT,
          i + 1,
          1,
          lineText.trim(),
          'Plaintext AMQP URL endpoint (amqp://) detected in source code.',
          'Migrate to secure TLS AMQP protocol (amqps://).'
        );
      }
      if (lineText.includes('pulsar://') && !lineText.includes('pulsar+ssl://') && !findings.some(f => f.line === i + 1 && f.ruleId === 'AMQP-SEC-004')) {
        reportFinding(
          AMQP_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT,
          i + 1,
          1,
          lineText.trim(),
          'Plaintext Apache Pulsar URL endpoint (pulsar://) detected in source code.',
          'Migrate to secure TLS Pulsar protocol (pulsar+ssl://).'
        );
      }
    }

    return findings;
  }

  /**
   * Audit Java/Kotlin source string directly
   */
  auditSource(source, filename = 'Source.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit configuration files (application.properties, application.yml, rabbitmq.conf, pulsar.conf)
   */
  auditConfigFile(filePath) {
    const findings = [];
    if (!fs.existsSync(filePath)) return findings;

    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const relPath = path.basename(filePath);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (line.startsWith('#') || line.startsWith('//')) continue;

      // AMQP-SEC-004: Plaintext URI in config
      if ((line.includes('spring.rabbitmq.addresses=amqp://') ||
           line.includes('spring.rabbitmq.host') && !content.includes('spring.rabbitmq.ssl.enabled=true') && !content.includes('ssl: enabled: true') ||
           line.includes('pulsar.service-url=pulsar://') ||
           line.includes('serviceUrl: pulsar://')) &&
          !line.includes('amqps://') && !line.includes('pulsar+ssl://')) {
        findings.push({
          ruleId: AMQP_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.ruleId,
          cwe: AMQP_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.cwe,
          name: AMQP_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.name,
          severity: AMQP_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.severity,
          filename: relPath,
          line: i + 1,
          col: 1,
          snippet: line,
          message: 'Plaintext messaging broker configuration detected in application configuration.',
          remediation: 'Enable SSL/TLS: set spring.rabbitmq.ssl.enabled=true or configure pulsar+ssl:// service URL.'
        });
      }

      // AMQP-SEC-002: defaultRequeueRejected=true in config
      if (line.includes('default-requeue-rejected: true') || line.includes('defaultRequeueRejected=true')) {
        findings.push({
          ruleId: AMQP_SECURITY_RULES.DLQ_POISON_PILL_LOOP.ruleId,
          cwe: AMQP_SECURITY_RULES.DLQ_POISON_PILL_LOOP.cwe,
          name: AMQP_SECURITY_RULES.DLQ_POISON_PILL_LOOP.name,
          severity: AMQP_SECURITY_RULES.DLQ_POISON_PILL_LOOP.severity,
          filename: relPath,
          line: i + 1,
          col: 1,
          snippet: line,
          message: 'RabbitMQ listener configured with default-requeue-rejected=true causing infinite poison pill loops.',
          remediation: 'Disable automatic requeue on rejection (default-requeue-rejected: false) and route to a dead-letter exchange (x-dead-letter-exchange).'
        });
      }
    }

    return findings;
  }

  /**
   * Export AMQP / Pulsar Security Audit Report
   */
  exportAmqpReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(path.resolve(outputPath));
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      const highCount = findings.filter(f => f.severity === 'HIGH' || f.severity === 'CRITICAL').length;
      const medCount = findings.filter(f => f.severity === 'MEDIUM').length;

      let md = `# Apache Pulsar & RabbitMQ AMQP Security Audit Report\n\n`;
      md += `**Subsystem**: AMQP & Pulsar Message Broker Security Verifier (\`AmqpSecurityAuditor\`)\n`;
      md += `**Scan Timestamp**: ${new Date().toISOString()}\n`;
      md += `**Summary**: ${findings.length} findings (${highCount} High/Critical, ${medCount} Medium)\n\n`;

      md += `| Rule ID | Severity | CWE | Location | Message |\n`;
      md += `| :--- | :--- | :--- | :--- | :--- |\n`;
      for (const f of findings) {
        md += `| \`${f.ruleId}\` | **${f.severity}** | ${f.cwe} | \`${f.filename}:${f.line}\` | ${f.message.replace(/\|/g, '\\|')} |\n`;
      }

      md += `\n## Detailed Remediation Guidance\n\n`;
      for (const f of findings) {
        md += `### [${f.ruleId}] ${f.name}\n`;
        md += `- **Location**: \`${f.filename}:${f.line}\`\n`;
        md += `- **Snippet**: \`${f.snippet}\`\n`;
        md += `- **Remediation**: ${f.remediation}\n\n`;
      }

      fs.writeFileSync(outputPath, md, 'utf8');
    } else {
      const payload = {
        subsystem: 'amqp-security-auditor',
        version: '3.3.0',
        generatedAt: new Date().toISOString(),
        totalFindings: findings.length,
        findings
      };
      fs.writeFileSync(outputPath, JSON.stringify(payload, null, 2), 'utf8');
    }
  }
}
