// Role: Netflix Eureka & Spring Cloud Consul Service Discovery Registry Tampering & MitM Verifier
// Flow: Inspect Java/Kotlin AST and Eureka/Consul configuration -> detect unauthenticated registry endpoints, missing mTLS/HTTPS encryption, instance metadata injection, and unvalidated DNS SRV lookups -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Netflix Eureka, Spring Cloud Consul, application.properties/yml, and bootstrap.yml

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const EUREKA_SECURITY_RULES = {
  UNAUTHENTICATED_REGISTRY: {
    ruleId: 'EUREKA-SEC-001',
    cwe: 'CWE-306',
    name: 'Unauthenticated Service Registry Endpoint Insecure Access',
    severity: 'HIGH',
    description: 'Detects Eureka service URL or Consul discovery host configured without authentication credentials or ACL tokens, allowing rogue microservices or attackers to register unauthorized instances and poison cluster routing.'
  },
  MISSING_MTLS_ENCRYPTION: {
    ruleId: 'EUREKA-SEC-002',
    cwe: 'CWE-319',
    name: 'Cleartext HTTP Service Discovery Heartbeat & Missing mTLS Encryption',
    severity: 'HIGH',
    description: 'Detects non-secure port enabled (nonSecurePortEnabled=true / securePortEnabled=false) or cleartext HTTP scheme in service discovery registration, exposing heartbeats, instance addresses, and health check endpoints to adversary eavesdropping and MitM tampering.'
  },
  METADATA_INJECTION: {
    ruleId: 'EUREKA-SEC-003',
    cwe: 'CWE-472',
    name: 'Instance Metadata Injection Distributed Service Routing Poisoning',
    severity: 'MEDIUM',
    description: 'Detects untrusted or unsanitized dynamic user inputs inserted into Eureka/Consul instance metadata map, risking metadata pollution, routing divergence, and client-side load balancer subversion.'
  },
  UNVALIDATED_DNS_SRV: {
    ruleId: 'EUREKA-SEC-004',
    cwe: 'CWE-346',
    name: 'Unvalidated DNS SRV Discovery Resolution & Cache Poisoning Hazard',
    severity: 'MEDIUM',
    description: 'Detects useDnsForFetchingServiceUrls enabled without DNSSEC or TLS verification, exposing microservice discovery resolution to local DNS cache poisoning and malicious registrar hijacking.'
  }
};

export class EurekaSecurityVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security verification for Eureka & Consul Discovery
   */
  auditAst(ast, filename = 'Source.java', source = '') {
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

    // Pass 1: Identify dynamic variables derived from request / parameter inputs
    const indexVisit = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'VariableDeclaration' || node.type === 'LocalVariableDeclaration') {
        const varName = node.name || (node.declarator && node.declarator.name);
        const init = node.initializer || (node.declarator && node.declarator.initializer);
        if (varName && init) {
          const initStr = JSON.stringify(init);
          if (/getParameter|getHeader|getQuery|request|req|param|input/i.test(initStr)) {
            dynamicVars.add(varName);
          }
        }
      }

      if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
        const params = node.parameters || [];
        for (const p of params) {
          const pName = typeof p === 'string' ? p : (p.name || '');
          if (/param|req|request|header|input|user|query/i.test(pName)) {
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

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // EUREKA-SEC-002: setNonSecurePortEnabled(true) or setSecurePortEnabled(false)
        if (methodName === 'setNonSecurePortEnabled') {
          const arg = node.arguments && node.arguments[0];
          const argText = typeof arg === 'string' ? arg : (arg && arg.value !== undefined ? String(arg.value) : snippet);
          if (argText.includes('true') || !argText.includes('false')) {
            reportFinding(
              EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION,
              line,
              1,
              snippet,
              'Eureka instance configured with non-secure HTTP port explicitly enabled.',
              'Call setNonSecurePortEnabled(false) and enable secure HTTPS port with mTLS certificate validation.'
            );
          }
        }

        if (methodName === 'setSecurePortEnabled') {
          const arg = node.arguments && node.arguments[0];
          const argText = typeof arg === 'string' ? arg : (arg && arg.value !== undefined ? String(arg.value) : snippet);
          if (argText.includes('false')) {
            reportFinding(
              EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION,
              line,
              1,
              snippet,
              'Eureka instance configured with secure HTTPS port explicitly disabled (setSecurePortEnabled(false)).',
              'Enable secure TLS port: eurekaInstanceConfigBean.setSecurePortEnabled(true).'
            );
          }
        }

        // EUREKA-SEC-004: setUseDnsForFetchingServiceUrls(true)
        if (methodName === 'setUseDnsForFetchingServiceUrls') {
          const arg = node.arguments && node.arguments[0];
          const argText = typeof arg === 'string' ? arg : (arg && arg.value !== undefined ? String(arg.value) : snippet);
          if (argText.includes('true')) {
            reportFinding(
              EUREKA_SECURITY_RULES.UNVALIDATED_DNS_SRV,
              line,
              1,
              snippet,
              'Eureka client configured to fetch service URLs via unvalidated DNS SRV lookups.',
              'Use authenticated, TLS-encrypted service registries or enforce DNSSEC validation for DNS-based discovery.'
            );
          }
        }

        // EUREKA-SEC-003: metadataMap.put(...) with untrusted/dynamic parameters
        if (methodName === 'put' || methodName === 'setMetadata') {
          const caller = node.target || node.caller || '';
          const callerStr = typeof caller === 'string' ? caller : (caller.name || '');
          if (callerStr.includes('metadata') || callerStr.includes('Metadata') || snippet.includes('getMetadata()') || snippet.includes('metadataMap')) {
            const hasDynamicArg = (node.arguments || []).some(a => {
              const str = typeof a === 'string' ? a : (a.name || a.value || '');
              return dynamicVars.has(String(str)) || dynamicParams.has(String(str)) || /param|req|request|header|input|user|query/i.test(String(str));
            });
            if (hasDynamicArg || snippet.match(/getMetadata\(\)\.put\([^,]+,\s*(?:request|req|param|input|header|custom)/i)) {
              reportFinding(
                EUREKA_SECURITY_RULES.METADATA_INJECTION,
                line,
                1,
                snippet,
                'Dynamic untrusted parameter inserted into Eureka/Consul instance metadata map without sanitization.',
                'Strictly sanitize and whitelist allowed metadata keys and values before publishing to service discovery.'
              );
            }
          }
        }
      }

      // Check ObjectCreation: new ConsulClient("localhost", 8500) without token
      if (node.type === 'NewClass' || node.type === 'NEW_CLASS' || node.type === 'ObjectCreation' || node.type === 'NewExpression') {
        const typeName = node.className || node.target || node.name || '';
        const line = node.line || 1;
        const snippet = lines[line - 1]?.trim() || '';

        if (typeName === 'ConsulClient' || snippet.includes('new ConsulClient(')) {
          const args = node.arguments || [];
          // Typically: new ConsulClient(host, port) without ACL token, or 1/2 args instead of passing token
          if (args.length <= 2 && !snippet.includes('token') && !snippet.includes('Token')) {
            reportFinding(
              EUREKA_SECURITY_RULES.UNAUTHENTICATED_REGISTRY,
              line,
              1,
              snippet,
              'ConsulClient initialized without explicit ACL token authentication.',
              'Provide an authenticated Consul ACL token via ConsulClient(agent, token) or set spring.cloud.consul.discovery.acl-token.'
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
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    visit(ast);

    // Regex fallback for cleartext Eureka URLs in code strings
    if (cleanCode.includes('/eureka') || cleanCode.includes('defaultZone') || cleanCode.includes('serviceUrl')) {
      const match = cleanCode.match(/["'](http:\/\/[^"'@\s]*\/eureka[^"'@\s]*)["']/i);
      if (match && !match[1].includes('@')) {
        const line = lines.findIndex(l => l.includes(match[1])) + 1 || 1;
        reportFinding(
          EUREKA_SECURITY_RULES.UNAUTHENTICATED_REGISTRY,
          line,
          1,
          lines[line - 1]?.trim() || match[0],
          `Cleartext unauthenticated Eureka defaultZone URL detected: "${match[1]}".`,
          'Protect the Eureka registry with Basic/OAuth2 authentication (e.g. https://user:password@eureka-host:8761/eureka/).'
        );
      }
    }

    return findings;
  }

  /**
   * Audit Java/Kotlin source directly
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
   * Audit configuration files (application.properties, application.yml, bootstrap.yml)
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

      // EUREKA-SEC-001: Unauthenticated Eureka defaultZone or Consul missing ACL
      if (
        (trimmed.includes('eureka.client.serviceUrl.defaultZone') ||
         trimmed.includes('eureka.client.service-url.default-zone') ||
         trimmed.includes('defaultZone:') ||
         trimmed.includes('default-zone:')) &&
        (trimmed.includes('http://') || trimmed.includes('https://'))
      ) {
        // Check if credentials exist: user:password@
        const hasAuth = /https?:\/\/[^:@\s]+:[^:@\s]+@/.test(trimmed) || trimmed.includes('${');
        if (!hasAuth && trimmed.includes('http://')) {
          findings.push({
            ruleId: EUREKA_SECURITY_RULES.UNAUTHENTICATED_REGISTRY.ruleId,
            cwe: EUREKA_SECURITY_RULES.UNAUTHENTICATED_REGISTRY.cwe,
            name: EUREKA_SECURITY_RULES.UNAUTHENTICATED_REGISTRY.name,
            severity: EUREKA_SECURITY_RULES.UNAUTHENTICATED_REGISTRY.severity,
            filename: relPath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Eureka defaultZone URL is configured without authentication credentials over cleartext HTTP.',
            remediation: 'Configure secure authenticated credentials and HTTPS for defaultZone: https://user:secret@eureka-server/eureka/.'
          });
        }
      }

      // Consul ACL token check
      if (
        (trimmed.includes('spring.cloud.consul.discovery.acl-token') || trimmed.includes('acl-token:')) &&
        (trimmed.endsWith('=""') || trimmed.endsWith("=''") || trimmed.endsWith(': null') || trimmed.endsWith(': ""') || trimmed.endsWith(':') || trimmed.includes('none'))
      ) {
        findings.push({
          ruleId: EUREKA_SECURITY_RULES.UNAUTHENTICATED_REGISTRY.ruleId,
          cwe: EUREKA_SECURITY_RULES.UNAUTHENTICATED_REGISTRY.cwe,
          name: EUREKA_SECURITY_RULES.UNAUTHENTICATED_REGISTRY.name,
          severity: EUREKA_SECURITY_RULES.UNAUTHENTICATED_REGISTRY.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Consul discovery ACL token is empty or unconfigured, permitting unauthorized service registration.',
          remediation: 'Set a valid secure Consul ACL token via spring.cloud.consul.discovery.acl-token=${CONSUL_ACL_TOKEN}.'
        });
      }

      // EUREKA-SEC-002: nonSecurePortEnabled=true or securePortEnabled=false or scheme=http
      if (
        (trimmed.includes('eureka.instance.nonSecurePortEnabled') ||
         trimmed.includes('eureka.instance.non-secure-port-enabled') ||
         trimmed.includes('non-secure-port-enabled:') ||
         trimmed.includes('nonSecurePortEnabled:')) &&
        (trimmed.includes('true'))
      ) {
        findings.push({
          ruleId: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.ruleId,
          cwe: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.cwe,
          name: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.name,
          severity: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Eureka instance nonSecurePortEnabled is set to true, exposing cleartext discovery endpoint.',
          remediation: 'Disable non-secure port: eureka.instance.non-secure-port-enabled=false and enable securePortEnabled=true.'
        });
      }

      if (
        (trimmed.includes('eureka.instance.securePortEnabled') ||
         trimmed.includes('eureka.instance.secure-port-enabled') ||
         trimmed.includes('secure-port-enabled:') ||
         trimmed.includes('securePortEnabled:')) &&
        (trimmed.includes('false'))
      ) {
        findings.push({
          ruleId: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.ruleId,
          cwe: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.cwe,
          name: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.name,
          severity: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Eureka instance securePortEnabled is explicitly disabled.',
          remediation: 'Set eureka.instance.secure-port-enabled=true to mandate TLS encryption.'
        });
      }

      if (
        (trimmed.includes('spring.cloud.consul.discovery.scheme') || trimmed.includes('scheme:')) &&
        (trimmed.includes('http') && !trimmed.includes('https'))
      ) {
        findings.push({
          ruleId: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.ruleId,
          cwe: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.cwe,
          name: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.name,
          severity: EUREKA_SECURITY_RULES.MISSING_MTLS_ENCRYPTION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Consul discovery scheme is set to cleartext http instead of https.',
          remediation: 'Set spring.cloud.consul.discovery.scheme=https and configure TLS certificates.'
        });
      }

      // EUREKA-SEC-004: useDnsForFetchingServiceUrls=true
      if (
        (trimmed.includes('eureka.client.useDnsForFetchingServiceUrls') ||
         trimmed.includes('eureka.client.use-dns-for-fetching-service-urls') ||
         trimmed.includes('use-dns-for-fetching-service-urls:') ||
         trimmed.includes('useDnsForFetchingServiceUrls:')) &&
        (trimmed.includes('true'))
      ) {
        findings.push({
          ruleId: EUREKA_SECURITY_RULES.UNVALIDATED_DNS_SRV.ruleId,
          cwe: EUREKA_SECURITY_RULES.UNVALIDATED_DNS_SRV.cwe,
          name: EUREKA_SECURITY_RULES.UNVALIDATED_DNS_SRV.name,
          severity: EUREKA_SECURITY_RULES.UNVALIDATED_DNS_SRV.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Eureka DNS resolution enabled (useDnsForFetchingServiceUrls=true) without cryptographic validation.',
          remediation: 'Ensure DNS lookups are secured with DNSSEC or specify explicit TLS registry endpoints in defaultZone.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit single file by path (Java, Kotlin, or configuration file)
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
   * Export Eureka Security Audit Report in JSON or Markdown format
   */
  exportEurekaReport(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 'eureka-security-verifier',
      version: '3.6.0',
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
      let md = `# Netflix Eureka & Spring Cloud Consul Service Discovery Security Audit Report\n\n`;
      md += `**Generated**: ${reportData.timestamp}\n`;
      md += `**Total Findings**: ${reportData.summary.totalFindings} (High: ${reportData.summary.high}, Medium: ${reportData.summary.medium})\n\n`;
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
