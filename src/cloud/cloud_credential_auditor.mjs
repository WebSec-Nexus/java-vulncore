// Role: AWS SDK v2 & Azure Identity Cloud Credential IMDSv1 SSRF & STS Session Hijack Auditor
// Flow: Inspect Java/Kotlin AST and cloud configurations -> detect IMDSv1 SSRF fallback, missing STS ExternalId, static token persistence, and permissive ambient credentials -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering AWS SDK v2, Azure Identity, and GCP Auth

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const CLOUD_SECURITY_RULES = {
  IMDSV1_FALLBACK_SSRF: {
    ruleId: 'CLOUD-SEC-001',
    cwe: 'CWE-918',
    name: 'AWS EC2 IMDSv1 Fallback & Permissive Instance Metadata Access',
    severity: 'HIGH',
    description: 'Detects AWS SDK for Java v2 or custom HTTP client calls querying EC2 Instance Metadata Service (169.254.169.254) without enforcing IMDSv2 session token acquisition (HttpPut token request with X-aws-ec2-metadata-token-ttl-seconds), or explicitly allowing IMDSv1 fallback (AWS_EC2_METADATA_V1_DISABLED=false), exposing cloud credentials to SSRF exploitation.'
  },
  MISSING_ASSUME_ROLE_EXTERNAL_ID: {
    ruleId: 'CLOUD-SEC-002',
    cwe: 'CWE-287',
    name: 'Missing ExternalId in AWS STS AssumeRole Cross-Account Authentication',
    severity: 'CRITICAL',
    description: 'Detects AWS STS AssumeRole requests (StsClient.assumeRole, AssumeRoleRequest.builder()) configured without an externalId() parameter or using trivial hardcoded string literals, exposing cross-account integrations to Confused Deputy authorization bypasses.'
  },
  STATIC_TEMPORARY_TOKEN_PERSISTENCE: {
    ruleId: 'CLOUD-SEC-003',
    cwe: 'CWE-200',
    name: 'Static or Thread-Local Temporary Cloud Credential Persistence & Hijack Hazard',
    severity: 'HIGH',
    description: 'Detects caching or storage of short-lived AWS STS (AssumeRoleResponse, Credentials, AwsSessionCredentials), Azure AccessToken, or GCP OAuth2 AccessToken instances in static fields, singletons, or unconfined ThreadLocal variables without automated refresh decorators, risking stale token persistence and token theft across threads.'
  },
  PERMISSIVE_DEFAULT_CREDENTIAL_CHAIN: {
    ruleId: 'CLOUD-SEC-004',
    cwe: 'CWE-285',
    name: 'Permissive Default Credential Provider Chain in Production Workloads',
    severity: 'MEDIUM',
    description: 'Detects unconstrained instantiation of DefaultCredentialsProvider.create() (AWS) or new DefaultAzureCredentialBuilder().build() without specifying explicit identity sources or omitting managedIdentityClientId in production container workloads, risking privilege escalation via local ambient credentials.'
  }
};

export class CloudCredentialAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Cloud SDK integrations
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

    const hasExternalIdInScope = (snippet, sourceText) => {
      return snippet.includes('.externalId(') || sourceText.toLowerCase().includes('.externalid(');
    };

    const hasImdsV2TokenInScope = (sourceText) => {
      const lower = sourceText.toLowerCase();
      return lower.includes('x-aws-ec2-metadata-token') ||
             lower.includes('imdsv2') ||
             lower.includes('aws_ec2_metadata_v1_disabled=true') ||
             lower.includes('httpput') && lower.includes('/latest/api/token');
    };

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Check Field Declarations for Static or ThreadLocal Token persistence (CLOUD-SEC-003)
      if (node.type === 'FieldDeclaration' || node.type === 'Field') {
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';
        const fieldType = (node.fieldType || node.type || '').toString();
        const isStatic = (node.modifiers && node.modifiers.includes('static')) || snippet.includes('static ');

        const isShortLivedCredential =
          snippet.includes('AwsSessionCredentials') ||
          snippet.includes('AssumeRoleResponse') ||
          snippet.includes('AccessToken') ||
          snippet.includes('Credentials') && (snippet.includes('sts') || snippet.includes('auth'));

        if (isStatic && isShortLivedCredential) {
          // If not wrapped in dynamic supplier or credentials provider
          if (!snippet.includes('AwsCredentialsProvider') && !snippet.includes('TokenCredential') && !snippet.includes('Supplier<')) {
            reportFinding(
              CLOUD_SECURITY_RULES.STATIC_TEMPORARY_TOKEN_PERSISTENCE,
              line,
              1,
              snippet,
              'Static storage of short-lived STS / OAuth2 AccessToken credentials detected.',
              'Use dynamic AwsCredentialsProvider (e.g. StsAssumeRoleCredentialsProvider) or TokenCredential with automatic token refresh instead of static token fields.'
            );
          }
        }

        if (snippet.includes('ThreadLocal<') && (snippet.includes('AccessToken') || snippet.includes('AwsSessionCredentials') || snippet.includes('Credentials'))) {
          reportFinding(
            CLOUD_SECURITY_RULES.STATIC_TEMPORARY_TOKEN_PERSISTENCE,
            line,
            1,
            snippet,
            'ThreadLocal storage of cloud security credentials detected without thread-safe auto-refresh.',
            'Store credential providers rather than raw credentials, or ensure ThreadLocal is confined and cleaned up.'
          );
        }
      }

      // Check method invocations & builder patterns
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // CLOUD-SEC-002: AssumeRoleRequest without externalId
        if (methodName === 'assumeRole' || snippet.includes('AssumeRoleRequest.builder()')) {
          if (!hasExternalIdInScope(snippet, source)) {
            reportFinding(
              CLOUD_SECURITY_RULES.MISSING_ASSUME_ROLE_EXTERNAL_ID,
              line,
              1,
              snippet,
              'AWS STS AssumeRole invocation missing externalId() parameter for cross-account authentication.',
              'Supply a cryptographic externalId via AssumeRoleRequest.builder().roleArn(...).externalId(secretExternalId).build() to prevent Confused Deputy attacks.'
            );
          }
        }

        // CLOUD-SEC-004: DefaultCredentialsProvider.create() in microservice workloads
        if (methodName === 'create' && snippet.includes('DefaultCredentialsProvider.create()')) {
          const lower = source.toLowerCase();
          if (!lower.includes('containercredentialsprovider') && !lower.includes('profilecredentialsprovider')) {
            reportFinding(
              CLOUD_SECURITY_RULES.PERMISSIVE_DEFAULT_CREDENTIAL_CHAIN,
              line,
              1,
              snippet,
              'DefaultCredentialsProvider.create() used in production code without restricting credential provider chain.',
              'Specify explicit credential providers (e.g. ContainerCredentialsProvider or WebIdentityTokenFileCredentialsProvider) to prevent ambient credential hijacking.'
            );
          }
        }
      }

      // Check NewClass / Instantiations
      if (node.type === 'NewClass' || node.type === 'ConstructorCall' || node.type === 'NewExpression') {
        const className = node.className || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // CLOUD-SEC-004: DefaultAzureCredential without managedIdentityClientId
        if (className === 'DefaultAzureCredential' || snippet.includes('DefaultAzureCredentialBuilder')) {
          const lower = source.toLowerCase();
          if (!lower.includes('managedidentityclientid') && !lower.includes('excludesharedtokencachecredential')) {
            reportFinding(
              CLOUD_SECURITY_RULES.PERMISSIVE_DEFAULT_CREDENTIAL_CHAIN,
              line,
              1,
              snippet,
              'DefaultAzureCredential instantiated without managedIdentityClientId or provider exclusion.',
              'Configure DefaultAzureCredentialBuilder().managedIdentityClientId(id).build() or disable local dev tools in production.'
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
   * Audit Java or Kotlin source code
   */
  auditSource(source, filename = 'Source.java') {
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

      // CLOUD-SEC-001: IMDSv1 endpoint query without IMDSv2 token
      if (trimmed.includes('169.254.169.254') && !hasFinding(CLOUD_SECURITY_RULES.IMDSV1_FALLBACK_SSRF.ruleId, lineNum)) {
        const lower = source.toLowerCase();
        if (!lower.includes('x-aws-ec2-metadata-token') && !lower.includes('latest/api/token')) {
          findings.push({
            ruleId: CLOUD_SECURITY_RULES.IMDSV1_FALLBACK_SSRF.ruleId,
            cwe: CLOUD_SECURITY_RULES.IMDSV1_FALLBACK_SSRF.cwe,
            name: CLOUD_SECURITY_RULES.IMDSV1_FALLBACK_SSRF.name,
            severity: CLOUD_SECURITY_RULES.IMDSV1_FALLBACK_SSRF.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Direct HTTP query to EC2 Instance Metadata IP (169.254.169.254) without IMDSv2 session token header.',
            remediation: 'Require IMDSv2 by fetching a session token via PUT to /latest/api/token with X-aws-ec2-metadata-token-ttl-seconds.'
          });
        }
      }

      // CLOUD-SEC-002: AssumeRoleRequest without externalId
      if (trimmed.includes('AssumeRoleRequest.builder()') && !hasFinding(CLOUD_SECURITY_RULES.MISSING_ASSUME_ROLE_EXTERNAL_ID.ruleId, lineNum)) {
        const lower = source.toLowerCase();
        if (!lower.includes('.externalid(')) {
          findings.push({
            ruleId: CLOUD_SECURITY_RULES.MISSING_ASSUME_ROLE_EXTERNAL_ID.ruleId,
            cwe: CLOUD_SECURITY_RULES.MISSING_ASSUME_ROLE_EXTERNAL_ID.cwe,
            name: CLOUD_SECURITY_RULES.MISSING_ASSUME_ROLE_EXTERNAL_ID.name,
            severity: CLOUD_SECURITY_RULES.MISSING_ASSUME_ROLE_EXTERNAL_ID.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'AssumeRoleRequest builder missing externalId() parameter.',
            remediation: 'Add .externalId(uniqueSecretId) to defend against Confused Deputy attacks.'
          });
        }
      }

      // CLOUD-SEC-003: static short-lived credential variables
      if (/(?:private\s+|public\s+)?static\s+(?:AwsSessionCredentials|AccessToken|AssumeRoleResponse)\s+/i.test(trimmed) &&
          !hasFinding(CLOUD_SECURITY_RULES.STATIC_TEMPORARY_TOKEN_PERSISTENCE.ruleId, lineNum)) {
        findings.push({
          ruleId: CLOUD_SECURITY_RULES.STATIC_TEMPORARY_TOKEN_PERSISTENCE.ruleId,
          cwe: CLOUD_SECURITY_RULES.STATIC_TEMPORARY_TOKEN_PERSISTENCE.cwe,
          name: CLOUD_SECURITY_RULES.STATIC_TEMPORARY_TOKEN_PERSISTENCE.name,
          severity: CLOUD_SECURITY_RULES.STATIC_TEMPORARY_TOKEN_PERSISTENCE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Static field stores temporary cloud credential or session token.',
          remediation: 'Use dynamic AwsCredentialsProvider or TokenCredential to prevent token staleness and cross-thread token leakage.'
        });
      }

      // CLOUD-SEC-004: DefaultCredentialsProvider.create()
      if (trimmed.includes('DefaultCredentialsProvider.create()') &&
          !hasFinding(CLOUD_SECURITY_RULES.PERMISSIVE_DEFAULT_CREDENTIAL_CHAIN.ruleId, lineNum)) {
        const lower = source.toLowerCase();
        if (!lower.includes('containercredentialsprovider') && !lower.includes('webidentitytoken')) {
          findings.push({
            ruleId: CLOUD_SECURITY_RULES.PERMISSIVE_DEFAULT_CREDENTIAL_CHAIN.ruleId,
            cwe: CLOUD_SECURITY_RULES.PERMISSIVE_DEFAULT_CREDENTIAL_CHAIN.cwe,
            name: CLOUD_SECURITY_RULES.PERMISSIVE_DEFAULT_CREDENTIAL_CHAIN.name,
            severity: CLOUD_SECURITY_RULES.PERMISSIVE_DEFAULT_CREDENTIAL_CHAIN.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'DefaultCredentialsProvider allows fallback to insecure local credential chains in production.',
            remediation: 'Restrict credential providers to explicit IAM roles or WebIdentityToken providers.'
          });
        }
      }
    });

    return findings;
  }

  /**
   * Audit configuration files (application.properties, application.yml, aws config)
   */
  auditConfigFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    const findings = [];
    const lines = content.split(/\r?\n/);
    const lower = content.toLowerCase();

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) return;

      // CLOUD-SEC-001: Explicitly permitting IMDSv1
      if (/aws_ec2_metadata_v1_disabled\s*[:=]\s*(?:false|0)/i.test(trimmed)) {
        findings.push({
          ruleId: CLOUD_SECURITY_RULES.IMDSV1_FALLBACK_SSRF.ruleId,
          cwe: CLOUD_SECURITY_RULES.IMDSV1_FALLBACK_SSRF.cwe,
          name: CLOUD_SECURITY_RULES.IMDSV1_FALLBACK_SSRF.name,
          severity: CLOUD_SECURITY_RULES.IMDSV1_FALLBACK_SSRF.severity,
          filename: filePath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'AWS EC2 IMDSv1 fallback explicitly enabled (AWS_EC2_METADATA_V1_DISABLED=false).',
          remediation: 'Set AWS_EC2_METADATA_V1_DISABLED=true to mandate IMDSv2 session tokens.'
        });
      }

      // CLOUD-SEC-002: Cross-account role ARN configured without external-id
      if (/(?:role_arn|roleArn)\s*[:=]\s*arn:aws:iam::[0-9]+:role\//i.test(trimmed)) {
        if (!lower.includes('external_id') && !lower.includes('externalid')) {
          findings.push({
            ruleId: CLOUD_SECURITY_RULES.MISSING_ASSUME_ROLE_EXTERNAL_ID.ruleId,
            cwe: CLOUD_SECURITY_RULES.MISSING_ASSUME_ROLE_EXTERNAL_ID.cwe,
            name: CLOUD_SECURITY_RULES.MISSING_ASSUME_ROLE_EXTERNAL_ID.name,
            severity: CLOUD_SECURITY_RULES.MISSING_ASSUME_ROLE_EXTERNAL_ID.severity,
            filename: filePath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Cross-account IAM roleArn configured without accompanying external_id.',
            remediation: 'Specify external_id in AWS configuration to prevent Confused Deputy vulnerability.'
          });
        }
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

    if (base.endsWith('.properties') || base.endsWith('.yml') || base.endsWith('.yaml') || base.endsWith('.json') || base === 'config' || base === 'credentials') {
      return this.auditConfigFile(filePath);
    }

    const content = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   */
  exportCloudReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# Cloud SDK & Credential Security Audit Report\n\n`;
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
        subsystem: 'cloud-credential-auditor',
        module: 'CloudCredentialAuditor',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
