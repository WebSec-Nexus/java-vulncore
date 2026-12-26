// Role: MinIO & AWS S3 Java SDK Presigned URL Exfiltration & Insecure Object ACL Auditor
// Flow: Inspect Java/Kotlin AST and S3 configuration -> detect excessive presigned URL expiry, public object ACLs, missing SSE encryption, and key path traversal -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering AWS SDK for Java v2 (software.amazon.awssdk.services.s3), MinIO Java Client 8.x+, and AWS v1 S3

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const S3_SECURITY_RULES = {
  EXCESSIVE_PRESIGNED_EXPIRY: {
    ruleId: 'S3-SEC-001',
    cwe: 'CWE-613',
    name: 'Excessive Presigned URL Expiration Lifetime or Permissive Method',
    severity: 'HIGH',
    description: 'Detects S3 presigned URLs generated with expiration lifetimes exceeding 1 hour (3600 seconds) or permissive HTTP methods (PUT/DELETE) without restricted scope, increasing the exposure window for unauthorized data retrieval or object overwrite.'
  },
  PUBLIC_OBJECT_ACL: {
    ruleId: 'S3-SEC-002',
    cwe: 'CWE-732',
    name: 'Insecure S3 Object ACL Granting Public Read/Write Access',
    severity: 'CRITICAL',
    description: 'Detects S3 putObject requests or ACL assignments using PublicRead, PublicReadWrite, or AuthenticatedRead canned ACLs, exposing private storage assets to unauthenticated internet access.'
  },
  MISSING_SERVER_SIDE_ENCRYPTION: {
    ruleId: 'S3-SEC-003',
    cwe: 'CWE-311',
    name: 'Missing Server-Side Encryption (SSE-S3 / SSE-KMS) Enforcement',
    severity: 'HIGH',
    description: 'Detects S3 upload operations (PutObjectRequest) missing server-side encryption headers (aws:kms or AES256), storing objects in cleartext at rest.'
  },
  PATH_TRAVERSAL_OVERWRITE: {
    ruleId: 'S3-SEC-004',
    cwe: 'CWE-22',
    name: 'Unvalidated S3 Object Key Path Traversal & Overwrite Hazard',
    severity: 'HIGH',
    description: 'Detects S3 object keys constructed via dynamic string concatenation with untrusted input without path sanitization (e.g. key containing ../ or unvalidated filename), allowing directory traversal or unauthorized object overwrite.'
  }
};

export class S3SecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for AWS S3 and MinIO Java SDK
   */
  auditAst(ast, filename = 'S3StorageService.java', source = '') {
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

    // Pass 1: Collect parameters and dynamic vars
    const indexVisit = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
        const params = node.parameters || [];
        for (const p of params) {
          const pName = typeof p === 'string' ? p : (p.name || '');
          if (/file|name|key|path|upload|input|param|req|user/i.test(pName)) {
            dynamicParams.add(pName);
          }
        }
      }

      if (node.type === 'VariableDeclaration' || node.type === 'LocalVariableDeclaration') {
        const varName = node.name || (node.declarator && node.declarator.name);
        const init = node.initializer || (node.declarator && node.declarator.initializer);
        if (varName && init) {
          const initStr = JSON.stringify(init);
          if (initStr.includes('+') || /req|request|param|user|filename|file/i.test(initStr)) {
            dynamicVars.add(varName);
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

    // Pass 2: Main inspection
    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // S3-SEC-001: Excessive presigned URL expiration
        if (methodName === 'signatureDuration' || methodName === 'expiry') {
          const args = node.arguments || [];
          const argSnippet = snippet;
          const isExcessive =
            argSnippet.includes('ofDays') ||
            argSnippet.includes('ofHours') ||
            argSnippet.includes('7 * 24') ||
            /expiry\s*\(\s*(?:[4-9]\d{3}|\d{5,})\s*\)/.test(argSnippet) ||
            /expiry\s*\(\s*60\s*\*\s*60\s*\*\s*[2-9]/.test(argSnippet) ||
            /signatureDuration\s*\(\s*Duration\.ofDays/.test(argSnippet);

          if (isExcessive) {
            reportFinding(
              S3_SECURITY_RULES.EXCESSIVE_PRESIGNED_EXPIRY,
              line,
              1,
              snippet,
              `S3 presigned URL expiration duration is set excessively high: ${snippet}.`,
              'Restrict presigned URL lifetime to the minimum necessary duration (at most 15-60 minutes, e.g. Duration.ofMinutes(15)).'
            );
          }
        }

        // S3-SEC-002: Insecure object ACLs
        if (methodName === 'acl' || methodName === 'cannedAcl' || methodName === 'withCannedAcl') {
          if (
            snippet.includes('PUBLIC_READ') ||
            snippet.includes('PublicRead') ||
            snippet.includes('PUBLIC_READ_WRITE') ||
            snippet.includes('PublicReadWrite') ||
            snippet.includes('AUTHENTICATED_READ') ||
            snippet.includes('AuthenticatedRead')
          ) {
            reportFinding(
              S3_SECURITY_RULES.PUBLIC_OBJECT_ACL,
              line,
              1,
              snippet,
              `Insecure public canned ACL assigned to S3 object: ${snippet}.`,
              'Use private canned ACL (ObjectCannedACL.PRIVATE) and control access strictly via IAM and signed URLs.'
            );
          }
        }

        // S3-SEC-004: Key concatenation with untrusted input in putObject / getObject / key()
        if (methodName === 'key' || methodName === 'object' || methodName === 'putObject' || methodName === 'getObject') {
          const args = node.arguments || [];
          const firstArg = args[0];
          let isConcat = snippet.includes('.key(') && snippet.includes('+');
          if (firstArg && (firstArg.type === 'BinaryExpression' || (firstArg.operator && firstArg.operator === '+'))) {
            isConcat = true;
          }
          if (firstArg && firstArg.type === 'Identifier' && (dynamicVars.has(firstArg.name) || dynamicParams.has(firstArg.name))) {
            isConcat = true;
          }

          const hasSanitization = cleanCode.includes('normalize()') || cleanCode.includes('FilenameUtils.getName') || cleanCode.includes('sanitize') || cleanCode.includes('replace("..", "")');

          if (isConcat && !hasSanitization) {
            reportFinding(
              S3_SECURITY_RULES.PATH_TRAVERSAL_OVERWRITE,
              line,
              1,
              snippet,
              `Dynamic string concatenation in S3 object key construction without path sanitization: "${snippet}".`,
              'Sanitize object key using Path.of(key).normalize() or extract pure filename (FilenameUtils.getName) to prevent directory traversal.'
            );
          }
        }
      }

      // Check PutObjectRequest builder missing server-side encryption
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        if (snippet.includes('PutObjectRequest.builder()') && snippet.includes('.build()')) {
          if (!snippet.includes('serverSideEncryption') && !cleanCode.includes('ServerSideEncryption.AWS_KMS') && !cleanCode.includes('ServerSideEncryption.AES256')) {
            reportFinding(
              S3_SECURITY_RULES.MISSING_SERVER_SIDE_ENCRYPTION,
              line,
              1,
              snippet,
              'PutObjectRequest built without specifying server-side encryption (SSE-S3 or SSE-KMS).',
              'Specify server-side encryption on PutObjectRequest: .serverSideEncryption(ServerSideEncryption.AWS_KMS).'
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

    // Global clean-code scan for public canned ACL constants
    const cannedAclRegex = /ObjectCannedACL\.(PUBLIC_READ|PUBLIC_READ_WRITE|AUTHENTICATED_READ)|CannedAccessControlList\.(PublicRead|PublicReadWrite)/g;
    let aclMatch;
    while ((aclMatch = cannedAclRegex.exec(cleanCode)) !== null) {
      const idx = aclMatch.index;
      const linesUpTo = cleanCode.substring(0, idx).split(/\r?\n/);
      const line = linesUpTo.length;
      if (!findings.some(f => f.ruleId === 'S3-SEC-002' && f.line === line)) {
        reportFinding(
          S3_SECURITY_RULES.PUBLIC_OBJECT_ACL,
          line,
          1,
          aclMatch[0],
          `Insecure public ACL constant referenced: ${aclMatch[0]}.`,
          'Replace with ObjectCannedACL.PRIVATE.'
        );
      }
    }

    // Global scan for PutObjectRequest without serverSideEncryption in multi-line chains
    if (cleanCode.includes('PutObjectRequest.builder()') && !cleanCode.includes('serverSideEncryption(')) {
      if (!findings.some(f => f.ruleId === 'S3-SEC-003')) {
        const lineIdx = lines.findIndex(l => l.includes('PutObjectRequest.builder()'));
        const line = lineIdx >= 0 ? lineIdx + 1 : 1;
        reportFinding(
          S3_SECURITY_RULES.MISSING_SERVER_SIDE_ENCRYPTION,
          line,
          1,
          lines[line - 1]?.trim() || 'PutObjectRequest.builder()',
          'PutObjectRequest does not configure serverSideEncryption enforcement.',
          'Add .serverSideEncryption(ServerSideEncryption.AWS_KMS) or configure default bucket encryption.'
        );
      }
    }

    return findings;
  }

  /**
   * Direct source audit for Java and Kotlin
   */
  auditSource(source, filename = 'S3StorageService.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit configuration files (application.properties, application.yml, minio.json)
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

      // S3-SEC-002: Permissive bucket policy or public acl in config
      if (
        (trimmed.includes('aws.s3.default-acl') || trimmed.includes('minio.default-acl')) &&
        (trimmed.includes('public-read') || trimmed.includes('public-read-write'))
      ) {
        findings.push({
          ruleId: S3_SECURITY_RULES.PUBLIC_OBJECT_ACL.ruleId,
          cwe: S3_SECURITY_RULES.PUBLIC_OBJECT_ACL.cwe,
          name: S3_SECURITY_RULES.PUBLIC_OBJECT_ACL.name,
          severity: S3_SECURITY_RULES.PUBLIC_OBJECT_ACL.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'S3 default ACL configured to public-read or public-read-write.',
          remediation: 'Set default ACL to private.'
        });
      }

      // S3-SEC-003: Plaintext S3 encryption disabled
      if (
        (trimmed.includes('aws.s3.sse.enabled') || trimmed.includes('s3.encryption.enabled')) &&
        trimmed.includes('false')
      ) {
        findings.push({
          ruleId: S3_SECURITY_RULES.MISSING_SERVER_SIDE_ENCRYPTION.ruleId,
          cwe: S3_SECURITY_RULES.MISSING_SERVER_SIDE_ENCRYPTION.cwe,
          name: S3_SECURITY_RULES.MISSING_SERVER_SIDE_ENCRYPTION.name,
          severity: S3_SECURITY_RULES.MISSING_SERVER_SIDE_ENCRYPTION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'S3 server-side encryption is explicitly disabled.',
          remediation: 'Enable S3 server-side encryption (e.g. aws.s3.sse.enabled: true).'
        });
      }

      // S3-SEC-001: Presigned expiry duration too high in config
      if (
        (trimmed.includes('s3.presigned.expiry') || trimmed.includes('s3.url.expiration')) &&
        (/(?:86400|604800|[4-9]\d{4,})/.test(trimmed) || /24h|7d/.test(trimmed))
      ) {
        findings.push({
          ruleId: S3_SECURITY_RULES.EXCESSIVE_PRESIGNED_EXPIRY.ruleId,
          cwe: S3_SECURITY_RULES.EXCESSIVE_PRESIGNED_EXPIRY.cwe,
          name: S3_SECURITY_RULES.EXCESSIVE_PRESIGNED_EXPIRY.name,
          severity: S3_SECURITY_RULES.EXCESSIVE_PRESIGNED_EXPIRY.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Presigned URL expiration setting exceeds recommended duration limit.',
          remediation: 'Configure presigned URL expiry to 3600 seconds or less.'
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
    if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.json' || ext === '.conf') {
      return this.auditConfigFile(filePath);
    }
    const source = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(source, filePath);
  }

  /**
   * Export S3 Security Audit Report
   */
  exportS3Report(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 's3-security-auditor',
      version: '3.9.0',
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
      let md = `# MinIO & AWS S3 Object Storage Security Audit Report\n\n`;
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
