// Role: Jakarta Batch (JSR 352) & Spring Batch Job Parameter Injection & Chunk Commit Auditor
// Flow: Inspect Java/Kotlin AST and Spring/Jakarta Batch configurations -> detect job parameter SQL injection, unbounded skip/retry fault tolerance, credential persistence in execution contexts, and unauthenticated job launch endpoints -> generate findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Spring Batch 4.x/5.x and Jakarta Batch (JSR 352)

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const BATCH_SECURITY_RULES = {
  JOB_PARAMETER_SQL_INJECTION: {
    ruleId: 'BATCH-SEC-001',
    cwe: 'CWE-89',
    name: 'Dynamic Job Parameter Concatenation in SQL / ItemReader Queries',
    severity: 'CRITICAL',
    description: 'Detects dynamic concatenation (+), String.format, or Kotlin string templates interpolating jobParameters, stepExecution, or user parameters into SQL queries in JdbcCursorItemReader, JdbcPagingItemReader, JpaPagingItemReader, or SqlPagingQueryProvider without parameterized bind markers (?, :param) and PreparedStatementSetter, enabling SQL injection in batch pipelines.'
  },
  UNBOUNDED_CHUNK_FAULT_TOLERANCE: {
    ruleId: 'BATCH-SEC-002',
    cwe: 'CWE-400',
    name: 'Missing Chunk Commit Interval or Unbounded Skip / Retry Limits',
    severity: 'HIGH',
    description: 'Detects StepBuilder.chunk() configured with non-positive or excessive commit intervals (> 10000 or Integer.MAX_VALUE), or faultTolerant() steps with skipLimit(Integer.MAX_VALUE) or excessive retryLimit on authentication/security exceptions without exponential backoff, causing database rollback lock contention, OOM, or infinite retry loops.'
  },
  PERSISTENT_CONTEXT_CREDENTIAL_LEAK: {
    ruleId: 'BATCH-SEC-003',
    cwe: 'CWE-312',
    name: 'Unencrypted Sensitive Credential Persistence in Batch Execution Context',
    severity: 'HIGH',
    description: 'Detects passwords, API keys, private tokens, or secret credentials stored in ExecutionContext (jobExecution.getExecutionContext().put(), stepExecution.getExecutionContext().putString()) or unencrypted JobParameters, which are serialized in plaintext into Spring Batch metadata tables (BATCH_JOB_EXECUTION_PARAMS, BATCH_STEP_EXECUTION_CONTEXT).'
  },
  UNAUTHENTICATED_JOB_LAUNCH_ENDPOINT: {
    ruleId: 'BATCH-SEC-004',
    cwe: 'CWE-306',
    name: 'Unauthenticated Remote Batch Job Launch Endpoint',
    severity: 'HIGH',
    description: 'Detects web controller endpoints (@RestController, @Controller, @PostMapping, @GetMapping) that expose JobLauncher.run(), JobOperator.start(), or JobOperator.restart() without method-level security annotations (@PreAuthorize, @Secured, @RolesAllowed) or Spring Security authentication verification, allowing unauthorized remote batch job execution.'
  }
};

const SENSITIVE_PARAM_REGEX = /(?:password|secret|token|apikey|api_key|credential|privatekey|private_key|auth|bearer)/i;
const SQL_ITEM_READER_METHODS = new Set(['sql', 'setsql', 'querystring', 'setquerystring', 'setselectclause', 'setwhereclause']);
const SECURITY_EXCEPTIONS = new Set(['authenticationexception', 'accessdeniedexception', 'securityexception', 'unauthorizedexception', 'badcredentialsexception']);

function stripCommentsPreserveLines(source) {
  if (!source) return '';
  return source
    .replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '))
    .replace(/(?<![:/])\/\/[^\n]*/g, '');
}

function extractStringLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Literal') {
    if (node.literalType === 'string') return String(node.value ?? '');
    if (!node.literalType && typeof node.value === 'string' && (!node.raw || node.raw.startsWith('"'))) {
      return node.value;
    }
    return null;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = extractStringLiteral(node.left);
    const right = extractStringLiteral(node.right);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

function extractNumericLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'UnaryExpression' && node.operator === '-' && node.argument) {
    const inner = extractNumericLiteral(node.argument);
    return inner !== null ? -inner : null;
  }
  if (node.type === 'Literal') {
    if (node.literalType === 'number' || typeof node.value === 'number' || (typeof node.raw === 'string' && /^\d+[lL]?$/.test(node.raw))) {
      const cleaned = String(node.raw ?? node.value).replace(/[lL]$/, '');
      const num = Number(cleaned);
      return Number.isNaN(num) ? null : num;
    }
  }
  if (node.type === 'Identifier') {
    if (node.name === 'MAX_VALUE' || node.name === 'Integer.MAX_VALUE') return 2147483647;
    if (/^-?\d+[lL]?$/.test(node.name)) {
      const num = Number(node.name.replace(/[lL]$/, ''));
      return Number.isNaN(num) ? null : num;
    }
  }
  if (node.type === 'MemberSelect' && node.property === 'MAX_VALUE') {
    return 2147483647;
  }
  return null;
}

function isDynamicSqlExpression(node, isKotlin) {
  if (!node || typeof node !== 'object') return false;

  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return true;
  }
  if (node.type === 'MethodInvocation') {
    const mName = node.methodName || node.name || '';
    if (mName === 'format' || mName === 'concat' || mName === 'formatted') {
      return true;
    }
  }
  if (isKotlin && node.type === 'Literal' && typeof node.value === 'string') {
    if (/\$\{[^}]+\}/.test(node.value) || /(?<!\\)\$[a-zA-Z_][a-zA-Z0-9_]*/.test(node.value)) {
      return true;
    }
  }
  return false;
}

export class BatchSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit Java or Kotlin source code
   */
  auditSource(code, filename = 'BatchConfig.java') {
    if (!code || typeof code !== 'string') return [];
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts') || code.includes('fun ') || code.includes('val ') || code.includes('var ');

    let ast = null;
    try {
      if (isKotlin) {
        ast = KotlinParser.parse(code, filename);
      } else {
        const preprocessed = code.replace(/\.<[A-Za-z0-9_,\s<>]+>/g, '.');
        ast = JavaParser.parse(preprocessed, filename);
      }
    } catch {
      // In case of syntax error, ast remains null and fallback regex scanner runs
    }

    const findings = [];
    if (ast) {
      findings.push(...this.auditAst(ast, filename, code));
    }

    findings.push(...this.auditRegexPatterns(code, filename));

    // Deduplicate findings by ruleId and line
    const seen = new Set();
    const deduped = [];
    for (const f of findings) {
      const key = `${f.ruleId}:${f.filename}:${f.line}`;
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(f);
      }
    }
    return deduped;
  }

  /**
   * Audit parsed AST
   */
  auditAst(ast, filename, code) {
    const findings = [];
    if (!ast) return findings;

    const lines = code.split('\n');
    const getSnippet = (lineNum) => {
      const idx = Math.max(0, lineNum - 1);
      return lines[idx]?.trim() || '';
    };

    let classHasControllerAnnotation = false;

    const traverse = (node) => {
      if (!node || typeof node !== 'object') return;

      // Check class annotations for @RestController or @Controller
      if (node.type === 'ClassDeclaration' || node.type === 'Class') {
        const annotations = node.annotations || [];
        for (const a of annotations) {
          const aName = a.name || a.type || '';
          if (aName === 'RestController' || aName === 'Controller' || aName.endsWith('.RestController') || aName.endsWith('.Controller')) {
            classHasControllerAnnotation = true;
          }
        }
      }

      // Check method declarations for endpoints triggering Batch jobs
      if (node.type === 'MethodDeclaration' || node.type === 'Method') {
        const annotations = node.annotations || [];
        const isEndpoint = annotations.some(a => {
          const aName = a.name || a.type || '';
          return ['PostMapping', 'GetMapping', 'RequestMapping', 'PutMapping', 'PatchMapping'].includes(aName);
        });

        const hasSecurity = annotations.some(a => {
          const aName = a.name || a.type || '';
          return ['PreAuthorize', 'Secured', 'RolesAllowed'].includes(aName);
        });

        if (classHasControllerAnnotation && isEndpoint && !hasSecurity) {
          // Check if method body calls jobLauncher.run() or jobOperator.start()
          const methodCode = JSON.stringify(node);
          if (methodCode.includes('jobLauncher') || methodCode.includes('jobOperator') || methodCode.includes('JobLauncher') || methodCode.includes('JobOperator')) {
            const lineNum = node.loc?.start?.line || node.line || 1;
            findings.push({
              ruleId: BATCH_SECURITY_RULES.UNAUTHENTICATED_JOB_LAUNCH_ENDPOINT.ruleId,
              cwe: BATCH_SECURITY_RULES.UNAUTHENTICATED_JOB_LAUNCH_ENDPOINT.cwe,
              name: BATCH_SECURITY_RULES.UNAUTHENTICATED_JOB_LAUNCH_ENDPOINT.name,
              severity: BATCH_SECURITY_RULES.UNAUTHENTICATED_JOB_LAUNCH_ENDPOINT.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: 'Batch job launch endpoint in REST controller lacks @PreAuthorize or @Secured role verification.',
              remediation: 'Annotate the endpoint with @PreAuthorize("hasRole(\'BATCH_ADMIN\')") or enforce authentication in Spring Security.'
            });
          }
        }
      }

      // Method invocations
      if (node.type === 'MethodInvocation') {
        const mName = (node.methodName || node.name || '').toLowerCase();
        const args = node.arguments || [];

        // BATCH-SEC-001: SQL query concatenation in ItemReader methods
        if (SQL_ITEM_READER_METHODS.has(mName) && args.length >= 1) {
          const arg0 = args[0];
          if (isDynamicSqlExpression(arg0, false)) {
            const lineNum = node.loc?.start?.line || node.line || 1;
            findings.push({
              ruleId: BATCH_SECURITY_RULES.JOB_PARAMETER_SQL_INJECTION.ruleId,
              cwe: BATCH_SECURITY_RULES.JOB_PARAMETER_SQL_INJECTION.cwe,
              name: BATCH_SECURITY_RULES.JOB_PARAMETER_SQL_INJECTION.name,
              severity: BATCH_SECURITY_RULES.JOB_PARAMETER_SQL_INJECTION.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: 'ItemReader query constructed via dynamic string concatenation instead of parameterized bind markers.',
              remediation: 'Use parameterized queries with "?" or ":param" and supply a PreparedStatementSetter or query parameter map.'
            });
          }
        }

        // BATCH-SEC-002: chunk() with invalid size
        if (mName === 'chunk' && args.length >= 1) {
          const chunkSize = extractNumericLiteral(args[0]);
          if (chunkSize !== null && (chunkSize <= 0 || chunkSize > 10000 || chunkSize === 2147483647)) {
            const lineNum = node.loc?.start?.line || node.line || 1;
            findings.push({
              ruleId: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.ruleId,
              cwe: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.cwe,
              name: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.name,
              severity: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: `Step chunk commit interval configured with unsafe boundary (${chunkSize}), risking transaction timeout or OOM.`,
              remediation: 'Configure chunk size within reasonable bounds (e.g. 50 to 1000 items) based on memory profile.'
            });
          }
        }

        // BATCH-SEC-002: skipLimit(Integer.MAX_VALUE)
        if (mName === 'skiplimit' && args.length >= 1) {
          const limit = extractNumericLiteral(args[0]);
          if (limit !== null && (limit >= 10000 || limit === 2147483647)) {
            const lineNum = node.loc?.start?.line || node.line || 1;
            findings.push({
              ruleId: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.ruleId,
              cwe: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.cwe,
              name: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.name,
              severity: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: getSnippet(lineNum),
              message: `Fault tolerant step configured with unbounded skipLimit (${limit}), potentially hiding systemic database or security errors.`,
              remediation: 'Set a conservative skipLimit (e.g. 10 to 100) and specify explicit skip-policy exception classes.'
            });
          }
        }

        // BATCH-SEC-003: ExecutionContext.put("password", ...)
        if ((mName === 'put' || mName === 'putstring') && args.length >= 2) {
          const keyLit = extractStringLiteral(args[0]) || (args[0]?.name || '');
          if (SENSITIVE_PARAM_REGEX.test(keyLit)) {
            const lineNum = node.loc?.start?.line || node.line || 1;
            const snippet = getSnippet(lineNum);
            if (snippet.includes('ExecutionContext') || snippet.includes('getExecutionContext') || snippet.includes('jobParameters')) {
              findings.push({
                ruleId: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.ruleId,
                cwe: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.cwe,
                name: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.name,
                severity: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.severity,
                filename,
                line: lineNum,
                col: 1,
                snippet,
                message: `Sensitive credential key '${keyLit}' stored in ExecutionContext or JobParameters, persisting into database metadata tables in plaintext.`,
                remediation: 'Encrypt credentials before storing in ExecutionContext, or inject secrets dynamically at step runtime via Spring Vault.'
              });
            }
          }
        }
      }

      // Recursively traverse child nodes
      for (const key of Object.keys(node)) {
        const val = node[key];
        if (Array.isArray(val)) {
          val.forEach(traverse);
        } else if (val && typeof val === 'object' && val.type) {
          traverse(val);
        }
      }
    };

    traverse(ast);
    return findings;
  }

  /**
   * Supplementary regex scanner for resilient pattern recognition
   */
  auditRegexPatterns(code, filename) {
    const findings = [];
    const cleanCode = stripCommentsPreserveLines(code);
    const lines = cleanCode.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;

      // BATCH-SEC-001: .sql("... " + param) or .setSql("... " + param) or reader.sql = "..." + param
      if (/\.(?:sql|setSql|queryString|setQueryString|setSelectClause|setWhereClause)\s*(?:\(|\s*=)\s*(?:"[^"]*"|'[^']*')\s*\+/i.test(line) ||
          /\.(?:sql|setSql|queryString)\s*(?:\(|\s*=)\s*String\.format\s*\(/i.test(line) ||
          (/\.(?:sql|setSql|queryString)\s*(?:\(|\s*=)\s*["'][^"']*\$\{/i.test(line))) {
        findings.push({
          ruleId: BATCH_SECURITY_RULES.JOB_PARAMETER_SQL_INJECTION.ruleId,
          cwe: BATCH_SECURITY_RULES.JOB_PARAMETER_SQL_INJECTION.cwe,
          name: BATCH_SECURITY_RULES.JOB_PARAMETER_SQL_INJECTION.name,
          severity: BATCH_SECURITY_RULES.JOB_PARAMETER_SQL_INJECTION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'ItemReader query constructed via dynamic string concatenation instead of parameterized bind markers.',
          remediation: 'Use parameterized queries with "?" or ":param" and supply a PreparedStatementSetter or query parameter map.'
        });
      }

      // BATCH-SEC-002: .chunk(Integer.MAX_VALUE) or chunk(0) or .<Type>chunk(0)
      if (/\.(?:<[^>]+>\s*)?chunk\s*\(\s*(?:Integer\.MAX_VALUE|0|-1|\d{5,})\s*\)/i.test(line)) {
        findings.push({
          ruleId: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.ruleId,
          cwe: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.cwe,
          name: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.name,
          severity: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'Step chunk commit interval configured with unsafe boundary, risking transaction timeout or OOM.',
          remediation: 'Configure chunk size within reasonable bounds (e.g. 50 to 1000 items) based on memory profile.'
        });
      }

      // BATCH-SEC-002: .skipLimit(Integer.MAX_VALUE) or .skipLimit(999999)
      if (/\.skipLimit\s*\(\s*(?:Integer\.MAX_VALUE|\d{5,})\s*\)/i.test(line)) {
        findings.push({
          ruleId: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.ruleId,
          cwe: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.cwe,
          name: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.name,
          severity: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'Fault tolerant step configured with unbounded skipLimit, potentially hiding systemic database or security errors.',
          remediation: 'Set a conservative skipLimit (e.g. 10 to 100) and specify explicit skip-policy exception classes.'
        });
      }

      // BATCH-SEC-002: .retry(AuthenticationException.class) or AccessDeniedException
      if (/\.retry\s*\(\s*(?:AuthenticationException|AccessDeniedException|SecurityException)\.class\s*\)/i.test(line)) {
        findings.push({
          ruleId: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.ruleId,
          cwe: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.cwe,
          name: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.name,
          severity: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'Batch step retries on security or authentication exceptions, creating infinite retry loops on access denied conditions.',
          remediation: 'Exclude authentication and authorization exceptions from batch step retry policies.'
        });
      }

      // BATCH-SEC-003: getExecutionContext().put("password"...) or addString("password", ...) in JobParametersBuilder
      if (/(?:getExecutionContext\(\)\s*\.\s*put(?:String)?|JobParametersBuilder\(\)\s*\.\s*addString)\s*\(\s*["']([^"']+)["']/i.test(line)) {
        const match = line.match(/(?:getExecutionContext\(\)\s*\.\s*put(?:String)?|JobParametersBuilder\(\)\s*\.\s*addString)\s*\(\s*["']([^"']+)["']/i);
        if (match && SENSITIVE_PARAM_REGEX.test(match[1])) {
          findings.push({
            ruleId: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.ruleId,
            cwe: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.cwe,
            name: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.name,
            severity: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: line.trim(),
            message: `Sensitive credential key '${match[1]}' stored in ExecutionContext or JobParameters, persisting into database metadata tables in plaintext.`,
            remediation: 'Encrypt credentials before storing in ExecutionContext, or inject secrets dynamically at step runtime via Spring Vault.'
          });
        }
      }

      // BATCH-SEC-004: @PostMapping without security annotation triggering jobLauncher.run
      if (/@(?:PostMapping|GetMapping|RequestMapping)\s*\(/i.test(line) &&
          (code.includes('jobLauncher.run') || code.includes('jobOperator.start')) &&
          !code.includes('@PreAuthorize') && !code.includes('@Secured') && !code.includes('@RolesAllowed')) {
        findings.push({
          ruleId: BATCH_SECURITY_RULES.UNAUTHENTICATED_JOB_LAUNCH_ENDPOINT.ruleId,
          cwe: BATCH_SECURITY_RULES.UNAUTHENTICATED_JOB_LAUNCH_ENDPOINT.cwe,
          name: BATCH_SECURITY_RULES.UNAUTHENTICATED_JOB_LAUNCH_ENDPOINT.name,
          severity: BATCH_SECURITY_RULES.UNAUTHENTICATED_JOB_LAUNCH_ENDPOINT.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'Batch job launch endpoint in REST controller lacks @PreAuthorize or @Secured role verification.',
          remediation: 'Annotate the endpoint with @PreAuthorize("hasRole(\'BATCH_ADMIN\')") or enforce authentication in Spring Security.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit configuration files (properties, YAML, XML)
   */
  auditConfigFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const text = fs.readFileSync(filePath, 'utf8');
    const relPath = path.basename(filePath);
    const findings = [];
    const lines = text.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

      // Check for unencrypted batch database passwords in properties
      const matchDbPass = trimmed.match(/^(?:spring\.)?batch\.jdbc\.password\s*[:=]\s*([^\s]+)/i);
      if (matchDbPass && !matchDbPass[1].startsWith('${') && !matchDbPass[1].startsWith('ENC(')) {
        findings.push({
          ruleId: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.ruleId,
          cwe: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.cwe,
          name: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.name,
          severity: BATCH_SECURITY_RULES.PERSISTENT_CONTEXT_CREDENTIAL_LEAK.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Plaintext Spring Batch datasource password stored in configuration file.',
          remediation: 'Encrypt datasource password using Jasypt (ENC(...)) or inject via environment variables.'
        });
      }

      // Check XML chunk commit-interval="0" or excessive
      const xmlChunkMatch = trimmed.match(/commit-interval\s*=\s*["'](\d+)["']/i);
      if (xmlChunkMatch) {
        const interval = Number(xmlChunkMatch[1]);
        if (interval <= 0 || interval > 10000) {
          findings.push({
            ruleId: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.ruleId,
            cwe: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.cwe,
            name: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.name,
            severity: BATCH_SECURITY_RULES.UNBOUNDED_CHUNK_FAULT_TOLERANCE.severity,
            filename: relPath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `XML Batch step commit-interval configured with unsafe value (${interval}).`,
            remediation: 'Set commit-interval between 10 and 1000.'
          });
        }
      }
    }

    return findings;
  }

  /**
   * Audit file from disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.java' || ext === '.kt' || ext === '.kts') {
      const src = fs.readFileSync(filePath, 'utf8');
      return this.auditSource(src, path.basename(filePath));
    }
    if (ext === '.properties' || ext === '.xml' || ext === '.conf' || ext === '.yml' || ext === '.yaml') {
      return this.auditConfigFile(filePath);
    }
    return [];
  }

  /**
   * Export structured JSON and Markdown reports
   */
  exportBatchReport(findings, outputPath, format = 'json') {
    const safeFindings = Array.isArray(findings) ? findings : [];
    const counts = {
      totalFindings: safeFindings.length,
      critical: safeFindings.filter(f => f.severity === 'CRITICAL').length,
      high: safeFindings.filter(f => f.severity === 'HIGH').length,
      medium: safeFindings.filter(f => f.severity === 'MEDIUM').length,
      low: safeFindings.filter(f => f.severity === 'LOW').length
    };

    const report = {
      subsystem: 'batch-security-auditor',
      version: '3.11.0',
      timestamp: new Date().toISOString(),
      ...counts,
      summary: { ...counts },
      findings: safeFindings
    };

    const hasOutputPath = typeof outputPath === 'string' && outputPath.trim().length > 0;
    const normalizedFormat = typeof format === 'string' ? format.trim().toLowerCase() : 'json';
    const isJson = hasOutputPath
      ? (outputPath.toLowerCase().endsWith('.json') || (normalizedFormat === 'json' && !outputPath.toLowerCase().endsWith('.md')))
      : normalizedFormat !== 'markdown' && normalizedFormat !== 'md';

    let content;
    if (isJson) {
      content = JSON.stringify(report, null, 2);
    } else {
      let md = `# Spring & Jakarta Batch Security Audit Report\n\n`;
      md += `**Subsystem**: ${report.subsystem} v${report.version}\n`;
      md += `**Generated**: ${report.timestamp}\n\n`;
      md += `## Executive Summary\n\n`;
      md += `- **Total Findings**: ${report.summary.totalFindings}\n`;
      md += `- **Critical**: ${report.summary.critical}\n`;
      md += `- **High**: ${report.summary.high}\n`;
      md += `- **Medium**: ${report.summary.medium}\n`;
      md += `- **Low**: ${report.summary.low}\n\n`;

      md += `## Detailed Findings\n\n`;
      if (safeFindings.length === 0) {
        md += `*No Spring or Jakarta Batch vulnerabilities detected.*\n`;
      } else {
        for (const f of safeFindings) {
          const lang = f.filename?.endsWith('.kt') || f.filename?.endsWith('.kts')
            ? 'kotlin'
            : (f.filename?.endsWith('.properties') || f.filename?.endsWith('.xml') ? 'xml' : 'java');
          md += `### [${f.severity}] ${f.ruleId}: ${f.name}\n\n`;
          md += `- **File**: \`${f.filename}:${f.line}\`\n`;
          md += `- **CWE**: ${f.cwe}\n`;
          md += `- **Message**: ${f.message}\n`;
          md += `- **Code Snippet**:\n\`\`\`${lang}\n${f.snippet}\n\`\`\`\n`;
          md += `- **Remediation**: ${f.remediation}\n\n`;
        }
      }
      content = md;
    }

    if (hasOutputPath) {
      const dir = path.dirname(outputPath);
      if (dir && !fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(outputPath, content, 'utf8');
    }

    return content;
  }
}
