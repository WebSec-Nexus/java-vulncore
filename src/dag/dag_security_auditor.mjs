// Role: Apache Airflow Java Client & Dagster Trigger Dynamic DAG Injection & Remote Execution Auditor
// Flow: Inspect Java/Kotlin AST and Airflow/Dagster configurations -> detect dynamic DAG run config injection, missing experimental API auth & unencrypted JWT transport, untrusted XCom deserialization, and unbounded loop trigger thread pool exhaustion -> generate findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Apache Airflow Java SDK 1.x/2.x, Dagster GraphQL/REST Client, and orchestration configuration

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const DAG_SECURITY_RULES = {
  DYNAMIC_DAG_CONF_INJECTION: {
    ruleId: 'DAG-SEC-001',
    cwe: 'CWE-94',
    name: 'Unvalidated Dynamic DAG Run Configuration Injection',
    severity: 'CRITICAL',
    description: 'Detects raw string concatenation or dynamic interpolation when constructing DAG run configurations in triggerDagRun, createDagRun, DagRun.conf, executeRun, or runConfigData, allowing unvalidated parameters to trigger arbitrary dynamic execution or payload injection in Airflow or Dagster.'
  },
  MISSING_AIRFLOW_AUTH_TRANSPORT: {
    ruleId: 'DAG-SEC-002',
    cwe: 'CWE-306',
    name: 'Missing Airflow Experimental/v1 API Authentication & Unencrypted JWT Transport',
    severity: 'HIGH',
    description: 'Detects deprecated unauthenticated Airflow experimental API endpoints (/api/experimental/), plaintext http:// transport for Airflow or Dagster endpoints, or airflow.api.auth.backend.default in configuration, exposing orchestration pipelines to unauthorized command execution and credential interception.'
  },
  UNTRUSTED_XCOM_DESERIALIZATION: {
    ruleId: 'DAG-SEC-003',
    cwe: 'CWE-502',
    name: 'Untrusted Task Instance XCom Variable Deserialization',
    severity: 'CRITICAL',
    description: 'Detects enable_xcom_pickling=true in Airflow configuration or unvalidated task instance XCom variable retrieval (xcom_pull, getXComValue) deserialized via ObjectInputStream or unsafe object decoders without class allowlisting, leading to remote code execution.'
  },
  UNBOUNDED_DAG_TRIGGER_EXHAUSTION: {
    ruleId: 'DAG-SEC-004',
    cwe: 'CWE-400',
    name: 'Unbounded Batch DAG Trigger Thread Pool Exhaustion',
    severity: 'HIGH',
    description: 'Detects triggerDagRun, createDagRun, executeRun, or launchRun invocations within iterative loops (for, while, forEach) without rate limiting (RateLimiter, Semaphore) or backpressure throttling, risking scheduler queue saturation, thread pool exhaustion, and denial of service.'
  }
};

const TRIGGER_METHOD_NAMES = new Set([
  'triggerdagrun',
  'createdagrun',
  'executerun',
  'launchrun',
  'trigger',
  'runconfigdata',
  'setrunconfigdata',
  'setconf',
  'conf',
  'executionparams',
  'setexecutionparams'
]);

const XCOM_METHOD_NAMES = new Set([
  'xcom_pull',
  'getxcomvalue',
  'pulltaskinstance',
  'getxcom',
  'pullxcom'
]);

export function stripCommentsPreserveLines(source) {
  if (!source) return '';
  return source
    .replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '))
    .replace(/(?<![:/])\/\/[^\n]*/g, '');
}

export function extractStringLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Literal') {
    if (node.literalType === 'string') return String(node.value ?? '');
    if (!node.literalType && typeof node.value === 'string' && (!node.raw || node.raw.startsWith('"') || node.raw.startsWith("'"))) {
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

function isDynamicExpression(node, isKotlin = false) {
  if (!node || typeof node !== 'object') return false;

  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const staticVal = extractStringLiteral(node);
    if (staticVal === null) return true;
  }

  if (node.type === 'MethodInvocation') {
    const mName = (node.methodName || node.name || '').toLowerCase();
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

function hasThrottlingMechanism(node) {
  if (!node || typeof node !== 'object') return false;
  const str = JSON.stringify(node).toLowerCase();
  return (
    str.includes('"acquire"') ||
    str.includes('"tryacquire"') ||
    str.includes('"sleep"') ||
    str.includes('"delay"') ||
    str.includes('ratelimiter') ||
    str.includes('semaphore') ||
    str.includes('bucket') ||
    str.includes('consume')
  );
}

export class DagSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit Java or Kotlin source code
   */
  auditSource(code, filename = 'DagWorkflow.java') {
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
      // Fallback to regex scanner on AST parse failure
    }

    const findings = [];
    if (ast) {
      findings.push(...this.auditAst(ast, filename, code));
    }

    findings.push(...this.auditRegexPatterns(code, filename));

    // Deduplicate findings by ruleId, filename and line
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

    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    const lines = code ? code.split(/\r?\n/) : [];
    const getSnippet = (lineNum) => {
      const idx = Math.max(0, lineNum - 1);
      return lines[idx]?.trim() || '';
    };

    const dynamicVars = new Set();
    const xcomVars = new Set();

    // Pass 1: Collect dynamic configuration variables and XCom retrieved variables
    const indexPass = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'VariableDeclaration' || node.type === 'LocalVariableDeclaration') {
        const varName = node.name || (node.declarator && node.declarator.name);
        const init = node.initializer || (node.declarator && node.declarator.initializer);
        if (varName && init) {
          if (isDynamicExpression(init, isKotlin)) {
            dynamicVars.add(varName);
          }
          for (const xcomName of XCOM_METHOD_NAMES) {
            const initStr = JSON.stringify(init).toLowerCase();
            if (initStr.includes(xcomName)) {
              xcomVars.add(varName);
            }
          }
        }
      }

      for (const k of Object.keys(node)) {
        const v = node[k];
        if (Array.isArray(v)) v.forEach(indexPass);
        else if (v && typeof v === 'object') indexPass(v);
      }
    };
    indexPass(ast);

    // Pass 2: Main inspection pass with loop tracking
    const loopStack = [];

    const traverse = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      const isLoop =
        node.type === 'ForStatement' ||
        node.type === 'EnhancedForStatement' ||
        node.type === 'WhileStatement' ||
        node.type === 'DoWhileStatement';

      let enteredLoop = false;
      if (isLoop) {
        const throttled = hasThrottlingMechanism(node.body || node);
        loopStack.push({
          node,
          line: node.loc?.start?.line || node.line || (parent && parent.line) || 1,
          throttled,
          reported: false
        });
        enteredLoop = true;
      }

      // Check String Literals for DAG-SEC-002
      if (node.type === 'Literal' && typeof node.value === 'string') {
        const strVal = node.value;
        const lineNum = node.loc?.start?.line || node.line || (parent && parent.line) || 1;
        const snippet = getSnippet(lineNum);

        // DAG-SEC-002: Deprecated experimental endpoint
        if (strVal.includes('/api/experimental/')) {
          findings.push({
            ruleId: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.ruleId,
            cwe: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.cwe,
            name: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.name,
            severity: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet,
            message: 'Deprecated unauthenticated Airflow experimental API endpoint (/api/experimental/) in use.',
            remediation: 'Migrate to Airflow Stable REST API (/api/v1/) with robust Bearer JWT, OAuth2, or Kerberos authentication.'
          });
        }

        // DAG-SEC-002: Insecure plaintext HTTP transport for Airflow or Dagster endpoint
        if (
          strVal.startsWith('http://') &&
          (strVal.includes('airflow') ||
            strVal.includes('dagster') ||
            strVal.includes(':8080') ||
            strVal.includes(':3000') ||
            snippet.toLowerCase().includes('client') ||
            snippet.toLowerCase().includes('endpoint') ||
            snippet.toLowerCase().includes('basepath'))
        ) {
          findings.push({
            ruleId: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.ruleId,
            cwe: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.cwe,
            name: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.name,
            severity: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet,
            message: `Airflow/Dagster client configured with unencrypted plaintext HTTP transport: "${strVal}".`,
            remediation: 'Enforce HTTPS (TLS) endpoints and configure secure transport credentials (JWT token, mutual TLS).'
          });
        }

        // DAG-SEC-002: airflow.api.auth.backend.default in code string
        if (strVal.includes('airflow.api.auth.backend.default')) {
          findings.push({
            ruleId: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.ruleId,
            cwe: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.cwe,
            name: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.name,
            severity: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet,
            message: 'Airflow API configured with default unauthenticated backend (airflow.api.auth.backend.default).',
            remediation: 'Configure airflow.api.auth.backend.basic_auth or a secure JWT/OAuth2 authentication provider.'
          });
        }
      }

      // Check Method Invocations
      if (node.type === 'MethodInvocation') {
        const mName = (node.methodName || node.name || '').toLowerCase();
        const args = node.arguments || [];
        const lineNum = node.loc?.start?.line || node.line || (parent && parent.line) || 1;
        const snippet = getSnippet(lineNum);

        // DAG-SEC-001: Dynamic DAG run configuration injection
        if (TRIGGER_METHOD_NAMES.has(mName)) {
          let isDynamic = false;

          for (const arg of args) {
            if (isDynamicExpression(arg, isKotlin)) {
              isDynamic = true;
              break;
            }
            if (arg && arg.type === 'Identifier' && dynamicVars.has(arg.name)) {
              isDynamic = true;
              break;
            }
          }

          if (
            !isDynamic &&
            (mName === 'conf' || mName === 'setconf' || mName === 'runconfigdata' || mName === 'setrunconfigdata')
          ) {
            if (args.length > 0 && isDynamicExpression(args[0], isKotlin)) {
              isDynamic = true;
            }
          }

          // Fallback check on line snippet for string concatenation in trigger call
          if (!isDynamic && (snippet.includes('+') || snippet.includes('String.format'))) {
            if (snippet.includes(node.methodName || mName)) {
              if (
                /triggerDagRun|createDagRun|executeRun|launchRun|runConfigData|setConf|\.conf/i.test(snippet) &&
                /(?:"[^"]*"|'[^']*')\s*\+/i.test(snippet)
              ) {
                isDynamic = true;
              }
            }
          }

          if (isDynamic) {
            findings.push({
              ruleId: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.ruleId,
              cwe: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.cwe,
              name: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.name,
              severity: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet,
              message: `Dynamic DAG run configuration constructed via unvalidated string concatenation/interpolation in '${node.methodName || mName}'.`,
              remediation: 'Use strongly typed configuration maps/POJOs serialized via Jackson ObjectMapper or schema-validated parameter builders.'
            });
          }
        }

        // DAG-SEC-004: Unbounded Batch DAG Trigger inside loop without rate limiting
        if (
          mName === 'triggerdagrun' ||
          mName === 'createdagrun' ||
          mName === 'executerun' ||
          mName === 'launchrun'
        ) {
          if (loopStack.length > 0) {
            const currentLoop = loopStack[loopStack.length - 1];
            if (!currentLoop.throttled && !currentLoop.reported) {
              currentLoop.reported = true;
              findings.push({
                ruleId: DAG_SECURITY_RULES.UNBOUNDED_DAG_TRIGGER_EXHAUSTION.ruleId,
                cwe: DAG_SECURITY_RULES.UNBOUNDED_DAG_TRIGGER_EXHAUSTION.cwe,
                name: DAG_SECURITY_RULES.UNBOUNDED_DAG_TRIGGER_EXHAUSTION.name,
                severity: DAG_SECURITY_RULES.UNBOUNDED_DAG_TRIGGER_EXHAUSTION.severity,
                filename,
                line: lineNum,
                col: 1,
                snippet,
                message: 'Batch DAG trigger invoked inside loop without RateLimiter or Semaphore throttling, risking thread pool exhaustion.',
                remediation: 'Wrap loop DAG triggers with Guava RateLimiter (e.g. rateLimiter.acquire()) or java.util.concurrent.Semaphore.'
              });
            }
          }
        }

        // DAG-SEC-003: XCom variable deserialization via ObjectInputStream
        if (mName === 'readobject' || mName === 'readunshared') {
          const objStr = JSON.stringify(node.object || '').toLowerCase();
          const isXComSource =
            objStr.includes('xcom') ||
            Array.from(xcomVars).some(v => objStr.includes(v.toLowerCase())) ||
            snippet.toLowerCase().includes('xcom');

          if (isXComSource) {
            findings.push({
              ruleId: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.ruleId,
              cwe: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.cwe,
              name: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.name,
              severity: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet,
              message: 'Untrusted Airflow task instance XCom variable passed directly to ObjectInputStream / readObject() deserialization.',
              remediation: 'Use JSON serialization with schema validation or ValidatingObjectInputStream with a strict class allowlist.'
            });
          }
        }
      }

      // Check ObjectInputStream constructor wrapping XCom data for DAG-SEC-003
      if (
        node.type === 'ClassInstanceCreation' ||
        node.type === 'NewExpression' ||
        (node.type === 'VariableDeclaration' && String(node.typeName || '').includes('ObjectInputStream'))
      ) {
        const nodeStr = JSON.stringify(node).toLowerCase();
        if (
          nodeStr.includes('objectinputstream') &&
          (nodeStr.includes('xcom') || Array.from(xcomVars).some(v => nodeStr.includes(v.toLowerCase())))
        ) {
          const lineNum = node.loc?.start?.line || node.line || (parent && parent.line) || 1;
          const snippet = getSnippet(lineNum);
          findings.push({
            ruleId: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.ruleId,
            cwe: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.cwe,
            name: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.name,
            severity: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet,
            message: 'Untrusted Airflow task instance XCom variable passed directly to ObjectInputStream / readObject() deserialization.',
            remediation: 'Use JSON serialization with schema validation or ValidatingObjectInputStream with a strict class allowlist.'
          });
        }
      }

      // Traverse children
      for (const key of Object.keys(node)) {
        if (key === 'loc' || key === 'range') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            if (item && typeof item === 'object') traverse(item, node);
          }
        } else if (val && typeof val === 'object') {
          traverse(val, node);
        }
      }

      if (enteredLoop) {
        loopStack.pop();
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
    const lines = cleanCode.split(/\r?\n/);

    const hasGlobalThrottling =
      /RateLimiter|Semaphore|acquire\s*\(|Thread\.sleep\s*\(|delay\s*\(|bucket4j/i.test(cleanCode);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;
      const trimmed = line.trim();

      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;

      // DAG-SEC-001: String concatenation in triggerDagRun, executeRun, conf, runConfigData
      if (
        /\.(?:triggerDagRun|createDagRun|executeRun|launchRun)\s*\([^)]*(?:"[^"]*"|'[^']*')\s*\+/i.test(trimmed) ||
        /\.(?:conf|setConf|runConfigData|setRunConfigData|executionParams|setExecutionParams)\s*\(\s*(?:"[^"]*"|'[^']*')\s*\+/i.test(trimmed) ||
        /(?:triggerDagRun|createDagRun|executeRun|launchRun|runConfigData|setConf|\.conf)\s*\([^)]*String\.format\s*\(/i.test(trimmed) ||
        /(?:triggerDagRun|createDagRun|executeRun|launchRun|runConfigData)\s*\([^)]*["'][^"']*\$\{/i.test(trimmed) ||
        /(?:runConfigData|conf)\s*=\s*(?:"[^"]*"|'[^']*')\s*\+/i.test(trimmed) ||
        /\.(?:triggerDagRun|createDagRun)\s*\([^,)]+,\s*(?:"[^"]*"|'[^']*')\s*\+\s*[a-zA-Z_]/i.test(trimmed)
      ) {
        findings.push({
          ruleId: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.ruleId,
          cwe: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.cwe,
          name: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.name,
          severity: DAG_SECURITY_RULES.DYNAMIC_DAG_CONF_INJECTION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Dynamic DAG run configuration constructed via unvalidated string concatenation/interpolation.',
          remediation: 'Use strongly typed configuration maps/POJOs serialized via Jackson ObjectMapper or schema-validated parameter builders.'
        });
      }

      // DAG-SEC-002: Deprecated experimental endpoint
      if (/\/api\/experimental\//i.test(trimmed)) {
        findings.push({
          ruleId: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.ruleId,
          cwe: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.cwe,
          name: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.name,
          severity: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Deprecated unauthenticated Airflow experimental API endpoint (/api/experimental/) in use.',
          remediation: 'Migrate to Airflow Stable REST API (/api/v1/) with robust Bearer JWT, OAuth2, or Kerberos authentication.'
        });
      }

      // DAG-SEC-002: Plaintext HTTP endpoint for Airflow or Dagster
      if (
        /(?:AirflowClient|DagsterClient|AirflowConfiguration|DagsterConfiguration|setBasePath|setEndpoint|endpoint)\s*(?:\.builder\(\))?.*["']http:\/\/[^"']+["']/i.test(trimmed) ||
        /(?:new\s+AirflowClient|new\s+DagsterClient)\s*\(\s*["']http:\/\/[^"']+["']/i.test(trimmed) ||
        /["']http:\/\/[^"']*(?:airflow|dagster|:8080|:3000)[^"']*["']/i.test(trimmed)
      ) {
        findings.push({
          ruleId: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.ruleId,
          cwe: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.cwe,
          name: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.name,
          severity: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Airflow/Dagster client configured with unencrypted plaintext HTTP transport.',
          remediation: 'Enforce HTTPS (TLS) endpoints and configure secure transport credentials (JWT token, mutual TLS).'
        });
      }

      // DAG-SEC-002: Default auth backend in code string
      if (/airflow\.api\.auth\.backend\.default/i.test(trimmed)) {
        findings.push({
          ruleId: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.ruleId,
          cwe: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.cwe,
          name: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.name,
          severity: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Airflow API configured with default unauthenticated backend (airflow.api.auth.backend.default).',
          remediation: 'Configure airflow.api.auth.backend.basic_auth or a secure JWT/OAuth2 authentication provider.'
        });
      }

      // DAG-SEC-003: ObjectInputStream + XCom in proximity
      if (
        /ObjectInputStream\s*\([^)]*(?:xcom|getXComValue|xcom_pull|pullTaskInstance)/i.test(trimmed) ||
        (/(?:xcom_pull|getXComValue|pullTaskInstance)/i.test(trimmed) && /ObjectInputStream/i.test(trimmed))
      ) {
        findings.push({
          ruleId: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.ruleId,
          cwe: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.cwe,
          name: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.name,
          severity: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Untrusted Airflow task instance XCom variable passed directly to ObjectInputStream / readObject() deserialization.',
          remediation: 'Use JSON serialization with schema validation or ValidatingObjectInputStream with a strict class allowlist.'
        });
      }

      // DAG-SEC-004: Unbounded loop trigger regex detection
      if (
        !hasGlobalThrottling &&
        /(?:for\s*\([^)]*\)|while\s*\([^)]*\)|forEach\s*\()\s*\{?[^}]*(?:triggerDagRun|createDagRun|executeRun|launchRun)/i.test(trimmed)
      ) {
        findings.push({
          ruleId: DAG_SECURITY_RULES.UNBOUNDED_DAG_TRIGGER_EXHAUSTION.ruleId,
          cwe: DAG_SECURITY_RULES.UNBOUNDED_DAG_TRIGGER_EXHAUSTION.cwe,
          name: DAG_SECURITY_RULES.UNBOUNDED_DAG_TRIGGER_EXHAUSTION.name,
          severity: DAG_SECURITY_RULES.UNBOUNDED_DAG_TRIGGER_EXHAUSTION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Batch DAG trigger invoked inside loop without RateLimiter or Semaphore throttling, risking thread pool exhaustion.',
          remediation: 'Wrap loop DAG triggers with Guava RateLimiter (e.g. rateLimiter.acquire()) or java.util.concurrent.Semaphore.'
        });
      }
    }

    // Secondary scan for multi-line ObjectInputStream + XCom usage
    if (
      cleanCode.includes('ObjectInputStream') &&
      (cleanCode.includes('xcom_pull') || cleanCode.includes('getXComValue') || cleanCode.includes('pullTaskInstance'))
    ) {
      if (!findings.some(f => f.ruleId === 'DAG-SEC-003')) {
        const lineIdx = lines.findIndex(l => l.includes('ObjectInputStream'));
        const lineNum = lineIdx >= 0 ? lineIdx + 1 : 1;
        findings.push({
          ruleId: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.ruleId,
          cwe: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.cwe,
          name: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.name,
          severity: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: lines[lineNum - 1]?.trim() || 'ObjectInputStream',
          message: 'Untrusted Airflow task instance XCom variable passed directly to ObjectInputStream / readObject() deserialization.',
          remediation: 'Use JSON serialization with schema validation or ValidatingObjectInputStream with a strict class allowlist.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit configuration files (airflow.cfg, application.properties, application.yml, etc.)
   */
  auditConfigFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const text = fs.readFileSync(filePath, 'utf8');
    const relPath = path.basename(filePath);
    const findings = [];
    const lines = text.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';') || trimmed.startsWith('//')) continue;

      // DAG-SEC-002: Default unauthenticated backend in airflow.cfg / properties / yml
      if (
        /(?:auth_backends?|auth_backend|api\.auth_backend|airflow\.api\.auth\.backend)\s*[:=]\s*airflow\.api\.auth\.backend\.default/i.test(trimmed) ||
        (trimmed.includes('airflow.api.auth.backend.default') && !trimmed.includes('deny_all'))
      ) {
        findings.push({
          ruleId: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.ruleId,
          cwe: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.cwe,
          name: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.name,
          severity: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Airflow API configured with default unauthenticated backend (airflow.api.auth.backend.default).',
          remediation: 'Configure airflow.api.auth.backend.basic_auth or a secure JWT/OAuth2 authentication provider.'
        });
      }

      // DAG-SEC-002: Plaintext HTTP endpoint in airflow or dagster configuration
      if (
        /(?:airflow|dagster)[\w.-]*(?:url|endpoint|base_url|host)\s*[:=]\s*http:\/\//i.test(trimmed) ||
        (trimmed.startsWith('endpoint') && trimmed.includes('http://') && /airflow|dagster/i.test(text))
      ) {
        findings.push({
          ruleId: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.ruleId,
          cwe: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.cwe,
          name: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.name,
          severity: DAG_SECURITY_RULES.MISSING_AIRFLOW_AUTH_TRANSPORT.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Airflow or Dagster orchestration endpoint configured with unencrypted plaintext HTTP protocol.',
          remediation: 'Configure HTTPS endpoint URLs and enforce mutual TLS or bearer token authentication.'
        });
      }

      // DAG-SEC-003: Insecure XCom pickling enabled
      if (
        /(?:enable_xcom_pickling|airflow\.core\.enable_xcom_pickling|airflow\.enable_xcom_pickling)\s*[:=]\s*(?:true|1)/i.test(trimmed) ||
        (trimmed.includes('enable_xcom_pickling') && /true|1/i.test(trimmed))
      ) {
        findings.push({
          ruleId: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.ruleId,
          cwe: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.cwe,
          name: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.name,
          severity: DAG_SECURITY_RULES.UNTRUSTED_XCOM_DESERIALIZATION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Airflow XCom pickling is enabled (enable_xcom_pickling=true), allowing remote code execution via pickled payloads.',
          remediation: 'Set enable_xcom_pickling = False in airflow.cfg and use JSON serialization for XCom variables.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit a single file from disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.java' || ext === '.kt' || ext === '.kts') {
      const src = fs.readFileSync(filePath, 'utf8');
      return this.auditSource(src, path.basename(filePath));
    }
    if (ext === '.cfg' || ext === '.properties' || ext === '.xml' || ext === '.conf' || ext === '.yml' || ext === '.yaml' || ext === '.ini') {
      return this.auditConfigFile(filePath);
    }
    if (ext === '.json') {
      return this.auditConfigFile(filePath);
    }
    return [];
  }

  /**
   * Traverse and audit all project files (.java, .kt, .cfg, .properties, .yml, .json)
   */
  auditProject(dirPath, options = {}) {
    const findings = [];
    if (!fs.existsSync(dirPath)) return findings;

    const walk = (dir) => {
      let entries = [];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (
          entry.name.startsWith('.') ||
          entry.name === 'node_modules' ||
          entry.name === 'target' ||
          entry.name === 'build'
        ) {
          continue;
        }
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(fullPath);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          if (['.java', '.kt', '.kts'].includes(ext)) {
            try {
              const content = fs.readFileSync(fullPath, 'utf8');
              findings.push(...this.auditSource(content, path.relative(dirPath, fullPath)));
            } catch {}
          } else if (['.cfg', '.properties', '.yml', '.yaml', '.conf', '.ini'].includes(ext)) {
            try {
              findings.push(...this.auditConfigFile(fullPath));
            } catch {}
          } else if (ext === '.json') {
            try {
              const content = fs.readFileSync(fullPath, 'utf8');
              if (
                content.includes('enable_xcom_pickling') ||
                content.includes('airflow') ||
                content.includes('dagster')
              ) {
                findings.push(...this.auditConfigFile(fullPath));
              }
            } catch {}
          }
        }
      }
    };

    walk(dirPath);

    // Deduplicate findings across the project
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
   * Export structured JSON or Markdown report
   */
  exportDagReport(findings, outputPath, format = 'json') {
    const safeFindings = Array.isArray(findings) ? findings : [];
    const counts = {
      totalFindings: safeFindings.length,
      critical: safeFindings.filter(f => f.severity === 'CRITICAL').length,
      high: safeFindings.filter(f => f.severity === 'HIGH').length,
      medium: safeFindings.filter(f => f.severity === 'MEDIUM').length,
      low: safeFindings.filter(f => f.severity === 'LOW').length
    };

    const report = {
      subsystem: 'dag-security-auditor',
      version: '3.12.0',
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
      let md = `# Apache Airflow & Dagster Trigger Security Audit Report\n\n`;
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
        md += `*No Apache Airflow or Dagster trigger vulnerabilities detected.*\n`;
      } else {
        for (const f of safeFindings) {
          const lang = f.filename?.endsWith('.kt') || f.filename?.endsWith('.kts')
            ? 'kotlin'
            : (f.filename?.endsWith('.properties') || f.filename?.endsWith('.cfg') || f.filename?.endsWith('.yml') ? 'yaml' : 'java');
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
