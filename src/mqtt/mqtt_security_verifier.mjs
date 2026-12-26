// Role: Eclipse Mosquitto & HiveMQ MQTT Client Broker Session Hijacking & Payload Injection Verifier
// Flow: Inspect Java/Kotlin AST and MQTT configs -> detect dynamic topic filter injection, insecure clean session exhaustion, plaintext broker transport, and missing payload signatures -> generate findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Eclipse Paho, HiveMQ Client, and mosquitto.conf / hivemq.xml configs

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const MQTT_SECURITY_RULES = {
  TOPIC_FILTER_INJECTION: {
    ruleId: 'MQTT-SEC-001',
    cwe: 'CWE-940',
    name: 'Unvalidated Dynamic Topic Filter Injection in MQTT Subscriptions and Publications',
    severity: 'CRITICAL',
    description: 'Detects unvalidated user-controlled concatenation of dynamic variables into MQTT topics via subscribe() or publish() without topic validation or wildcard (+/#) sanitization, allowing topic hijacking and unauthorized message snooping.'
  },
  INSECURE_CLEAN_SESSION: {
    ruleId: 'MQTT-SEC-002',
    cwe: 'CWE-400',
    name: 'Insecure Clean Session Flags Causing Offline Queue Memory Exhaustion',
    severity: 'HIGH',
    description: 'Detects MqttConnectOptions.setCleanSession(false) or Mqtt5Connect.cleanStart(false) paired with unbounded sessionExpiryInterval (e.g. Long.MAX_VALUE) without message queue limits, leading to broker offline memory exhaustion and buffer overflows.'
  },
  PLAINTEXT_BROKER_TRANSPORT: {
    ruleId: 'MQTT-SEC-003',
    cwe: 'CWE-319',
    name: 'Unencrypted Plaintext Broker Connections (Port 1883 vs 8883/TLS)',
    severity: 'HIGH',
    description: 'Detects MQTT client connections using plaintext tcp:// (port 1883) or disabling SSL/TLS verification in MqttClientBuilder, exposing MQTT packets, telemetry data, and device tokens to network eavesdropping and MitM tampering.'
  },
  MISSING_PAYLOAD_SIGNATURE: {
    ruleId: 'MQTT-SEC-004',
    cwe: 'CWE-345',
    name: 'Missing Message Payload Signature/Authentication in Multi-Tenant Broker Fabrics',
    severity: 'MEDIUM',
    description: 'Detects transmission of sensitive commands, credentials, or telemetry over MQTT without cryptographic HMAC signatures or encryption in multi-tenant message fabrics, allowing forged control messages.'
  }
};

// Aliases for direct lookup by ruleId
MQTT_SECURITY_RULES['MQTT-SEC-001'] = MQTT_SECURITY_RULES.TOPIC_FILTER_INJECTION;
MQTT_SECURITY_RULES['MQTT-SEC-002'] = MQTT_SECURITY_RULES.INSECURE_CLEAN_SESSION;
MQTT_SECURITY_RULES['MQTT-SEC-003'] = MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT;
MQTT_SECURITY_RULES['MQTT-SEC-004'] = MQTT_SECURITY_RULES.MISSING_PAYLOAD_SIGNATURE;

/**
 * Strips comments while preserving exact line positions
 */
export function stripCommentsPreserveLines(source) {
  if (!source) return '';
  return source
    .replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '))
    .replace(/(?<![:/])\/\/[^\n]*/g, '');
}

function realpathWithUncreated(targetPath) {
  const abs = path.resolve(targetPath);
  const missing = [];
  let curr = abs;
  while (!fs.existsSync(curr)) {
    const parent = path.dirname(curr);
    if (parent === curr) break;
    missing.unshift(path.basename(curr));
    curr = parent;
  }
  const realBase = fs.existsSync(curr) ? fs.realpathSync(curr) : curr;
  return path.join(realBase, ...missing);
}

/**
 * Validates and resolves an export path, preventing path traversal outside CWD or temp dir
 */
function resolveSafeExportPath(outputPath) {
  if (outputPath === undefined || outputPath === null || outputPath === '') return null;
  if (typeof outputPath !== 'string') {
    throw new Error('Invalid outputPath: must be a non-empty string');
  }
  if (outputPath.includes('\0')) {
    throw new Error('Invalid outputPath: null byte is not allowed');
  }
  if (outputPath.trim() === '') {
    throw new Error('Invalid outputPath: path cannot be empty or whitespace');
  }
  const rawSegments = outputPath.split(/[/\\]+/);
  if (rawSegments.includes('..')) {
    throw new Error('Invalid outputPath: path traversal segments ("..") are not allowed');
  }

  const resolved = realpathWithUncreated(outputPath);
  const allowedRoots = [path.resolve(process.cwd()), path.resolve(os.tmpdir())].map(r => realpathWithUncreated(r));
  const isAllowed = allowedRoots.some(root => {
    const rel = path.relative(root, resolved);
    return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
  });

  if (!isAllowed) {
    throw new Error(`Invalid outputPath: path escapes allowed directories (${outputPath})`);
  }
  return resolved;
}

/**
 * Strips Java explicit generic method type witnesses (e.g., obj.<T>call()) in linear time
 */
function stripJavaGenericWitnesses(code) {
  if (!code || !code.includes('.<')) return code;
  let out = '';
  let i = 0;
  while (i < code.length) {
    if (code[i] === '.' && code[i + 1] === '<') {
      let depth = 1;
      let j = i + 2;
      let valid = true;
      while (j < code.length && depth > 0) {
        const ch = code[j];
        if (ch === '<') depth++;
        else if (ch === '>') depth--;
        else if (!/[A-Za-z0-9_,\s.?&]/.test(ch) || ch === '\n' || ch === '\r') {
          valid = false;
          break;
        }
        j++;
      }
      if (valid && depth === 0) {
        out += '.';
        i = j;
        continue;
      }
    }
    out += code[i];
    i++;
  }
  return out;
}

/**
 * Extracts string literal from AST node
 */
export function extractStringLiteral(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 512) return null;
  if (node.type === 'Literal') {
    if (node.literalType === 'string') return String(node.value ?? '');
    if (!node.literalType && typeof node.value === 'string') return node.value;
    return typeof node.value === 'string' ? node.value : null;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = extractStringLiteral(node.left, depth + 1);
    const right = extractStringLiteral(node.right, depth + 1);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

export function hasTopicValidation(contextCode) {
  return (
    contextCode.includes('validateTopic') ||
    contextCode.includes('MqttTopic.validateTopic') ||
    contextCode.includes('isValidTopic') ||
    contextCode.includes('ALLOWED_TOPICS') ||
    contextCode.includes('topicAllowlist') ||
    contextCode.includes('sanitizeTopic') ||
    contextCode.includes('.matches(') ||
    contextCode.includes('.replace("+", "")') ||
    contextCode.includes('.replace("#", "")')
  );
}

export function hasSignatureOrEncryption(contextCode) {
  return (
    contextCode.includes('sign(') ||
    contextCode.includes('hmac(') ||
    contextCode.includes('encrypt(') ||
    contextCode.includes('Mac.getInstance') ||
    contextCode.includes('Cipher.getInstance') ||
    contextCode.includes('Signature.getInstance') ||
    contextCode.includes('SignedPayload')
  );
}

export class MqttSecurityVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit Java or Kotlin source code
   */
  auditSource(code, filename = 'MqttService.java') {
    if (!code || typeof code !== 'string') return [];

    const targetFile = typeof filename === 'string' && filename.trim() ? filename : 'MqttService.java';
    const lowerName = targetFile.toLowerCase();
    const isExplicitJava = lowerName.endsWith('.java');
    const isKotlin = !isExplicitJava && (
      lowerName.endsWith('.kt') ||
      lowerName.endsWith('.kts') ||
      code.includes('fun ') ||
      code.includes('val ')
    );

    let ast = null;
    try {
      if (isKotlin) {
        ast = KotlinParser.parse(code, targetFile);
      } else {
        const preprocessed = stripJavaGenericWitnesses(code);
        ast = JavaParser.parse(preprocessed, targetFile);
      }
    } catch {
      // AST parse fallback
    }

    const findings = [];
    if (ast) {
      findings.push(...this.auditAst(ast, targetFile, code));
    }

    findings.push(...this.auditRegexPatterns(code, targetFile));

    // Deduplicate findings by ruleId, file, and line
    const seen = new Set();
    const deduped = [];
    for (const f of findings) {
      const normalizedFile = f.file || f.filename || targetFile;
      if (!f.file) f.file = normalizedFile;
      if (!f.filename) f.filename = normalizedFile;
      const key = `${f.ruleId}:${normalizedFile}:${f.line}`;
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(f);
      }
    }
    return deduped;
  }

  /**
   * Walk AST to detect MQTT vulnerabilities
   */
  auditAst(ast, filename, code) {
    const findings = [];
    if (!ast) return findings;

    const lines = code ? code.split(/\r?\n/) : [];
    const cleanCode = code ? stripCommentsPreserveLines(code) : '';
    const cleanLines = cleanCode ? cleanCode.split(/\r?\n/) : [];
    const getSnippet = (lineNum) => {
      if (lineNum < 1 || lineNum > lines.length) return '';
      return lines[lineNum - 1]?.trim() || '';
    };
    const getCleanSnippet = (lineNum) => {
      if (lineNum < 1 || lineNum > cleanLines.length) return '';
      return cleanLines[lineNum - 1]?.trim() || '';
    };

    const MAX_AST_DEPTH = 512;
    const traverse = (node, parent = null, depth = 0) => {
      if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH) return;

      // Constructor invocation detection (e.g., new MqttClient("tcp://..."))
      if (node.type === 'NewClass') {
        const rawClassName = typeof node.className === 'string' ? node.className : (node.className?.name || '');
        const simpleClassName = rawClassName.split('.').pop() || '';
        const line = node.line || (node.loc && node.loc.start && node.loc.start.line) || 1;
        const snippet = getSnippet(line);
        const cleanSnippet = getCleanSnippet(line);

        if (simpleClassName === 'MqttClient' || simpleClassName === 'MqttAsyncClient') {
          const args = node.arguments || [];
          const brokerArg = args.length > 0 ? (extractStringLiteral(args[0]) || '') : '';
          if (
            brokerArg.includes('tcp://') ||
            brokerArg.includes(':1883') ||
            cleanSnippet.includes('tcp://') ||
            cleanSnippet.includes(':1883')
          ) {
            findings.push({
              ruleId: 'MQTT-SEC-003',
              cwe: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.cwe,
              name: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.name,
              severity: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.severity,
              file: filename,
              filename,
              line,
              snippet,
              message: `MQTT client (${simpleClassName}) initialized with unencrypted plaintext transport (tcp:// on port 1883).`,
              remediation: 'Use TLS encrypted transport (ssl:// on port 8883) with proper certificate authority validation.'
            });
          }
        }
      }

      // Method invocation detection
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression') {
        const methodName = node.methodName || node.name || (node.callee && (node.callee.name || node.callee.property)) || '';
        const line = node.line || (node.loc && node.loc.start && node.loc.start.line) || 1;
        const snippet = getSnippet(line);
        const cleanSnippet = getCleanSnippet(line);

        // MQTT-SEC-001: Unvalidated Dynamic Topic Filter Injection
        if (
          methodName === 'subscribe' ||
          methodName === 'topicFilter' ||
          methodName === 'topic' ||
          (methodName === 'publish' && (cleanSnippet.includes('Mqtt') || cleanSnippet.includes('mqtt') || cleanSnippet.includes('client.publish') || cleanSnippet.includes('publish(')))
        ) {
          const args = node.arguments || [];
          const firstArgStatic = args.length > 0 && args[0]?.type === 'Literal' &&
            typeof args[0].value === 'string' && !args[0].value.includes('${');
          if (!firstArgStatic) {
            const surroundingContext = cleanLines.slice(Math.max(0, line - 8), Math.min(cleanLines.length, line + 8)).join('\n');

            if ((surroundingContext.includes('+') || surroundingContext.includes('${') || cleanSnippet.includes('+') || cleanSnippet.includes('${')) && !hasTopicValidation(surroundingContext)) {
              findings.push({
                ruleId: 'MQTT-SEC-001',
                cwe: MQTT_SECURITY_RULES.TOPIC_FILTER_INJECTION.cwe,
                name: MQTT_SECURITY_RULES.TOPIC_FILTER_INJECTION.name,
                severity: MQTT_SECURITY_RULES.TOPIC_FILTER_INJECTION.severity,
                file: filename,
                filename,
                line,
                snippet,
                message: `Dynamic topic string concatenation in ${methodName}() without wildcard validation or topic sanitization.`,
                remediation: 'Validate topic paths using MqttTopic.validateTopic() and sanitize dynamic variables to prevent "+" or "#" wildcard injection.'
              });
            }
          }
        }

        // MQTT-SEC-002: Insecure clean session flag
        if (
          methodName === 'setCleanSession' ||
          methodName === 'cleanStart'
        ) {
          const args = node.arguments || [];
          const firstArg = args[0];
          const isFalse = firstArg && (firstArg.value === false || (firstArg.type === 'Literal' && firstArg.value === 'false'));
          const surroundingContext = cleanLines.slice(Math.max(0, line - 8), Math.min(cleanLines.length, line + 8)).join('\n');

          if (isFalse || cleanSnippet.includes('false')) {
            if (
              surroundingContext.includes('Long.MAX_VALUE') ||
              surroundingContext.includes('Integer.MAX_VALUE') ||
              surroundingContext.includes('sessionExpiryInterval') ||
              !surroundingContext.includes('setMaxInflight')
            ) {
              findings.push({
                ruleId: 'MQTT-SEC-002',
                cwe: MQTT_SECURITY_RULES.INSECURE_CLEAN_SESSION.cwe,
                name: MQTT_SECURITY_RULES.INSECURE_CLEAN_SESSION.name,
                severity: MQTT_SECURITY_RULES.INSECURE_CLEAN_SESSION.severity,
                file: filename,
                filename,
                line,
                snippet,
                message: `Insecure persistent session configured via ${methodName}(false) without bounded session expiry or inflight limits.`,
                remediation: 'Set a reasonable session expiry interval (e.g. 3600s) and configure maximum inflight message queue boundaries.'
              });
            }
          }
        }

        // MQTT-SEC-003: Plaintext broker connection
        if (
          (methodName === 'serverHost' || methodName === 'serverPort' || methodName === 'sslConfig' || methodName === 'MqttClient' || methodName === 'MqttAsyncClient') &&
          (cleanSnippet.includes('tcp://') || cleanSnippet.includes('1883') || cleanSnippet.includes('sslConfig(null)'))
        ) {
          findings.push({
            ruleId: 'MQTT-SEC-003',
            cwe: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.cwe,
            name: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.name,
            severity: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.severity,
            file: filename,
            filename,
            line,
            snippet,
            message: 'MQTT connection configured using unencrypted plaintext transport (tcp:// on port 1883).',
            remediation: 'Use TLS encrypted transport (ssl:// on port 8883) with proper certificate authority validation.'
          });
        }

        // MQTT-SEC-004: Missing payload signature in multi-tenant fabric
        if (methodName === 'publish' || methodName === 'publishWith') {
          const surroundingContext = cleanLines.slice(Math.max(0, line - 6), Math.min(cleanLines.length, line + 6)).join('\n');
          if (
            (surroundingContext.includes('payload') || surroundingContext.includes('Payload') || surroundingContext.includes('MqttMessage') || surroundingContext.includes('byte[]')) &&
            (surroundingContext.includes('command') || surroundingContext.includes('admin') || surroundingContext.includes('control') || surroundingContext.includes('payment')) &&
            !hasSignatureOrEncryption(surroundingContext)
          ) {
            findings.push({
              ruleId: 'MQTT-SEC-004',
              cwe: MQTT_SECURITY_RULES.MISSING_PAYLOAD_SIGNATURE.cwe,
              name: MQTT_SECURITY_RULES.MISSING_PAYLOAD_SIGNATURE.name,
              severity: MQTT_SECURITY_RULES.MISSING_PAYLOAD_SIGNATURE.severity,
              file: filename,
              filename,
              line,
              snippet,
              message: 'Sensitive control or telemetry payload published over MQTT without cryptographic HMAC or signature.',
              remediation: 'Attach an HMAC-SHA256 signature or digitally sign sensitive payloads before publishing to multi-tenant MQTT topics.'
            });
          }
        }
      }

      // Traverse children
      for (const key of Object.keys(node)) {
        if (key === 'parent') continue;
        const child = node[key];
        if (Array.isArray(child)) {
          for (const item of child) {
            if (item && typeof item === 'object') traverse(item, node, depth + 1);
          }
        } else if (child && typeof child === 'object') {
          traverse(child, node, depth + 1);
        }
      }
    };

    traverse(ast);
    return findings;
  }

  /**
   * Fallback regex-based audit for patterns and config files
   */
  auditRegexPatterns(code, filename) {
    const findings = [];
    const lines = code.split(/\r?\n/);
    const cleanCode = stripCommentsPreserveLines(code);
    const cleanLines = cleanCode.split(/\r?\n/);

    for (let i = 0; i < cleanLines.length; i++) {
      const line = cleanLines[i];
      const origLine = lines[i]?.trim() || '';
      const lineNum = i + 1;

      // MQTT-SEC-001: Topic injection regex fallback
      if (
        (line.includes('.subscribe(') || line.includes('.publish(') || line.includes('.topicFilter(') || line.includes('.topic(')) &&
        !/\.(?:subscribe|publish|topicFilter|topic)\s*\(\s*["'][^"${}]+["']\s*[,)]/.test(line) &&
        !line.trim().startsWith('//')
      ) {
        const surrounding = cleanLines.slice(Math.max(0, i - 6), Math.min(cleanLines.length, i + 6)).join('\n');
        if (
          (surrounding.includes('+') || surrounding.includes('${') || line.includes('+') || line.includes('${')) &&
          !hasTopicValidation(surrounding)
        ) {
          findings.push({
            ruleId: 'MQTT-SEC-001',
            cwe: MQTT_SECURITY_RULES.TOPIC_FILTER_INJECTION.cwe,
            name: MQTT_SECURITY_RULES.TOPIC_FILTER_INJECTION.name,
            severity: MQTT_SECURITY_RULES.TOPIC_FILTER_INJECTION.severity,
            file: filename,
            filename,
            line: lineNum,
            snippet: origLine,
            message: 'Unvalidated dynamic topic construction in MQTT operation.',
            remediation: 'Validate topic paths using MqttTopic.validateTopic().'
          });
        }
      }

      // MQTT-SEC-002: Insecure clean session fallback
      if (
        (line.includes('setCleanSession(false)') || line.includes('cleanStart(false)')) &&
        !line.trim().startsWith('//')
      ) {
        findings.push({
          ruleId: 'MQTT-SEC-002',
          cwe: MQTT_SECURITY_RULES.INSECURE_CLEAN_SESSION.cwe,
          name: MQTT_SECURITY_RULES.INSECURE_CLEAN_SESSION.name,
          severity: MQTT_SECURITY_RULES.INSECURE_CLEAN_SESSION.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: origLine,
          message: 'Persistent MQTT session configured without clean session safety controls.',
          remediation: 'Configure message expiration and bounded queue retention.'
        });
      }

      // MQTT-SEC-003: Insecure plaintext connection fallback
      if (
        (line.includes('"tcp://') || line.includes('":1883"')) &&
        !line.trim().startsWith('//')
      ) {
        findings.push({
          ruleId: 'MQTT-SEC-003',
          cwe: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.cwe,
          name: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.name,
          severity: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: origLine,
          message: 'MQTT connection configured with plaintext tcp:// URI.',
          remediation: 'Enforce SSL/TLS transport (ssl://) on port 8883.'
        });
      }

      // MQTT-SEC-004: Missing payload signature fallback
      if (
        (line.includes('.publish(') || line.includes('.publishWith(')) &&
        !line.trim().startsWith('//')
      ) {
        const surrounding = cleanLines.slice(Math.max(0, i - 6), Math.min(cleanLines.length, i + 6)).join('\n');
        if (
          (surrounding.includes('payload') || surrounding.includes('Payload') || surrounding.includes('MqttMessage') || surrounding.includes('byte[]')) &&
          (surrounding.includes('command') || surrounding.includes('admin') || surrounding.includes('control') || surrounding.includes('payment')) &&
          !hasSignatureOrEncryption(surrounding)
        ) {
          findings.push({
            ruleId: 'MQTT-SEC-004',
            cwe: MQTT_SECURITY_RULES.MISSING_PAYLOAD_SIGNATURE.cwe,
            name: MQTT_SECURITY_RULES.MISSING_PAYLOAD_SIGNATURE.name,
            severity: MQTT_SECURITY_RULES.MISSING_PAYLOAD_SIGNATURE.severity,
            file: filename,
            filename,
            line: lineNum,
            snippet: origLine,
            message: 'Sensitive control or telemetry payload published over MQTT without cryptographic HMAC or signature.',
            remediation: 'Attach an HMAC-SHA256 signature or digitally sign sensitive payloads before publishing to multi-tenant MQTT topics.'
          });
        }
      }
    }

    return findings;
  }

  /**
   * Audit Mosquitto / HiveMQ broker configuration files
   */
  auditConfigFile(filePath, displayPath = null) {
    if (!fs.existsSync(filePath)) return [];
    let content = '';
    try {
      content = fs.readFileSync(filePath, 'utf8');
    } catch {
      return [];
    }
    const filename = displayPath || path.basename(filePath);
    const findings = [];
    const lines = content.split(/\r?\n/);
    const activeContent = lines
      .map(l => l.trim())
      .filter(l => l && !l.startsWith('#') && !l.startsWith('//'))
      .join('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      const lineNum = i + 1;
      if (line.startsWith('#') || line.startsWith('//')) continue;

      // MQTT-SEC-003: Plaintext listener port or anonymous access in mosquitto.conf
      if (
        (/^port\s+1883\b/i.test(line) || /^listener\s+1883\b/i.test(line)) &&
        !activeContent.includes('certfile')
      ) {
        findings.push({
          ruleId: 'MQTT-SEC-003',
          cwe: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.cwe,
          name: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.name,
          severity: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: line,
          message: 'Mosquitto broker listener configured on plaintext port 1883 without TLS certificates.',
          remediation: 'Enable TLS listener on port 8883 and provide certfile and keyfile paths.'
        });
      }

      if (/^allow_anonymous\s+true\b/i.test(line)) {
        findings.push({
          ruleId: 'MQTT-SEC-003',
          cwe: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.cwe,
          name: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.name,
          severity: MQTT_SECURITY_RULES.PLAINTEXT_BROKER_TRANSPORT.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: line,
          message: 'MQTT broker permits unauthenticated anonymous client connections.',
          remediation: 'Set allow_anonymous false and configure password_file or JWT authentication plugin.'
        });
      }

      // MQTT-SEC-002: HiveMQ XML unbounded offline queue
      if (/<max-queued-messages>\s*0\s*<\/max-queued-messages>/i.test(line) || /<max-queued-messages>\s*-1\s*<\/max-queued-messages>/i.test(line)) {
        findings.push({
          ruleId: 'MQTT-SEC-002',
          cwe: MQTT_SECURITY_RULES.INSECURE_CLEAN_SESSION.cwe,
          name: MQTT_SECURITY_RULES.INSECURE_CLEAN_SESSION.name,
          severity: MQTT_SECURITY_RULES.INSECURE_CLEAN_SESSION.severity,
          file: filename,
          filename,
          line: lineNum,
          snippet: line,
          message: 'HiveMQ offline queued messages set to unlimited (0/-1), risking broker disk exhaustion.',
          remediation: 'Set a positive upper bound (e.g. 1000) for max-queued-messages.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit an individual file from disk
   */
  auditFile(filePath, displayPath = null) {
    if (!filePath || typeof filePath !== 'string' || !fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    const base = path.basename(filePath).toLowerCase();
    const label = displayPath || path.basename(filePath);

    if (ext === '.java' || ext === '.kt' || ext === '.kts') {
      try {
        const code = fs.readFileSync(filePath, 'utf8');
        return this.auditSource(code, label);
      } catch {
        return [];
      }
    }

    if (
      base.includes('mosquitto') ||
      base.includes('hivemq') ||
      base.includes('mqtt') ||
      ext === '.conf' ||
      ext === '.xml' ||
      ext === '.properties' ||
      ext === '.yml' ||
      ext === '.yaml'
    ) {
      return this.auditConfigFile(filePath, label);
    }

    return [];
  }

  /**
   * Audit directory recursively
   */
  auditDirectory(dirPath) {
    const findings = [];
    if (!dirPath || typeof dirPath !== 'string' || !fs.existsSync(dirPath)) return findings;

    const MAX_WALK_DEPTH = 64;
    const walk = (currentDir, depth = 0) => {
      if (depth > MAX_WALK_DEPTH) return;
      let entries;
      try {
        entries = fs.readdirSync(currentDir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        const full = path.join(currentDir, entry.name);
        if (entry.isDirectory()) {
          if (!entry.name.startsWith('.') && entry.name !== 'node_modules' && entry.name !== 'target' && entry.name !== 'build' && entry.name !== 'dist') {
            walk(full, depth + 1);
          }
        } else if (entry.isFile()) {
          const rel = path.relative(dirPath, full).replace(/\\/g, '/');
          findings.push(...this.auditFile(full, rel));
        }
      }
    };

    walk(dirPath);
    return findings;
  }

  /**
   * Export structured MQTT security audit report in JSON or Markdown format
   */
  exportMqttReport(findings, outputPath, format = 'json') {
    const safeOutputPath = resolveSafeExportPath(outputPath);
    const safeFindings = Array.isArray(findings) ? findings : [];
    const counts = {
      totalFindings: safeFindings.length,
      critical: safeFindings.filter(f => f.severity === 'CRITICAL').length,
      high: safeFindings.filter(f => f.severity === 'HIGH').length,
      medium: safeFindings.filter(f => f.severity === 'MEDIUM').length,
      low: safeFindings.filter(f => f.severity === 'LOW').length
    };

    const report = {
      subsystem: 'mqtt-security-verifier',
      version: '3.13.0',
      timestamp: new Date().toISOString(),
      ...counts,
      summary: { ...counts },
      findings: safeFindings
    };

    let content = '';
    const fmt = typeof format === 'string' ? format.toLowerCase() : 'json';
    const isMarkdown = fmt === 'markdown' || (safeOutputPath && safeOutputPath.toLowerCase().endsWith('.md'));

    if (!isMarkdown) {
      content = JSON.stringify(report, null, 2);
    } else {
      let md = `# Eclipse Mosquitto & HiveMQ MQTT Client Broker Security Audit Report\n\n`;
      md += `**Generated**: ${report.timestamp}\n`;
      md += `**Subsystem**: \`${report.subsystem}\` (v${report.version})\n\n`;

      md += `## Executive Summary\n\n`;
      md += `- **Total Findings**: ${report.summary.totalFindings}\n`;
      md += `- **Critical**: ${report.summary.critical}\n`;
      md += `- **High**: ${report.summary.high}\n`;
      md += `- **Medium**: ${report.summary.medium}\n`;
      md += `- **Low**: ${report.summary.low}\n\n`;

      md += `## Detailed Findings\n\n`;
      if (safeFindings.length === 0) {
        md += `*No MQTT topic injection or session exhaustion security vulnerabilities detected.*\n`;
      } else {
        for (const f of safeFindings) {
          const fileLabel = f.filename || f.file || 'unknown';
          const lang = fileLabel.endsWith('.kt') || fileLabel.endsWith('.kts')
            ? 'kotlin'
            : (fileLabel.endsWith('.yml') || fileLabel.endsWith('.yaml') ? 'yaml' : (fileLabel.endsWith('.conf') || fileLabel.endsWith('.xml') ? 'xml' : 'java'));
          md += `### [${f.severity}] ${f.ruleId}: ${f.name}\n\n`;
          md += `- **File**: \`${fileLabel}:${f.line}\`\n`;
          md += `- **CWE**: ${f.cwe}\n`;
          md += `- **Message**: ${f.message}\n`;
          md += `- **Code Snippet**:\n\`\`\`${lang}\n${f.snippet}\n\`\`\`\n`;
          md += `- **Remediation**: ${f.remediation}\n\n`;
        }
      }
      content = md;
    }

    if (safeOutputPath) {
      const dir = path.dirname(safeOutputPath);
      if (dir && !fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(safeOutputPath, content, 'utf8');
    }

    return content;
  }
}

/**
 * Functional audit helper
 */
export function auditMqtt(targetPath, options = {}) {
  const verifier = new MqttSecurityVerifier(options);
  if (fs.existsSync(targetPath)) {
    const stat = fs.statSync(targetPath);
    if (stat.isDirectory()) {
      return verifier.auditDirectory(targetPath);
    }
    return verifier.auditFile(targetPath);
  }
  return [];
}

/**
 * Functional report exporter helper
 */
export function exportMqttReport(findings, outputPath, format = 'json') {
  const verifier = new MqttSecurityVerifier();
  return verifier.exportMqttReport(findings, outputPath, format);
}
