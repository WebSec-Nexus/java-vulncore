// Role: WebAssembly (WASM) Sandbox Runtime Policy Verification & Binary Auditor
// Flow: Inspect Java/Kotlin WASM host integration AST + parse WASM bytecode sections -> detect unbounded memory, WASI escapes, reflection leaks, unverified binaries -> synthesize WASI sandboxing policies (JSON/YAML)
// Boundary: Pure JavaScript ESM, zero external dependencies (Node.js node:fs, node:path, node:crypto)

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

/**
 * WASM Security Rule Definitions
 */
export const WASM_SECURITY_RULES = {
  UNBOUNDED_MEMORY: {
    ruleId: 'WASM-SEC-001',
    name: 'Unbounded WASM Memory Allocation',
    description: 'WASM runtime or binary initialized with unbounded memory allocation limits (missing maximum page bounds), risking host JVM Denial-of-Service via linear memory expansion.',
    severity: 'HIGH',
    cwe: 'CWE-400',
    owasp: 'A05:2021-Security Misconfiguration',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    remediation: 'Configure explicit maximum memory limits on WASM instances (e.g., withMaximumPages(256) or max memory bounds in MemoryType/Manifest).'
  },
  INSECURE_WASI_IMPORTS: {
    ruleId: 'WASM-SEC-002',
    name: 'Insecure WASI Host Imports & System Call Capability Escapes',
    description: 'WASM runtime grants unrestricted WASI or host system call capabilities (e.g. inheritAll(), root preopenedDir("/"), allowAllAccess(true)), exposing host filesystem, network, or process execution.',
    severity: 'CRITICAL',
    cwe: 'CWE-250',
    owasp: 'A01:2021-Broken Access Control',
    cvssScore: 9.1,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    remediation: 'Apply principle of least privilege: isolate WASI with dedicated read-only/read-write preopened directories, disable host environment inheritance, and filter imported syscalls.'
  },
  REFLECTION_JNI_EXPOSURE: {
    ruleId: 'WASM-SEC-003',
    name: 'Unrestricted Host Reflection / JNI Bridge Exposure',
    description: 'WASM host function bridge exposes reflective JVM method execution (Method.invoke, Class.forName) or native JNI execution to untrusted guest WebAssembly modules.',
    severity: 'HIGH',
    cwe: 'CWE-749',
    owasp: 'A03:2021-Injection',
    cvssScore: 8.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L',
    remediation: 'Restrict host function callbacks to pure compute or well-defined domain primitives. Never bridge arbitrary Java reflection or process execution into WASM imports.'
  },
  UNVERIFIED_BINARY_LOADING: {
    ruleId: 'WASM-SEC-004',
    name: 'Unverified Binary Loading without Cryptographic Checksum',
    description: 'WASM binary loaded from filesystem or network without cryptographic digest (SHA-256) integrity verification, exposing host JVM to malicious bytecode tampering or supply-chain poisoning.',
    severity: 'MEDIUM',
    cwe: 'CWE-353',
    owasp: 'A08:2021-Software and Data Integrity Failures',
    cvssScore: 5.5,
    cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    remediation: 'Verify WASM bytecode integrity by computing and validating SHA-256 cryptographic hash before passing bytes to the WASM compiler or runtime engine.'
  }
};

/**
 * Decodes an unsigned LEB128 integer from a Buffer.
 * @param {Buffer} buffer
 * @param {number} offset
 * @returns {{ value: number, bytesRead: number }}
 */
export function readVarUint(buffer, offset) {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buffer.length) {
    const byte = buffer[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return { value: result, bytesRead: pos - offset };
}

/**
 * Decodes a UTF-8 string with length prefix (LEB128) from a Buffer.
 * @param {Buffer} buffer
 * @param {number} offset
 * @returns {{ str: string, bytesRead: number }}
 */
export function readWasmString(buffer, offset) {
  const lenInfo = readVarUint(buffer, offset);
  const strStart = offset + lenInfo.bytesRead;
  const strEnd = strStart + lenInfo.value;
  if (strEnd > buffer.length) {
    return { str: '', bytesRead: lenInfo.bytesRead };
  }
  const str = buffer.subarray(strStart, strEnd).toString('utf8');
  return { str, bytesRead: lenInfo.bytesRead + lenInfo.value };
}

/**
 * Validates and audits a WebAssembly binary (.wasm) file or buffer.
 * Inspects binary magic, version, section structure, memory bounds, and imported host capabilities.
 * @param {Buffer|string} bufferOrPath
 * @param {Object} [options={}]
 * @returns {Object} Validation report with findings and metadata
 */
export function validateWasmBinary(bufferOrPath, options = {}) {
  let buffer;
  let filePath = 'embedded.wasm';

  if (typeof bufferOrPath === 'string') {
    filePath = bufferOrPath;
    if (!fs.existsSync(filePath)) {
      return {
        valid: false,
        filePath,
        error: `WASM binary file not found: ${filePath}`,
        findings: []
      };
    }
    buffer = fs.readFileSync(filePath);
  } else if (Buffer.isBuffer(bufferOrPath)) {
    buffer = bufferOrPath;
    filePath = options.filePath || 'buffer.wasm';
  } else {
    return {
      valid: false,
      filePath,
      error: 'Invalid input: expected Buffer or file path string',
      findings: []
    };
  }

  // Check magic number (\0asm -> 0x00 0x61 0x73 0x6d)
  if (buffer.length < 8) {
    return {
      valid: false,
      filePath,
      error: 'Invalid WASM binary: file is smaller than 8-byte header',
      findings: []
    };
  }

  const magic = buffer.subarray(0, 4).toString('hex');
  if (magic !== '0061736d') {
    return {
      valid: false,
      filePath,
      error: `Invalid WASM magic header: expected 0061736d, got ${magic}`,
      findings: []
    };
  }

  const version = buffer.readUInt32LE(4);
  const sections = [];
  const memories = [];
  const imports = [];
  const exportsList = [];
  const findings = [];
  const warnings = [];

  let offset = 8;

  while (offset < buffer.length) {
    const sectionId = buffer[offset++];
    const lenInfo = readVarUint(buffer, offset);
    offset += lenInfo.bytesRead;

    const sectionLength = lenInfo.value;
    const sectionEnd = offset + sectionLength;

    if (sectionEnd > buffer.length) {
      warnings.push(`Section ${sectionId} length extends past buffer end`);
      break;
    }

    const sectionPayload = buffer.subarray(offset, sectionEnd);
    sections.push({ id: sectionId, length: sectionLength });

    // Section 2: Imports
    if (sectionId === 2) {
      let p = 0;
      const countInfo = readVarUint(sectionPayload, p);
      p += countInfo.bytesRead;

      for (let i = 0; i < countInfo.value && p < sectionPayload.length; i++) {
        const mod = readWasmString(sectionPayload, p);
        p += mod.bytesRead;
        const field = readWasmString(sectionPayload, p);
        p += field.bytesRead;
        if (p >= sectionPayload.length) break;

        const kind = sectionPayload[p++];
        let typeIdx = null;
        if (kind === 0) {
          // function import: type index
          const typeInfo = readVarUint(sectionPayload, p);
          typeIdx = typeInfo.value;
          p += typeInfo.bytesRead;
        } else if (kind === 1) {
          // table import: skip limits
          p += 3;
        } else if (kind === 2) {
          // memory import: limits
          const flag = sectionPayload[p++];
          const init = readVarUint(sectionPayload, p);
          p += init.bytesRead;
          let max = null;
          if ((flag & 1) !== 0) {
            const maxInfo = readVarUint(sectionPayload, p);
            max = maxInfo.value;
            p += maxInfo.bytesRead;
          }
          memories.push({ initial: init.value, maximum: max, isImport: true, module: mod.str, field: field.str });
        } else if (kind === 3) {
          // global import: skip type
          p += 2;
        }

        imports.push({
          module: mod.str,
          field: field.str,
          kind: kind === 0 ? 'function' : kind === 1 ? 'table' : kind === 2 ? 'memory' : 'global',
          typeIdx
        });

        // Audit for dangerous WASI system calls
        const isWasiModule = mod.str.startsWith('wasi_') || mod.str.includes('wasi');
        const dangerousSyscalls = ['proc_exit', 'fd_write', 'path_open', 'sock_send', 'environ_get', 'fd_read'];
        if (isWasiModule || dangerousSyscalls.includes(field.str)) {
          findings.push({
            ruleId: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.ruleId,
            name: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.name,
            description: `WASM binary imports privileged WASI host system call '${mod.str}::${field.str}' without capability sandbox restrictions.`,
            severity: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.severity,
            cwe: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cwe,
            owasp: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.owasp,
            cvssScore: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cvssScore,
            cvssVector: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cvssVector,
            file: filePath,
            line: 1,
            snippet: `import ${mod.str}.${field.str}`,
            remediation: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.remediation
          });
        }
      }
    }

    // Section 5: Memory
    if (sectionId === 5) {
      let p = 0;
      const countInfo = readVarUint(sectionPayload, p);
      p += countInfo.bytesRead;

      for (let i = 0; i < countInfo.value && p < sectionPayload.length; i++) {
        const flag = sectionPayload[p++];
        const initInfo = readVarUint(sectionPayload, p);
        p += initInfo.bytesRead;

        let max = null;
        const hasMax = (flag & 1) !== 0;
        if (hasMax) {
          const maxInfo = readVarUint(sectionPayload, p);
          max = maxInfo.value;
          p += maxInfo.bytesRead;
        }

        const memDef = { initial: initInfo.value, maximum: max, unbounded: !hasMax };
        memories.push(memDef);

        if (!hasMax || (max !== null && max > 16384)) {
          findings.push({
            ruleId: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.ruleId,
            name: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.name,
            description: `WASM binary defines linear memory with initial ${initInfo.value} pages but no maximum page limit (flags: ${flag}), allowing unbounded memory expansion up to host memory exhaustion.`,
            severity: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.severity,
            cwe: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.cwe,
            owasp: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.owasp,
            cvssScore: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.cvssScore,
            cvssVector: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.cvssVector,
            file: filePath,
            line: 1,
            snippet: `memory (initial: ${initInfo.value}, max: ${max ?? 'none'})`,
            remediation: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.remediation
          });
        }
      }
    }

    // Section 7: Export
    if (sectionId === 7) {
      let p = 0;
      const countInfo = readVarUint(sectionPayload, p);
      p += countInfo.bytesRead;

      for (let i = 0; i < countInfo.value && p < sectionPayload.length; i++) {
        const expName = readWasmString(sectionPayload, p);
        p += expName.bytesRead;
        if (p >= sectionPayload.length) break;
        const kind = sectionPayload[p++];
        const idxInfo = readVarUint(sectionPayload, p);
        p += idxInfo.bytesRead;

        exportsList.push({
          name: expName.str,
          kind: kind === 0 ? 'function' : kind === 1 ? 'table' : kind === 2 ? 'memory' : 'global',
          index: idxInfo.value
        });
      }
    }

    offset = sectionEnd;
  }

  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');

  return {
    valid: true,
    filePath,
    sha256,
    version,
    sections,
    memories,
    imports,
    exports: exportsList,
    findings,
    warnings,
    hasUnboundedMemory: memories.some(m => m.unbounded),
    hasWasiImports: imports.some(imp => imp.module.startsWith('wasi_') || imp.module.includes('wasi'))
  };
}

/**
 * Synthesizes a capability-based WASI sandboxing policy in JSON or YAML.
 * @param {Object} [options={}]
 * @returns {string} Formatted policy manifest
 */
export function generateWasiPolicy(options = {}) {
  const format = (options.format || 'json').toLowerCase();

  const policy = {
    apiVersion: 'wasm.security.java-vulncore/v1alpha1',
    kind: 'WasiSandboxPolicy',
    metadata: {
      name: options.name || 'default-wasi-sandbox',
      generatedAt: new Date().toISOString(),
      generator: 'java-vulncore v2.3.0'
    },
    spec: {
      runtime: options.runtime || 'wasmtime',
      enforcement: options.enforcement || 'enforcing',
      limits: {
        memory: {
          initialPages: options.initialPages || 16,
          maximumPages: options.maxPages || 256,
          pageSizeBytes: 65536
        },
        execution: {
          maxFuel: options.maxFuel || 50000000,
          timeoutMs: options.timeoutMs || 5000
        }
      },
      capabilities: {
        filesystem: {
          allowAbsolutePaths: false,
          preopenedDirectories: options.preopenedDirs || {
            readOnly: ['/app/data', '/app/config'],
            readWrite: ['/app/tmp']
          }
        },
        environment: {
          allowAll: false,
          allowedVariables: options.allowedEnv || ['ENV', 'LOG_LEVEL', 'LANG', 'TZ'],
          blockedVariables: ['AWS_*', 'DATABASE_*', 'SECRET_*', 'PASSWORD_*', 'PRIVATE_KEY*']
        },
        network: {
          allowOutbound: options.allowNetwork || false,
          allowedHosts: options.allowedHosts || [],
          allowedPorts: options.allowedPorts || []
        },
        syscalls: {
          allowList: options.allowedSyscalls || [
            'clock_time_get',
            'random_get',
            'sched_yield',
            'fd_read',
            'fd_write',
            'fd_close',
            'fd_seek'
          ],
          denyList: [
            'proc_exit',
            'sock_accept',
            'sock_recv',
            'sock_send',
            'sock_shutdown',
            'path_unlink_file',
            'path_remove_directory'
          ]
        }
      }
    }
  };

  if (format === 'yaml' || format === 'yml') {
    return serializeYaml(policy);
  }

  return JSON.stringify(policy, null, 2);
}

/**
 * Lightweight deterministic YAML serializer (zero external dependencies).
 */
function serializeYaml(obj, indent = 0) {
  const pad = '  '.repeat(indent);
  if (obj === null || obj === undefined) return 'null\n';
  if (typeof obj === 'string') {
    if (obj === '' || obj.includes(':') || obj.includes('#') || obj.includes('\n') || obj.startsWith('@') || obj.includes('"')) {
      return JSON.stringify(obj) + '\n';
    }
    return obj + '\n';
  }
  if (typeof obj === 'number' || typeof obj === 'boolean') {
    return String(obj) + '\n';
  }
  if (Array.isArray(obj)) {
    if (obj.length === 0) return '[]\n';
    let out = '';
    for (const item of obj) {
      if (typeof item === 'object' && item !== null) {
        const itemYaml = serializeYaml(item, indent + 1).trimStart();
        out += `${pad}- ${itemYaml}`;
      } else {
        out += `${pad}- ${serializeYaml(item, 0)}`;
      }
    }
    return out;
  }
  if (typeof obj === 'object') {
    const keys = Object.keys(obj);
    if (keys.length === 0) return '{}\n';
    let out = '';
    for (const key of keys) {
      const val = obj[key];
      if (typeof val === 'object' && val !== null && !Array.isArray(val) && Object.keys(val).length > 0) {
        out += `${pad}${key}:\n${serializeYaml(val, indent + 1)}`;
      } else if (Array.isArray(val)) {
        if (val.length === 0) {
          out += `${pad}${key}: []\n`;
        } else {
          out += `${pad}${key}:\n${serializeYaml(val, indent + 1)}`;
        }
      } else {
        out += `${pad}${key}: ${serializeYaml(val, 0)}`;
      }
    }
    return out;
  }
  return String(obj) + '\n';
}

/**
 * Programmatic WebAssembly Security & Sandbox Runtime Policy Auditor.
 */
export class WasmPolicyAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audits a Java/Kotlin AST for WASM host integrations and vulnerability rules (WASM-SEC-001..004).
   * @param {Object} ast - Parsed AST
   * @param {string} filePath - Source file path
   * @returns {Array<Object>} List of security findings
   */
  auditAst(ast, filePath = 'Source.java') {
    const findings = [];
    if (!ast) return findings;

    // Detect WASM host framework imports
    const isWasmHostSource = (ast.imports || []).some(imp => {
      const name = imp.name || imp.path || '';
      return (
        name.includes('com.dylibso.chicory') ||
        name.includes('io.github.kawamuray.wasmtime') ||
        name.includes('org.graalvm.polyglot') ||
        name.includes('org.extism.sdk') ||
        name.includes('org.wasmer') ||
        name.includes('wasm')
      );
    });

    for (const type of ast.types || []) {
      for (const method of type.methods || []) {
        if (!method.body) continue;

        let hasShaVerificationInMethod = false;

        // Pass 1: check if SHA/digest verification is present in this method
        JavaParser.walk(method.body, node => {
          if (node.type === ASTNodeType.METHOD_INVOCATION) {
            const m = node.methodName;
            if (m === 'digest' || m === 'verify' || m === 'sha256' || m === 'checkSum' || m === 'verifyChecksum') {
              hasShaVerificationInMethod = true;
            }
          }
        });

        // Pass 2: inspect invocations and object instantiations
        JavaParser.walk(method.body, node => {
          // Rule WASM-SEC-001: Unbounded Memory Allocation
          if (node.type === ASTNodeType.NEW_CLASS) {
            const cls = node.className;

            // Chicory: new Memory(initial) without maximum
            if (cls === 'Memory' && node.arguments?.length === 1) {
              findings.push({
                ruleId: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.ruleId,
                name: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.name,
                description: 'Chicory Memory instantiated with single initial page parameter without specifying maximum page limits, enabling unbounded guest memory consumption.',
                severity: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.severity,
                cwe: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.cwe,
                owasp: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.owasp,
                cvssScore: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.cvssScore,
                cvssVector: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.cvssVector,
                file: filePath,
                line: node.line || method.line,
                col: node.col,
                snippet: `new Memory(${node.arguments[0]?.value ?? ''})`,
                remediation: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.remediation
              });
            }

            // Wasmtime: new MemoryType(initial, false)
            if (cls === 'MemoryType') {
              const secondArg = node.arguments?.[1];
              const isUnbounded = !secondArg || secondArg.value === false || secondArg.name === 'false';
              if (isUnbounded) {
                findings.push({
                  ruleId: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.ruleId,
                  name: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.name,
                  description: 'Wasmtime MemoryType created without maximum page limits (unbounded grow capability), exposing JVM host to out-of-memory DoS.',
                  severity: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.severity,
                  cwe: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.cwe,
                  owasp: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.owasp,
                  cvssScore: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.cvssScore,
                  cvssVector: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.cvssVector,
                  file: filePath,
                  line: node.line || method.line,
                  col: node.col,
                  snippet: `new MemoryType(...)`,
                  remediation: WASM_SECURITY_RULES.UNBOUNDED_MEMORY.remediation
                });
              }
            }
          }

          if (node.type === ASTNodeType.METHOD_INVOCATION) {
            const m = node.methodName;

            // Rule WASM-SEC-002: Insecure WASI Host Imports & System Call Capability Escapes
            if (m === 'inheritAll' || m === 'inheritStdio' || m === 'inheritArgs' || m === 'inheritEnv') {
              findings.push({
                ruleId: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.ruleId,
                name: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.name,
                description: `Invoking WasiCtxBuilder.${m}() grants guest WebAssembly full access to host process environment and stdio streams.`,
                severity: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.severity,
                cwe: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cwe,
                owasp: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.owasp,
                cvssScore: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cvssScore,
                cvssVector: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cvssVector,
                file: filePath,
                line: node.line || method.line,
                col: node.col,
                snippet: `${m}()`,
                remediation: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.remediation
              });
            }

            if (m === 'preopenedDir') {
              const arg = node.arguments?.[0];
              const dirVal = arg?.value || arg?.raw || '';
              if (dirVal === '/' || dirVal === '"/"' || dirVal === "'.'" || dirVal === '.') {
                findings.push({
                  ruleId: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.ruleId,
                  name: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.name,
                  description: `WASI preopenedDir("${dirVal}") exposes the entire root/working filesystem tree to WASM guest sandboxed execution.`,
                  severity: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.severity,
                  cwe: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cwe,
                  owasp: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.owasp,
                  cvssScore: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cvssScore,
                  cvssVector: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cvssVector,
                  file: filePath,
                  line: node.line || method.line,
                  col: node.col,
                  snippet: `preopenedDir(${dirVal})`,
                  remediation: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.remediation
                });
              }
            }

            if (m === 'allowAllAccess' || m === 'allowNativeAccess') {
              const arg = node.arguments?.[0];
              const isTrue = arg?.value === true || arg?.name === 'true' || arg?.raw === 'true';
              if (isTrue) {
                findings.push({
                  ruleId: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.ruleId,
                  name: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.name,
                  description: `Polyglot Context.${m}(true) disables all sandbox boundary enforcements for WASM and guest runtimes.`,
                  severity: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.severity,
                  cwe: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cwe,
                  owasp: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.owasp,
                  cvssScore: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cvssScore,
                  cvssVector: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.cvssVector,
                  file: filePath,
                  line: node.line || method.line,
                  col: node.col,
                  snippet: `${m}(true)`,
                  remediation: WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.remediation
                });
              }
            }

            // Rule WASM-SEC-003: Unrestricted Host Reflection / JNI Bridge Exposure
            if (m === 'define' || m === 'addFunction' || m === 'putMember' || m === 'wrap') {
              // Check if node arguments or lambda reference reflection or Runtime exec
              let exposesReflection = false;
              let leakSnippet = '';
              JavaParser.walk(node, inner => {
                if (inner.type === ASTNodeType.METHOD_INVOCATION) {
                  const im = inner.methodName;
                  if (im === 'invoke' || im === 'forName' || im === 'exec' || im === 'loadLibrary') {
                    exposesReflection = true;
                    leakSnippet = `${im}(...)`;
                  }
                }
                if (inner.type === ASTNodeType.IDENTIFIER && (inner.name === 'ProcessBuilder' || inner.name === 'Method')) {
                  exposesReflection = true;
                  leakSnippet = inner.name;
                }
              });

              if (exposesReflection) {
                findings.push({
                  ruleId: WASM_SECURITY_RULES.REFLECTION_JNI_EXPOSURE.ruleId,
                  name: WASM_SECURITY_RULES.REFLECTION_JNI_EXPOSURE.name,
                  description: `WASM host function registered via ${m}() exposes reflective JVM execution or process execution (${leakSnippet}) to untrusted guest code.`,
                  severity: WASM_SECURITY_RULES.REFLECTION_JNI_EXPOSURE.severity,
                  cwe: WASM_SECURITY_RULES.REFLECTION_JNI_EXPOSURE.cwe,
                  owasp: WASM_SECURITY_RULES.REFLECTION_JNI_EXPOSURE.owasp,
                  cvssScore: WASM_SECURITY_RULES.REFLECTION_JNI_EXPOSURE.cvssScore,
                  cvssVector: WASM_SECURITY_RULES.REFLECTION_JNI_EXPOSURE.cvssVector,
                  file: filePath,
                  line: node.line || method.line,
                  col: node.col,
                  snippet: `${m}(... ${leakSnippet} ...)`,
                  remediation: WASM_SECURITY_RULES.REFLECTION_JNI_EXPOSURE.remediation
                });
              }
            }

            // Rule WASM-SEC-004: Unverified Binary Loading without Cryptographic Checksum
            if (
              (m === 'fromBytes' || m === 'load' || m === 'build' || m === 'compile' || m === 'readAllBytes') &&
              isWasmHostSource &&
              !hasShaVerificationInMethod
            ) {
              const arg = node.arguments?.[0];
              const argStr = arg?.value || arg?.name || '';
              if (
                argStr.toLowerCase().includes('wasm') ||
                m === 'compile' ||
                m === 'fromBytes' ||
                (node.caller && node.caller.name && node.caller.name.toLowerCase().includes('wasm'))
              ) {
                findings.push({
                  ruleId: WASM_SECURITY_RULES.UNVERIFIED_BINARY_LOADING.ruleId,
                  name: WASM_SECURITY_RULES.UNVERIFIED_BINARY_LOADING.name,
                  description: `WASM binary bytecode compiled or loaded via ${m}() without cryptographic checksum (SHA-256) validation in method context.`,
                  severity: WASM_SECURITY_RULES.UNVERIFIED_BINARY_LOADING.severity,
                  cwe: WASM_SECURITY_RULES.UNVERIFIED_BINARY_LOADING.cwe,
                  owasp: WASM_SECURITY_RULES.UNVERIFIED_BINARY_LOADING.owasp,
                  cvssScore: WASM_SECURITY_RULES.UNVERIFIED_BINARY_LOADING.cvssScore,
                  cvssVector: WASM_SECURITY_RULES.UNVERIFIED_BINARY_LOADING.cvssVector,
                  file: filePath,
                  line: node.line || method.line,
                  col: node.col,
                  snippet: `${m}(...)`,
                  remediation: WASM_SECURITY_RULES.UNVERIFIED_BINARY_LOADING.remediation
                });
              }
            }
          }
        });
      }
    }

    return findings;
  }

  /**
   * Audits source code directly.
   * @param {string} sourceCode
   * @param {string} filename
   * @returns {Array<Object>} Findings
   */
  auditSource(sourceCode, filename = 'Source.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    const ast = isKotlin ? KotlinParser.parse(sourceCode, filename) : JavaParser.parse(sourceCode, filename);
    return this.auditAst(ast, filename);
  }

  /**
   * Audits binary WASM file or buffer.
   */
  validateWasmBinary(bufferOrPath, options = {}) {
    return validateWasmBinary(bufferOrPath, options);
  }

  /**
   * Synthesizes capability sandboxing policy.
   */
  generateWasiPolicy(options = {}) {
    return generateWasiPolicy(options);
  }

  /**
   * Scans a target directory for WASM binaries and WASM host Java/Kotlin files.
   * @param {string} projectDir
   * @param {Object} options
   * @returns {Array<Object>} Combined findings
   */
  auditProject(projectDir, options = {}) {
    const findings = [];
    if (!fs.existsSync(projectDir)) return findings;

    function walk(dir) {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        const relPath = path.relative(projectDir, fullPath).replace(/\\/g, '/');

        if (entry.isDirectory()) {
          if (!['node_modules', '.git', 'target', 'build', 'dist'].includes(entry.name)) {
            walk(fullPath);
          }
        } else if (entry.isFile()) {
          const lower = entry.name.toLowerCase();

          // Audit raw WASM binary
          if (lower.endsWith('.wasm')) {
            try {
              const report = validateWasmBinary(fullPath);
              for (const f of report.findings) {
                f.file = relPath;
                findings.push(f);
              }
            } catch (err) {
              console.warn(`[WASM Notice] Error auditing binary ${relPath}: ${err.message}`);
            }
          }

          // Audit Java/Kotlin host integration code
          if (lower.endsWith('.java') || lower.endsWith('.kt') || lower.endsWith('.kts')) {
            try {
              const code = fs.readFileSync(fullPath, 'utf8');
              if (
                code.includes('chicory') ||
                code.includes('wasmtime') ||
                code.includes('wasmer') ||
                code.includes('extism') ||
                code.includes('org.graalvm.polyglot') ||
                code.includes('.wasm')
              ) {
                const isKotlin = lower.endsWith('.kt') || lower.endsWith('.kts');
                const ast = isKotlin ? KotlinParser.parse(code, relPath) : JavaParser.parse(code, relPath);
                const hostFindings = this.auditAst(ast, relPath);
                findings.push(...hostFindings);
              }
            } catch (err) {
              console.warn(`[WASM Notice] Error auditing source ${relPath}: ${err.message}`);
            }
          }
        }
      }
    }

    const stat = fs.statSync(projectDir);
    if (stat.isFile()) {
      if (projectDir.toLowerCase().endsWith('.wasm')) {
        findings.push(...validateWasmBinary(projectDir).findings);
      } else {
        findings.push(...this.auditSource(fs.readFileSync(projectDir, 'utf8'), projectDir));
      }
    } else {
      walk(projectDir);
    }

    return findings;
  }

  /**
   * Exports synthesized WASI capability sandboxing policy to a file.
   * @param {Object} options
   * @param {string} outputPath
   */
  exportWasiPolicy(options, outputPath) {
    const content = generateWasiPolicy(options);
    const resolved = path.resolve(process.cwd(), outputPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, content, 'utf8');
    return resolved;
  }
}
