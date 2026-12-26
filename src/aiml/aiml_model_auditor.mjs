// Role: AI/ML Model Deserialization & ONNX / TorchScript Security Auditor for Java & Kotlin
// Flow: Parse Java/Kotlin AST & manifests -> detect unsafe model weights loading, custom operators, insecure model repo SSRF, and unbounded tensor memory -> format findings and migration remediation
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering ONNX Runtime, DJL, TensorFlow, and PMML

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const AIML_SECURITY_RULES = {
  UNSAFE_MODEL_DESERIALIZATION: {
    ruleId: 'AIML-SEC-001',
    cwe: 'CWE-502',
    name: 'Unsafe AI/ML Deep Learning Model Deserialization & Weights Loading',
    severity: 'CRITICAL',
    description: 'Detects loading unverified AI/ML models (ONNX, PyTorch/TorchScript, DJL, TensorFlow, PMML) from dynamic parameters or paths without cryptographic hash/signature validation.'
  },
  CUSTOM_OPERATOR_CODE_EXECUTION: {
    ruleId: 'AIML-SEC-002',
    cwe: 'CWE-829',
    name: 'Unverified AI/ML Custom Operator & Native Dynamic Library Execution',
    severity: 'HIGH',
    description: 'Detects registration or dynamic linking of unverified custom ONNX / PyTorch operators or native DLL/SO libraries capable of arbitrary native code execution during model evaluation.'
  },
  INSECURE_MODEL_REPO_SSRF: {
    ruleId: 'AIML-SEC-003',
    cwe: 'CWE-918',
    name: 'Insecure Out-of-Process AI/ML Model Repository Ingestion & SSRF',
    severity: 'HIGH',
    description: 'Detects dynamic fetching of deep learning model checkpoints or weights directly from remote URLs, Hugging Face repos, or S3 buckets without domain allowlisting or TLS pinning.'
  },
  UNBOUNDED_TENSOR_ALLOCATION: {
    ruleId: 'AIML-SEC-004',
    cwe: 'CWE-400',
    name: 'Unbounded AI/ML Tensor Dimensions & Native Buffer Memory Exhaustion',
    severity: 'MEDIUM',
    description: 'Detects instantiation of ONNX tensors or DJL NDArrays from user-supplied dimensions or unvalidated buffer lengths leading to native memory exhaustion and JVM termination.'
  }
};

export class AimlModelAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for AI/ML model loading and inferencing routines
   * @param {object} ast AST root node
   * @param {string} filename Source file path
   * @param {string} source Source code content
   * @returns {Array<object>} Detected AI/ML security findings
   */
  auditAst(ast, filename = 'Source.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Rule checks on MethodInvocation
      if (node.type === 'MethodInvocation') {
        const methodName = node.methodName || node.name || '';
        const target = this._extractIdentifier(node.object || node.receiver || node.target);
        const argsList = node.arguments || node.args || [];
        const argText = this._extractArgumentSummary(argsList);

        // Rule AIML-SEC-001: Unsafe Deep Learning Model Deserialization & Loading
        const isModelLoadSink = (
          (methodName === 'createSession' && (target.includes('OrtEnvironment') || target.includes('env') || target.includes('ort') || !target)) ||
          (methodName === 'load' && (target.includes('Model') || target.includes('SavedModelBundle') || target.includes('TorchScript') || target.includes('DjlModel') || target.includes('ZooModel'))) ||
          (methodName === 'optModelPath' || methodName === 'optModelUrls') ||
          (methodName === 'readModel' && (target.includes('ModelZoo') || target.includes('Zoo'))) ||
          (methodName === 'unmarshal' && target.includes('PMML'))
        );

        if (isModelLoadSink) {
          const hasShaVerification = source.includes('sha256') || source.includes('SHA-256') || source.includes('checksum') || source.includes('verifyDigest') || source.includes('MessageDigest');

          if (!hasShaVerification) {
            findings.push({
              ruleId: AIML_SECURITY_RULES.UNSAFE_MODEL_DESERIALIZATION.ruleId,
              cwe: AIML_SECURITY_RULES.UNSAFE_MODEL_DESERIALIZATION.cwe,
              name: AIML_SECURITY_RULES.UNSAFE_MODEL_DESERIALIZATION.name,
              severity: AIML_SECURITY_RULES.UNSAFE_MODEL_DESERIALIZATION.severity,
              filename,
              line: node.line || 1,
              col: node.col || 1,
              snippet: lines[node.line - 1]?.trim() || `${target ? target + '.' : ''}${methodName}(${argText})`,
              message: `Unverified AI/ML model loading call '${target ? target + '.' : ''}${methodName}()' without preceding SHA-256 cryptographic digest verification. Malicious model checkpoints can trigger arbitrary code execution or native deserialization vulnerabilities.`,
              remediation: 'Verify the cryptographic SHA-256 integrity hash of the model file against a hardcoded or signed digest manifest before calling createSession() or Model.load().'
            });
          }
        }

        // Rule AIML-SEC-002: Custom Operator Native Code Execution
        const isCustomOpSink = (
          (methodName === 'registerCustomOpLibrary' || methodName === 'addCustomOp' || methodName === 'registerCustomOp') ||
          (methodName === 'loadLibrary' && target.includes('System') && (argText.includes('custom') || argText.includes('onnx') || argText.includes('op')))
        );

        if (isCustomOpSink) {
          findings.push({
            ruleId: AIML_SECURITY_RULES.CUSTOM_OPERATOR_CODE_EXECUTION.ruleId,
            cwe: AIML_SECURITY_RULES.CUSTOM_OPERATOR_CODE_EXECUTION.cwe,
            name: AIML_SECURITY_RULES.CUSTOM_OPERATOR_CODE_EXECUTION.name,
            severity: AIML_SECURITY_RULES.CUSTOM_OPERATOR_CODE_EXECUTION.severity,
            filename,
            line: node.line || 1,
            col: node.col || 1,
            snippet: lines[node.line - 1]?.trim() || `${target ? target + '.' : ''}${methodName}(${argText})`,
            message: `Registration of custom AI/ML operator library '${target ? target + '.' : ''}${methodName}(${argText})'. Dynamically loading custom operator native libraries permits arbitrary native code execution within the JVM runtime.`,
            remediation: 'Restrict custom operator loading to strictly vetted, digitally signed native dynamic libraries located in restricted read-only system directories.'
          });
        }

        // Rule AIML-SEC-003: Insecure Remote Model Repository Ingestion & SSRF
        const isRemoteRepoSink = (
          (methodName === 'optModelUrls' || methodName === 'downloadModel' || methodName === 'fetchModel') ||
          (methodName === 'openStream' && (source.includes('huggingface') || source.includes('tfhub.dev') || source.includes('s3://') || target.includes('huggingface') || argText.includes('huggingface'))) ||
          (methodName === 'createSession' && (argText.includes('http://') || argText.includes('https://')))
        );

        if (isRemoteRepoSink) {
          const hasDomainWhitelist = source.includes('ALLOWED_HOSTS') || source.includes('allowedDomains') || source.includes('getHost') || source.includes('whitelist');
          if (!hasDomainWhitelist) {
            findings.push({
              ruleId: AIML_SECURITY_RULES.INSECURE_MODEL_REPO_SSRF.ruleId,
              cwe: AIML_SECURITY_RULES.INSECURE_MODEL_REPO_SSRF.cwe,
              name: AIML_SECURITY_RULES.INSECURE_MODEL_REPO_SSRF.name,
              severity: AIML_SECURITY_RULES.INSECURE_MODEL_REPO_SSRF.severity,
              filename,
              line: node.line || 1,
              col: node.col || 1,
              snippet: lines[node.line - 1]?.trim() || `${target ? target + '.' : ''}${methodName}(${argText})`,
              message: `Dynamic remote AI/ML model ingestion '${target ? target + '.' : ''}${methodName}(${argText})' without domain allowlisting or TLS pinning. Untrusted URLs allow SSRF and remote malicious weight injection.`,
              remediation: 'Implement an explicit hostname allowlist (e.g. huggingface.co) and enforce TLS certificate pinning when retrieving external model artifacts.'
            });
          }
        }

        // Rule AIML-SEC-004: Unbounded Tensor Dimensions & Resource Exhaustion
        const isTensorCreationSink = (
          (methodName === 'createTensor' && (target.includes('OnnxTensor') || target.includes('OrtEnvironment') || target.includes('env') || !target)) ||
          (methodName === 'create' && (target.includes('NDArray') || target.includes('NDManager'))) ||
          (methodName === 'reshape' && (target.includes('Tensor') || target.includes('NDArray')))
        );

        if (isTensorCreationSink) {
          const hasBoundsCheck = source.includes('MAX_TENSOR') || source.includes('maxElements') || source.includes('checkShapeBounds') || source.includes('Math.min');
          if (!hasBoundsCheck) {
            findings.push({
              ruleId: AIML_SECURITY_RULES.UNBOUNDED_TENSOR_ALLOCATION.ruleId,
              cwe: AIML_SECURITY_RULES.UNBOUNDED_TENSOR_ALLOCATION.cwe,
              name: AIML_SECURITY_RULES.UNBOUNDED_TENSOR_ALLOCATION.name,
              severity: AIML_SECURITY_RULES.UNBOUNDED_TENSOR_ALLOCATION.severity,
              filename,
              line: node.line || 1,
              col: node.col || 1,
              snippet: lines[node.line - 1]?.trim() || `${target ? target + '.' : ''}${methodName}(${argText})`,
              message: `Unchecked tensor dimension allocation '${target ? target + '.' : ''}${methodName}(${argText})'. Allocating tensors from user-specified shapes without upper dimension thresholds causes unrecoverable native OOM and JVM termination.`,
              remediation: 'Validate input tensor shapes and total element counts against a safe maximum threshold (e.g. maxElements <= 10_000_000) prior to buffer allocation.'
            });
          }
        }
      }

      // Recurse into children
      for (const key of Object.keys(node)) {
        if (key === 'parent' || key === 'lock') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) visit(item, node);
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    visit(ast);
    return findings;
  }

  /**
   * Fast source code scanning
   */
  auditSource(source, filename = 'Source.java') {
    if (!source || typeof source !== 'string') return [];
    try {
      const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this._fallbackRegexAudit(source, filename);
    }
  }

  /**
   * Multi-file project audit
   */
  auditProject(projectDir, options = {}) {
    const findings = [];
    if (!fs.existsSync(projectDir)) return findings;

    const walk = (dir) => {
      let entries = [];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === 'target' || entry.name === 'build') {
          continue;
        }
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(fullPath);
        } else if (entry.isFile() && (entry.name.endsWith('.java') || entry.name.endsWith('.kt') || entry.name.endsWith('.kts'))) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            const fileFindings = this.auditSource(content, path.relative(projectDir, fullPath));
            findings.push(...fileFindings);
          } catch {}
        }
      }
    };

    walk(projectDir);
    return findings;
  }

  /**
   * Export structured report (.json or .md)
   */
  exportAimlReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      const mdLines = [
        '# AI/ML Model Deserialization & Inferencing Security Audit Report',
        '',
        `> Generated by java-vulncore AimlModelAuditor at ${new Date().toISOString()}`,
        `> Total Findings: ${findings.length}`,
        '',
        '| Rule ID | Severity | File : Line | Description | Remediation |',
        '| :--- | :--- | :--- | :--- | :--- |'
      ];
      for (const f of findings) {
        mdLines.push(`| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}:${f.line}\` | ${f.message.replace(/\|/g, '\\|')} | ${f.remediation.replace(/\|/g, '\\|')} |`);
      }
      mdLines.push('');
      fs.writeFileSync(outputPath, mdLines.join('\n'), 'utf8');
    } else {
      const jsonContent = {
        subsystem: 'aiml-model-auditor',
        version: '2.5.0',
        timestamp: new Date().toISOString(),
        totalFindings: findings.length,
        findings
      };
      fs.writeFileSync(outputPath, JSON.stringify(jsonContent, null, 2), 'utf8');
    }
  }

  _extractIdentifier(node) {
    if (!node) return '';
    if (typeof node === 'string') return node;
    if (node.type === 'Identifier') return node.name || '';
    if (node.type === 'MemberSelect' || node.type === 'MemberAccess' || node.type === 'FieldAccess') {
      const expr = node.expression || node.target;
      const target = this._extractIdentifier(expr);
      return target ? `${target}.${node.property || node.name}` : (node.property || node.name || '');
    }
    if (node.type === 'MethodInvocation') {
      const obj = this._extractIdentifier(node.object || node.receiver || node.target);
      const mName = node.methodName || node.name || '';
      return obj ? `${obj}.${mName}` : mName;
    }
    return '';
  }

  _extractArgumentSummary(args) {
    if (!args || !Array.isArray(args)) return '';
    return args.map(a => {
      if (!a) return '';
      if (a.type === 'Literal') return String(a.value);
      if (a.type === 'Identifier') return a.name || '';
      if (a.type === 'MethodInvocation') return `${a.methodName || a.name || 'call'}()`;
      if (a.type === 'BinaryExpression') return 'binaryExpr';
      return 'expr';
    }).join(', ');
  }

  _fallbackRegexAudit(source, filename) {
    const findings = [];
    const lines = source.split(/\r?\n/);
    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      if (line.includes('createSession') || line.includes('Model.load') || line.includes('optModelPath')) {
        if (!source.includes('SHA-256') && !source.includes('sha256')) {
          findings.push({
            ruleId: AIML_SECURITY_RULES.UNSAFE_MODEL_DESERIALIZATION.ruleId,
            cwe: AIML_SECURITY_RULES.UNSAFE_MODEL_DESERIALIZATION.cwe,
            name: AIML_SECURITY_RULES.UNSAFE_MODEL_DESERIALIZATION.name,
            severity: AIML_SECURITY_RULES.UNSAFE_MODEL_DESERIALIZATION.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: line.trim(),
            message: 'Potential unverified AI/ML deep learning model loading routine detected via heuristic scan.',
            remediation: 'Verify the cryptographic SHA-256 integrity hash of model files prior to loading.'
          });
        }
      }
      if (line.includes('registerCustomOp') || line.includes('registerCustomOpLibrary')) {
        findings.push({
          ruleId: AIML_SECURITY_RULES.CUSTOM_OPERATOR_CODE_EXECUTION.ruleId,
          cwe: AIML_SECURITY_RULES.CUSTOM_OPERATOR_CODE_EXECUTION.cwe,
          name: AIML_SECURITY_RULES.CUSTOM_OPERATOR_CODE_EXECUTION.name,
          severity: AIML_SECURITY_RULES.CUSTOM_OPERATOR_CODE_EXECUTION.severity,
          filename,
          line: lineNum,
          col: 1,
          snippet: line.trim(),
          message: 'AI/ML custom operator library registration detected via heuristic scan.',
          remediation: 'Restrict custom operators to verified and signed native modules.'
        });
      }
    });
    return findings;
  }
}
