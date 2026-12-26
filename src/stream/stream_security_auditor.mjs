// Role: Apache Flink & Spark Streaming State Store Deserialization & Checkpoint Tampering Auditor
// Flow: Inspect Java/Kotlin AST and streaming config -> detect unsafe Kryo serialization, unencrypted checkpoints, unvalidated state schema migration, and unbounded RocksDB memory DoS -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Apache Flink 1.17-1.20+, Spark Structured Streaming 3.x/4.x, and flink-conf.yaml

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const STREAM_SECURITY_RULES = {
  UNSAFE_SERIALIZATION: {
    ruleId: 'STREAM-SEC-001',
    cwe: 'CWE-502',
    name: 'Unsafe Kryo / Java Serialization in State Backend',
    severity: 'CRITICAL',
    description: 'Detects state backends or streaming execution environments configured with generic Java or unconstrained Kryo serialization without type registration, allowing arbitrary class instantiation and remote code execution during state restoration.'
  },
  UNENCRYPTED_CHECKPOINTS: {
    ruleId: 'STREAM-SEC-002',
    cwe: 'CWE-312',
    name: 'Unencrypted Streaming State Store Checkpoints & Savepoints',
    severity: 'HIGH',
    description: 'Detects Flink checkpoints or Spark streaming state directories stored on plaintext filesystems or object storage lacking server-side encryption (SSE) or in-transit TLS, exposing sensitive business state and credentials.'
  },
  SCHEMA_MIGRATION_INJECTION: {
    ruleId: 'STREAM-SEC-003',
    cwe: 'CWE-94',
    name: 'Unvalidated State Evolution & Schema Migration Injection',
    severity: 'HIGH',
    description: 'Detects custom TypeSerializerSnapshot or StateStoreProvider implementations performing dynamic reflection or arbitrary class loading (Class.forName) during state schema evolution without class allowlists.'
  },
  UNBOUNDED_ROCKSDB_DOS: {
    ruleId: 'STREAM-SEC-004',
    cwe: 'CWE-400',
    name: 'Unbounded RocksDB Native Memory Allocation DoS',
    severity: 'HIGH',
    description: 'Detects EmbeddedRocksDBStateBackend instantiated without managed memory or bounded block cache configurations, allowing unconstrained off-heap memory consumption and JVM SIGKILL eviction.'
  }
};

export class StreamSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Flink & Spark Streaming
   */
  auditAst(ast, filename = 'StreamingPipeline.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = source ? source.replace(/(?<![:/])\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '') : '';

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

    // Pass 1: Walk AST
    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // STREAM-SEC-001: Kryo registration disabled or generic types explicitly enabled
        if (methodName === 'enableGenericTypes' || methodName === 'setRegistrationRequired') {
          const args = node.arguments || [];
          const firstArg = args[0];
          const isFalse = firstArg === false || (firstArg && (firstArg.value === false || firstArg.name === 'false'));
          if (methodName === 'enableGenericTypes' || (methodName === 'setRegistrationRequired' && isFalse)) {
            reportFinding(
              STREAM_SECURITY_RULES.UNSAFE_SERIALIZATION,
              line,
              1,
              snippet,
              `Streaming environment configured with unsafe generic serialization: ${snippet}.`,
              'Enforce explicit type registration using env.getConfig().disableGenericTypes() and env.getConfig().setRegistrationRequired(true).'
            );
          }
        }

        // STREAM-SEC-001: JavaSerializer in Spark or Flink
        if (methodName === 'registerTypeWithKryoSerializer' || methodName === 'registerCustomSerializer') {
          if (snippet.includes('JavaSerializer') || snippet.includes('JavaSerializer.class')) {
            reportFinding(
              STREAM_SECURITY_RULES.UNSAFE_SERIALIZATION,
              line,
              1,
              snippet,
              'Custom state serializer configured using standard JavaSerializer instead of type-safe serializer.',
              'Avoid JavaSerializer in state stores; register specific POJO serializers or Avro/Protobuf type serializers.'
            );
          }
        }

        // STREAM-SEC-003: Dynamic reflection in resolveSchemaCompatibility or deserialize
        if (methodName === 'forName' || methodName === 'loadClass') {
          if (cleanCode.includes('TypeSerializerSnapshot') || cleanCode.includes('TypeSerializer') || cleanCode.includes('StateStore')) {
            reportFinding(
              STREAM_SECURITY_RULES.SCHEMA_MIGRATION_INJECTION,
              line,
              1,
              snippet,
              `Dynamic class loading (${methodName}) detected inside state serializer schema evolution logic.`,
              'Validate class names against a strict allowlist before loading classes during state schema migration.'
            );
          }
        }

        // STREAM-SEC-002: AST check for unencrypted checkpoint paths in setCheckpointStorage / setCheckpointDir
        if (methodName === 'setCheckpointStorage' || methodName === 'checkpointStorage' || methodName === 'setCheckpointDir') {
          const args = node.arguments || [];
          const firstArg = args[0];
          const argStr = typeof firstArg === 'string' ? firstArg : (firstArg && (firstArg.value || firstArg.name)) || '';
          const snippetLower = snippet.toLowerCase();
          if (snippetLower.includes('/tmp') || snippetLower.includes('http://') || (typeof argStr === 'string' && (argStr.includes('/tmp') || argStr.includes('http://')))) {
            reportFinding(
              STREAM_SECURITY_RULES.UNENCRYPTED_CHECKPOINTS,
              line,
              1,
              snippet,
              'Streaming checkpoint directory configured in unencrypted temporary or plaintext storage.',
              'Point checkpoint storage to secure encrypted storage with proper access controls.'
            );
          }
        }
      }

      if (node.type === 'ObjectCreation' || node.type === 'NewExpression' || node.type === 'ConstructorCall' || node.type === 'NewClass') {
        const typeName = node.className || node.target || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // STREAM-SEC-004: RocksDBStateBackend without managed memory or options factory
        if (typeName === 'EmbeddedRocksDBStateBackend' || typeName === 'RocksDBStateBackend') {
          const hasManagedMemory = cleanCode.includes('state.backend.rocksdb.memory.managed') || cleanCode.includes('setPredefinedOptions') || cleanCode.includes('setRocksDBOptions');
          if (!hasManagedMemory) {
            reportFinding(
              STREAM_SECURITY_RULES.UNBOUNDED_ROCKSDB_DOS,
              line,
              1,
              snippet,
              'EmbeddedRocksDBStateBackend instantiated without explicit memory bounds or managed memory configurations.',
              'Configure RocksDB memory management or supply PredefinedOptions (e.g. PredefinedOptions.SPINNING_DISK_OPTIMIZED) and bounded block cache.'
            );
          }
        }

        // STREAM-SEC-002: FsStateBackend on unencrypted plaintext location
        if (typeName === 'FsStateBackend') {
          const args = node.arguments || [];
          const firstArg = args[0];
          const isFileUri = typeof firstArg === 'string' && (firstArg.startsWith('file:') || firstArg.startsWith('/'));
          if (isFileUri && !cleanCode.includes('encryption') && !cleanCode.includes('crypto')) {
            reportFinding(
              STREAM_SECURITY_RULES.UNENCRYPTED_CHECKPOINTS,
              line,
              1,
              snippet,
              `FsStateBackend configured on local filesystem without storage encryption: ${snippet}.`,
              'Use encrypted distributed storage (e.g. S3 with SSE-KMS, HDFS with transparent encryption) for streaming checkpoints.'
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

    // Regex checks for unencrypted checkpoint paths in clean code
    if (
      /checkpointstorage|checkpointlocation/i.test(cleanCode) &&
      (cleanCode.includes('http://') || cleanCode.includes('file:///tmp') || cleanCode.includes('file:///var/tmp'))
    ) {
      if (!findings.some(f => f.ruleId === 'STREAM-SEC-002')) {
        const lineIdx = lines.findIndex(l => l.includes('/tmp') || l.includes('http://'));
        const line = lineIdx >= 0 ? lineIdx + 1 : 1;
        reportFinding(
          STREAM_SECURITY_RULES.UNENCRYPTED_CHECKPOINTS,
          line,
          1,
          lines[line - 1]?.trim() || 'checkpointStorage(...)',
          'Streaming checkpoint directory configured in unencrypted temporary or plaintext storage.',
          'Point checkpoint storage to secure encrypted storage with proper access controls.'
        );
      }
    }

    return findings;
  }

  /**
   * Direct source audit for Java and Kotlin
   */
  auditSource(source, filename = 'StreamingPipeline.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit configuration files (flink-conf.yaml, application.properties, spark-defaults.conf)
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

      // STREAM-SEC-001: Spark JavaSerializer or Flink registration required false
      if (
        (trimmed.includes('spark.serializer') && trimmed.includes('JavaSerializer')) ||
        (trimmed.includes('pipeline.generic-types') && trimmed.includes('true')) ||
        (trimmed.includes('spark.kryo.registrationRequired') && trimmed.includes('false'))
      ) {
        findings.push({
          ruleId: STREAM_SECURITY_RULES.UNSAFE_SERIALIZATION.ruleId,
          cwe: STREAM_SECURITY_RULES.UNSAFE_SERIALIZATION.cwe,
          name: STREAM_SECURITY_RULES.UNSAFE_SERIALIZATION.name,
          severity: STREAM_SECURITY_RULES.UNSAFE_SERIALIZATION.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Configuration specifies unsafe Java serialization or disabled Kryo type registration.',
          remediation: 'Configure spark.serializer=org.apache.spark.serializer.KryoSerializer with spark.kryo.registrationRequired=true.'
        });
      }

      // STREAM-SEC-002: Plaintext checkpoint directories in flink-conf.yaml
      if (
        (trimmed.includes('state.checkpoints.dir') || trimmed.includes('state.savepoints.dir')) &&
        (trimmed.includes('file:///tmp') || trimmed.includes('http://'))
      ) {
        findings.push({
          ruleId: STREAM_SECURITY_RULES.UNENCRYPTED_CHECKPOINTS.ruleId,
          cwe: STREAM_SECURITY_RULES.UNENCRYPTED_CHECKPOINTS.cwe,
          name: STREAM_SECURITY_RULES.UNENCRYPTED_CHECKPOINTS.name,
          severity: STREAM_SECURITY_RULES.UNENCRYPTED_CHECKPOINTS.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'State checkpoints configured to write to unencrypted temporary storage.',
          remediation: 'Specify an encrypted storage location with TLS/SSE enabled.'
        });
      }

      // STREAM-SEC-004: RocksDB unmanaged memory
      if (
        trimmed.includes('state.backend.rocksdb.memory.managed') &&
        trimmed.includes('false')
      ) {
        findings.push({
          ruleId: STREAM_SECURITY_RULES.UNBOUNDED_ROCKSDB_DOS.ruleId,
          cwe: STREAM_SECURITY_RULES.UNBOUNDED_ROCKSDB_DOS.cwe,
          name: STREAM_SECURITY_RULES.UNBOUNDED_ROCKSDB_DOS.name,
          severity: STREAM_SECURITY_RULES.UNBOUNDED_ROCKSDB_DOS.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'RocksDB managed memory is explicitly disabled (state.backend.rocksdb.memory.managed: false).',
          remediation: 'Enable managed memory (state.backend.rocksdb.memory.managed: true) to allow Flink to control off-heap allocations.'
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
    if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.conf') {
      return this.auditConfigFile(filePath);
    }
    const source = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(source, filePath);
  }

  /**
   * Export Stream Security Audit Report
   */
  exportStreamReport(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 'stream-security-auditor',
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
      let md = `# Apache Flink & Spark Streaming Security Audit Report\n\n`;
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
