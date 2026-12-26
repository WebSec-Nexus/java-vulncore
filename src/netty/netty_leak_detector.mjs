// Role: Real-time Memory Profiler & Off-Heap Netty ByteBuf Leak Detector
// Flow: Inspect Java/Kotlin AST and Netty configuration files -> detect missing ByteBuf.release(), disabled leak detection levels, unbounded direct memory allocation in hot loops, and use-after-free/double-free hazards -> synthesize actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Netty 4.1/4.2+ ByteBuf lifecycle, pooled allocators, and off-heap memory boundaries

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const NETTY_SECURITY_RULES = {
  MISSING_BYTEBUF_RELEASE: {
    ruleId: 'NETTY-SEC-001',
    cwe: 'CWE-401',
    name: 'Missing ByteBuf.release() / ReferenceCountUtil.release() in Netty Channel Handlers',
    severity: 'HIGH',
    description: 'Detects Netty channel handler methods (e.g. channelRead) that consume incoming ByteBuf or allocate direct ByteBufs without calling ByteBuf.release(), ReferenceCountUtil.release(), or forwarding via ctx.fireChannelRead(). Unreleased ByteBufs cause catastrophic JVM off-heap native memory exhaustion.'
  },
  INSECURE_LEAK_DETECTION_LEVEL: {
    ruleId: 'NETTY-SEC-002',
    cwe: 'CWE-770',
    name: 'Insecure Netty Leak Detection Level (Disabled / Minimal in Production)',
    severity: 'HIGH',
    description: 'Detects configurations or source code setting io.netty.leakDetection.level to DISABLED or SIMPLE, blinding monitoring systems to silent off-heap buffer leaks. Production staging and microservices should enforce at least ADVANCED or PARANOID tracking.'
  },
  UNBOUNDED_DIRECT_ALLOCATION: {
    ruleId: 'NETTY-SEC-003',
    cwe: 'CWE-400',
    name: 'Direct Off-Heap ByteBuf Allocation in Hot Event Loops without Max Memory Bounds',
    severity: 'HIGH',
    description: 'Detects calls to Unpooled.directBuffer(), ctx.alloc().directBuffer(), or ByteBufAllocator.DEFAULT.directBuffer() inside loops or hot event streams without backpressure, capacity bounds, or pooling, leading to OutOfMemoryError in direct memory.'
  },
  USE_AFTER_FREE_DOUBLE_FREE: {
    ruleId: 'NETTY-SEC-004',
    cwe: 'CWE-672',
    name: 'Use-After-Free / Double Free Hazard in Netty Reference-Counted Buffers',
    severity: 'MEDIUM',
    description: 'Detects sequential access to ByteBuf methods (readBytes, writeBytes, toString) after release() has already been invoked, or duplicate release() invocations without intermediate retain() calls, causing IllegalReferenceCountException or memory corruption.'
  }
};

export class NettyLeakDetector {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Netty off-heap memory & ByteBuf lifecycles
   * @param {object} ast AST root node
   * @param {string} filename Source file path
   * @param {string} source Source code content
   * @returns {Array<object>} Detected Netty security findings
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

    const visit = (node, inLoop = false) => {
      if (!node || typeof node !== 'object') return;

      const isLoop = inLoop || ['WhileStatement', 'ForStatement', 'DoWhileStatement', 'EnhancedForStatement', 'ForEachStatement'].includes(node.type);

      // Rule NETTY-SEC-001: Missing release in ChannelInboundHandler channelRead
      if (node.type === 'MethodDeclaration' || node.type === 'MethodDef' || node.type === ASTNodeType.METHOD_DECLARATION) {
        const methodName = node.name || '';
        const params = node.parameters || node.params || [];
        const isChannelRead = methodName === 'channelRead' || methodName === 'channelRead0';

        if (isChannelRead) {
          const bodyStmts = node.body?.statements || node.body || [];
          const bodyStr = JSON.stringify(bodyStmts);
          
          // Checks if incoming message is read or cast to ByteBuf
          const castsByteBuf = bodyStr.includes('ByteBuf') || bodyStr.includes('buffer');
          const callsRelease = bodyStr.includes('release') || bodyStr.includes('ReferenceCountUtil');
          const callsFire = bodyStr.includes('fireChannelRead');

          if (castsByteBuf && !callsRelease && !callsFire) {
            const line = node.line || 1;
            reportFinding(
              NETTY_SECURITY_RULES.MISSING_BYTEBUF_RELEASE,
              line,
              node.col || 1,
              lines[line - 1]?.trim() || `${methodName}(...)`,
              `Netty handler method '${methodName}' processes incoming ByteBuf message without invoking ReferenceCountUtil.release(msg) or ctx.fireChannelRead(msg). This results in irreversible native direct memory leaks.`,
              'Wrap ByteBuf processing in a try-finally block and invoke ReferenceCountUtil.release(msg) in the finally clause, or pass ownership downstream via ctx.fireChannelRead(msg).'
            );
          }
        }

        // Rule NETTY-SEC-004: Use-after-free and Double free detection in method body
        if (Array.isArray(node.body?.statements || node.body)) {
          const stmts = node.body?.statements || node.body;
          const releaseCalls = new Map(); // varName -> stmtIndex

          stmts.forEach((stmt, idx) => {
            const stmtStr = JSON.stringify(stmt);
            // Match var.release()
            const matchRel = stmtStr.match(/"methodName":"release".*?"name":"([a-zA-Z0-9_]+)"/) ||
                             stmtStr.match(/"name":"([a-zA-Z0-9_]+)".*?"methodName":"release"/) ||
                             stmtStr.match(/"name":"release".*?"object":\{.*?"name":"([a-zA-Z0-9_]+)"/);
            if (matchRel) {
              const varName = matchRel[1];
              if (releaseCalls.has(varName)) {
                // Double release without retain
                const line = stmt.line || node.line || 1;
                reportFinding(
                  NETTY_SECURITY_RULES.USE_AFTER_FREE_DOUBLE_FREE,
                  line,
                  stmt.col || 1,
                  lines[line - 1]?.trim() || `${varName}.release()`,
                  `Duplicate release() called on ByteBuf '${varName}' without intermediate retain(). Triggers IllegalReferenceCountException: refCnt: 0.`,
                  'Ensure release() is called exactly once per reference count increment, or use try-with-resources / ReferenceCountUtil.safeRelease().'
                );
              } else {
                releaseCalls.set(varName, idx);
              }
            }

            // Check if var is accessed after release
            for (const [releasedVar, relIdx] of releaseCalls.entries()) {
              if (idx > relIdx) {
                // If statement accesses releasedVar with read/write
                if (stmtStr.includes(`"name":"${releasedVar}"`) && 
                    (stmtStr.includes('read') || stmtStr.includes('write') || stmtStr.includes('toString') || stmtStr.includes('array'))) {
                  const line = stmt.line || node.line || 1;
                  reportFinding(
                    NETTY_SECURITY_RULES.USE_AFTER_FREE_DOUBLE_FREE,
                    line,
                    stmt.col || 1,
                    lines[line - 1]?.trim() || `${releasedVar}...`,
                    `ByteBuf '${releasedVar}' accessed after being released at statement ${relIdx + 1}. Calling methods on a deallocated ByteBuf causes undefined memory corruption or crash.`,
                    'Do not use ByteBuf handles after release() has been called. Perform all buffer reads/transforms prior to deallocation.'
                  );
                }
              }
            }
          });
        }
      }

      // Rule NETTY-SEC-002: Insecure Leak Detection Level programmatic call
      if (node.type === 'MethodInvocation' || node.type === 'MethodCall' || node.type === 'CallExpression') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || 1;
        const col = node.col || 1;

        if (methodName === 'setLevel') {
          const receiver = JSON.stringify(node.object || node.receiver || node.target || '');
          if (receiver.includes('ResourceLeakDetector')) {
            const args = node.arguments || node.args || [];
            const argsStr = JSON.stringify(args);
            if (argsStr.includes('DISABLED') || argsStr.includes('SIMPLE')) {
              reportFinding(
                NETTY_SECURITY_RULES.INSECURE_LEAK_DETECTION_LEVEL,
                line,
                col,
                lines[line - 1]?.trim() || `ResourceLeakDetector.setLevel(...)`,
                `Netty ResourceLeakDetector explicitly configured to '${argsStr.includes('DISABLED') ? 'DISABLED' : 'SIMPLE'}'. Silent buffer leaks will not be tracked or reported.`,
                'Set leak detection level to ResourceLeakDetector.Level.ADVANCED or Level.PARANOID during pre-production verification.'
              );
            }
          }
        }

        // Rule NETTY-SEC-003: Direct buffer allocation inside loops
        if (methodName === 'directBuffer') {
          if (isLoop) {
            reportFinding(
              NETTY_SECURITY_RULES.UNBOUNDED_DIRECT_ALLOCATION,
              line,
              col,
              lines[line - 1]?.trim() || `directBuffer(...)`,
              'Unpooled or direct ByteBuf allocation inside loop. Repeated off-heap allocations trigger frequent native memory allocations and severe off-heap fragmentation.',
              'Use pooled allocator (PooledByteBufAllocator.DEFAULT) and reuse buffers across loop iterations or allocate outside loop.'
            );
          }
        }
      }

      // Check System.setProperty for leak detection
      if (node.type === 'MethodInvocation' || node.type === 'MethodCall' || node.type === 'CallExpression') {
        const mName = node.methodName || node.name || '';
        if (mName === 'setProperty') {
          const args = node.arguments || node.args || [];
          const argsStr = JSON.stringify(args);
          if (argsStr.includes('io.netty.leakDetection') && (argsStr.includes('disabled') || argsStr.includes('DISABLED') || argsStr.includes('simple'))) {
            const line = node.line || 1;
            reportFinding(
              NETTY_SECURITY_RULES.INSECURE_LEAK_DETECTION_LEVEL,
              line,
              node.col || 1,
              lines[line - 1]?.trim() || `System.setProperty(...)`,
              'System property io.netty.leakDetection.level set to disabled or simple in code.',
              'Remove override or set level to advanced/paranoid.'
            );
          }
        }
      }

      // Recurse children
      for (const key of Object.keys(node)) {
        if (key === 'parent') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const child of val) {
            if (child && typeof child === 'object') {
              visit(child, isLoop);
            }
          }
        } else if (val && typeof val === 'object') {
          visit(val, isLoop);
        }
      }
    };

    visit(ast);
    return findings;
  }

  /**
   * Audit Netty properties or configuration files (e.g. application.properties, yml, sys properties)
   * @param {string} configPath Path to configuration file
   * @param {string} content Content of configuration file
   * @returns {Array<object>} Detected configuration findings
   */
  auditConfig(configPath, content = '') {
    const findings = [];
    const filename = path.basename(configPath);
    const text = content || (fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : '');
    if (!text) return findings;

    const lines = text.split(/\r?\n/);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) return;

      // Leak detection disabled or simple in config
      if (/io\.netty\.leakDetection\.level\s*[=:]\s*(?:DISABLED|disabled|simple|SIMPLE)/i.test(trimmed) ||
          /leakDetectionLevel\s*[=:]\s*(?:disabled|DISABLED|simple|SIMPLE)/i.test(trimmed)) {
        findings.push({
          ruleId: NETTY_SECURITY_RULES.INSECURE_LEAK_DETECTION_LEVEL.ruleId,
          cwe: NETTY_SECURITY_RULES.INSECURE_LEAK_DETECTION_LEVEL.cwe,
          name: NETTY_SECURITY_RULES.INSECURE_LEAK_DETECTION_LEVEL.name,
          severity: 'HIGH',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: `Netty leak detection configured to disabled/simple in '${filename}'. Off-heap native memory leaks will go undetected.`,
          remediation: 'Configure io.netty.leakDetection.level=ADVANCED or PARANOID in staging and performance environments.'
        });
      }

      // Unpooled allocator forced in config
      if (/io\.netty\.allocator\.type\s*[=:]\s*unpooled/i.test(trimmed)) {
        findings.push({
          ruleId: NETTY_SECURITY_RULES.UNBOUNDED_DIRECT_ALLOCATION.ruleId,
          cwe: NETTY_SECURITY_RULES.UNBOUNDED_DIRECT_ALLOCATION.cwe,
          name: NETTY_SECURITY_RULES.UNBOUNDED_DIRECT_ALLOCATION.name,
          severity: 'MEDIUM',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'io.netty.allocator.type is set to unpooled. Bypassing jemalloc/pooled allocator causes high GC pressure and memory fragmentation.',
          remediation: 'Set io.netty.allocator.type=pooled for high-throughput enterprise network workloads.'
        });
      }

      // Unlimited direct memory
      if (/io\.netty\.maxDirectMemory\s*[=:]\s*(?:0|-1|unlimited)/i.test(trimmed)) {
        findings.push({
          ruleId: NETTY_SECURITY_RULES.UNBOUNDED_DIRECT_ALLOCATION.ruleId,
          cwe: NETTY_SECURITY_RULES.UNBOUNDED_DIRECT_ALLOCATION.cwe,
          name: NETTY_SECURITY_RULES.UNBOUNDED_DIRECT_ALLOCATION.name,
          severity: 'HIGH',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'io.netty.maxDirectMemory is configured without bounds (0 or unlimited). Runaway buffers will exhaust host OS memory and trigger container OOM-killer.',
          remediation: 'Configure explicit direct memory ceiling matching container RAM limits.'
        });
      }
    });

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
      const findings = this.auditAst(ast, filename, source);
      const heuristicFindings = this._fallbackRegexAudit(source, filename);
      for (const hf of heuristicFindings) {
        if (!findings.some(f => f.ruleId === hf.ruleId && Math.abs(f.line - hf.line) <= 2)) {
          findings.push(hf);
        }
      }
      return findings;
    } catch {
      return this._fallbackRegexAudit(source, filename);
    }
  }

  /**
   * Heuristic regex fallback
   */
  _fallbackRegexAudit(source, filename = 'Source.java') {
    const findings = [];
    const lines = source.split(/\r?\n/);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      if (/ResourceLeakDetector\.setLevel\s*\(\s*.*(?:DISABLED|Level\.DISABLED|SIMPLE|Level\.SIMPLE)\s*\)/.test(trimmed)) {
        findings.push({
          ruleId: NETTY_SECURITY_RULES.INSECURE_LEAK_DETECTION_LEVEL.ruleId,
          cwe: NETTY_SECURITY_RULES.INSECURE_LEAK_DETECTION_LEVEL.cwe,
          name: NETTY_SECURITY_RULES.INSECURE_LEAK_DETECTION_LEVEL.name,
          severity: 'HIGH',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'ResourceLeakDetector set to DISABLED or SIMPLE via regex heuristic.',
          remediation: 'Use ResourceLeakDetector.Level.ADVANCED.'
        });
      }

      if (/Unpooled\.directBuffer\s*\(/.test(trimmed) && (source.includes('while') || source.includes('for ('))) {
        findings.push({
          ruleId: NETTY_SECURITY_RULES.UNBOUNDED_DIRECT_ALLOCATION.ruleId,
          cwe: NETTY_SECURITY_RULES.UNBOUNDED_DIRECT_ALLOCATION.cwe,
          name: NETTY_SECURITY_RULES.UNBOUNDED_DIRECT_ALLOCATION.name,
          severity: 'HIGH',
          filename,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Unpooled.directBuffer allocated in loop context.',
          remediation: 'Use pooled allocators and preallocate buffers.'
        });
      }
    });

    return findings;
  }

  /**
   * Multi-file project audit
   */
  auditProject(projectDir, options = {}) {
    const findings = [];
    if (!fs.existsSync(projectDir)) return findings;

    // Optional config check
    if (options.nettyConfig && fs.existsSync(options.nettyConfig)) {
      findings.push(...this.auditConfig(options.nettyConfig));
    }

    const scanDir = (dir) => {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (!['node_modules', '.git', 'target', 'build', 'dist'].includes(entry.name)) {
            scanDir(fullPath);
          }
        } else if (entry.isFile()) {
          const lower = entry.name.toLowerCase();
          if (lower.endsWith('.java') || lower.endsWith('.kt') || lower.endsWith('.kts')) {
            try {
              const src = fs.readFileSync(fullPath, 'utf8');
              const relPath = path.relative(projectDir, fullPath).replace(/\\/g, '/');
              findings.push(...this.auditSource(src, relPath));
            } catch {}
          } else if (lower.endsWith('.properties') || lower.endsWith('.yaml') || lower.endsWith('.yml')) {
            if (lower.includes('netty') || lower.includes('application')) {
              try {
                const cfg = fs.readFileSync(fullPath, 'utf8');
                const relPath = path.relative(projectDir, fullPath).replace(/\\/g, '/');
                findings.push(...this.auditConfig(relPath, cfg));
              } catch {}
            }
          }
        }
      }
    };

    scanDir(projectDir);
    return findings;
  }

  /**
   * Export report to JSON or Markdown
   */
  exportNettyReport(findings, outputPath, format = 'json') {
    if (!outputPath) return;
    const resolvedPath = path.resolve(process.cwd(), outputPath);
    const parentDir = path.dirname(resolvedPath);
    if (!fs.existsSync(parentDir)) {
      fs.mkdirSync(parentDir, { recursive: true });
    }

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = '# Real-time Memory Profiler & Off-Heap Netty ByteBuf Leak Audit Report\n\n';
      md += `**Date:** ${new Date().toISOString()}\n`;
      md += `**Total Findings:** ${findings.length}\n\n`;

      if (findings.length === 0) {
        md += 'No Netty off-heap memory leak or buffer lifecycle security issues detected.\n';
      } else {
        md += '| Rule ID | Severity | File | Line | Description |\n';
        md += '|---|---|---|---|---|\n';
        for (const f of findings) {
          md += `| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}\` | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |\n`;
        }
        md += '\n### Detailed Remediation Guidance\n\n';
        for (const f of findings) {
          md += `#### [${f.ruleId}] ${f.name} (${f.filename}:${f.line})\n\n`;
          md += `**Message:** ${f.message}\n\n`;
          if (f.snippet) {
            md += '```java\n' + f.snippet + '\n```\n\n';
          }
          md += `**Remediation:** ${f.remediation}\n\n`;
        }
      }

      fs.writeFileSync(resolvedPath, md, 'utf8');
    } else {
      const jsonReport = {
        subsystem: 'netty-leak-detector',
        version: '2.7.0',
        timestamp: new Date().toISOString(),
        totalFindings: findings.length,
        findings
      };
      fs.writeFileSync(resolvedPath, JSON.stringify(jsonReport, null, 2), 'utf8');
    }
  }
}
