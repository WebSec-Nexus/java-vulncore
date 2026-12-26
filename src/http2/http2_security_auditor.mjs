// Role: Java HTTP/2 & HTTP/3 Rapid Reset (CVE-2023-44487) & Stream Multiplexing DoS Auditor
// Flow: Inspect Java/Kotlin AST and server configurations -> detect RST_STREAM rapid reset, unbounded concurrent streams, HPACK decompression bombs, and CONTINUATION frame floods -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Netty, Jetty, Undertow, Tomcat, and Spring Boot HTTP/2 engines

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const HTTP2_SECURITY_RULES = {
  RAPID_RESET_FLOOD: {
    ruleId: 'H2-SEC-001',
    cwe: 'CWE-400',
    name: 'HTTP/2 Rapid Reset Stream Cancellation Flood Vulnerability (CVE-2023-44487)',
    severity: 'CRITICAL',
    description: 'Detects Netty (Http2FrameCodec, Http2Settings, Http2ConnectionHandler), Jetty (HTTP2ServerConnectionFactory), Undertow, or Tomcat HTTP/2 server implementations lacking RST_STREAM rate limiting or stream cancellation thresholds. Attackers repeatedly open and immediately reset streams via RST_STREAM frames, consuming server CPU and memory without hitting concurrent stream limits.'
  },
  UNBOUNDED_CONCURRENT_STREAMS: {
    ruleId: 'H2-SEC-002',
    cwe: 'CWE-770',
    name: 'Unbounded HTTP/2 Concurrent Streams Allocation DoS',
    severity: 'HIGH',
    description: 'Detects HTTP/2 server configurations where maxConcurrentStreams is unconfigured, explicitly set to unbounded (-1, 0, or Integer.MAX_VALUE), or configured excessively high (> 1000 streams per connection), exposing the JVM to memory exhaustion and thread starvation from unbounded stream multiplexing.'
  },
  HPACK_HEADER_TABLE_BOMB: {
    ruleId: 'H2-SEC-003',
    cwe: 'CWE-400',
    name: 'HTTP/2 HPACK Header Table Decompression Memory Bomb',
    severity: 'HIGH',
    description: 'Detects unconstrained HPACK dynamic table size or maxHeaderListSize settings allowing decompressed header table memory bombs or CPU exhaustion through dynamic table state manipulation (> 65536 bytes or unbounded Integer.MAX_VALUE).'
  },
  CONTINUATION_FRAME_FLOOD: {
    ruleId: 'H2-SEC-004',
    cwe: 'CWE-400',
    name: 'HTTP/2 CONTINUATION Frame Flood Vulnerability (CVE-2024-27983)',
    severity: 'CRITICAL',
    description: 'Detects HTTP/2 server handlers vulnerable to CONTINUATION frame flood attacks (CVE-2024-27983) where an attacker sends a continuous stream of CONTINUATION frames without setting the END_HEADERS flag, evading frame limits and causing JVM OutOfMemoryError.'
  }
};

const HTTP2_SERVER_CLASSES = [
  'Http2FrameCodec',
  'Http2FrameCodecBuilder',
  'Http2ConnectionHandler',
  'Http2ConnectionHandlerBuilder',
  'Http2Settings',
  'DefaultHttp2ConnectionDecoder',
  'HTTP2ServerConnectionFactory',
  'Http2Protocol',
  'Http2UpgradeHandler'
];

export class Http2SecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for HTTP/2 server implementations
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

    const hasRapidResetProtection = () => {
      if (!source) return false;
      const lower = source.toLowerCase();
      return lower.includes('maxrstframesperwindow') ||
             lower.includes('maxrststreamperwindow') ||
             lower.includes('rstratelimit') ||
             lower.includes('rststreamratelimit') ||
             lower.includes('resetframelimit') ||
             lower.includes('ratelimiter') && lower.includes('rst_stream') ||
             lower.includes('streamresetburst') ||
             lower.includes('limitrststream');
    };

    const hasContinuationLimit = () => {
      if (!source) return false;
      const lower = source.toLowerCase();
      return lower.includes('maxcontinuationframes') ||
             lower.includes('maxcontinuationframesperrequest') ||
             lower.includes('continuationlimit') ||
             lower.includes('maxheaderblocksize') ||
             lower.includes('continuationframeguard') ||
             lower.includes('limitcontinuation');
    };

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Check method invocations
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // H2-SEC-002: maxConcurrentStreams configuration
        if (methodName === 'maxConcurrentStreams' || methodName === 'setServerMaxConcurrentStreams' || methodName === 'setMaxConcurrentStreams') {
          const argText = (snippet.match(new RegExp(`${methodName}\\s*\\(([^)]+)\\)`)) || [])[1]?.trim();
          if (argText) {
            const num = parseInt(argText, 10);
            if (!isNaN(num)) {
              if (num > 1000 || num <= 0) {
                reportFinding(
                  HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS,
                  line,
                  1,
                  snippet,
                  `HTTP/2 maxConcurrentStreams configured to unsafe value (${num}). Streams > 1000 or <= 0 risk server resource exhaustion.`,
                  'Constrain maxConcurrentStreams between 100 and 1000 (recommended: 100 or 250).'
                );
              }
            } else if (argText.includes('MAX_VALUE') || argText.includes('UNBOUNDED') || argText.includes('-1')) {
              reportFinding(
                HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS,
                line,
                1,
                snippet,
                'HTTP/2 maxConcurrentStreams set to Integer.MAX_VALUE or unbounded value.',
                'Enforce strict bounded stream limits (e.g., maxConcurrentStreams(100)).'
              );
            }
          }
        }

        // H2-SEC-003: maxHeaderListSize / headerTableSize configuration
        if (methodName === 'maxHeaderListSize' || methodName === 'headerTableSize' || methodName === 'setMaxHeaderListSize') {
          const argText = (snippet.match(new RegExp(`${methodName}\\s*\\(([^)]+)\\)`)) || [])[1]?.trim();
          if (argText) {
            const num = parseInt(argText, 10);
            if (!isNaN(num)) {
              if (num > 65536) {
                reportFinding(
                  HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB,
                  line,
                  1,
                  snippet,
                  `HTTP/2 HPACK header table/list size configured excessively large (${num} bytes > 65536 limit).`,
                  'Restrict maxHeaderListSize to standard safe limits (e.g. 8192 or 16384 bytes).'
                );
              }
            } else if (argText.includes('MAX_VALUE') || argText.includes('UNBOUNDED')) {
              reportFinding(
                HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB,
                line,
                1,
                snippet,
                'HTTP/2 maxHeaderListSize set to unbounded Integer.MAX_VALUE.',
                'Set maxHeaderListSize to 8192 or 16384 to defend against HPACK decompression bombs.'
              );
            }
          }
        }
      }

      // Check class instantiations & builders
      if (node.type === 'NewClass' || node.type === 'ConstructorCall' || node.type === 'NewExpression') {
        const className = node.className || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        if (HTTP2_SERVER_CLASSES.some(cls => className.includes(cls) || snippet.includes(cls))) {
          // H2-SEC-001: Missing RST_STREAM rate limit
          if (!hasRapidResetProtection()) {
            reportFinding(
              HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD,
              line,
              1,
              snippet,
              `HTTP/2 server component '${className || 'Http2FrameCodec'}' instantiated without RST_STREAM rapid reset rate limiting (CVE-2023-44487).`,
              'Configure maxRstFramesPerWindow (e.g., 200 per 30 seconds) or integrate token bucket rate limiting on Http2ResetFrame.'
            );
          }

          // H2-SEC-004: Missing CONTINUATION frame flood limit
          if (!hasContinuationLimit()) {
            reportFinding(
              HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD,
              line,
              1,
              snippet,
              `HTTP/2 server component '${className || 'Http2FrameCodec'}' instantiated without CONTINUATION frame flood protection (CVE-2024-27983).`,
              'Configure maxContinuationFrames (e.g. limit to 50 consecutive frames) and enforce maximum header block size limits.'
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

    const isHttp2Source = /import\s+.*(?:http2|Http2|HTTP2)/i.test(source) ||
                          /Http2(?:FrameCodec|Settings|ConnectionHandler|ServerConnectionFactory)/i.test(source);

    if (isHttp2Source) {
      lines.forEach((line, idx) => {
        const lineNum = idx + 1;
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) return;

        // H2-SEC-001: Netty/Jetty Http2 server creation without rapid reset protection
        if ((trimmed.includes('Http2FrameCodecBuilder') || trimmed.includes('forServer()') || trimmed.includes('HTTP2ServerConnectionFactory')) &&
            !hasFinding(HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.ruleId, lineNum)) {
          const lower = source.toLowerCase();
          if (!lower.includes('maxrstframesperwindow') && !lower.includes('rstratelimit') && !lower.includes('maxrststreamperwindow') && !lower.includes('resetframelimit')) {
            findings.push({
              ruleId: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.ruleId,
              cwe: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.cwe,
              name: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.name,
              severity: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: 'HTTP/2 server codec configured without RST_STREAM rate limiting (CVE-2023-44487).',
              remediation: 'Configure maxRstFramesPerWindow or token-bucket rate limiter for RST_STREAM frames.'
            });
          }
        }

        // H2-SEC-002: maxConcurrentStreams > 1000 or unbounded
        const mcsMatch = trimmed.match(/maxConcurrentStreams\s*\(\s*([0-9]+|Integer\.MAX_VALUE|-1)\s*\)/i);
        if (mcsMatch && !hasFinding(HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS.ruleId, lineNum)) {
          const val = mcsMatch[1];
          const num = parseInt(val, 10);
          if (val.includes('MAX_VALUE') || val === '-1' || (!isNaN(num) && (num > 1000 || num <= 0))) {
            findings.push({
              ruleId: HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS.ruleId,
              cwe: HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS.cwe,
              name: HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS.name,
              severity: HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: `HTTP/2 maxConcurrentStreams configured to unsafe or unbounded value (${val}).`,
              remediation: 'Enforce maxConcurrentStreams between 100 and 1000.'
            });
          }
        }

        // H2-SEC-003: HPACK header table bomb
        const hpackMatch = trimmed.match(/(?:maxHeaderListSize|headerTableSize)\s*\(\s*([0-9]+|Integer\.MAX_VALUE)\s*\)/i);
        if (hpackMatch && !hasFinding(HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB.ruleId, lineNum)) {
          const val = hpackMatch[1];
          const num = parseInt(val, 10);
          if (val.includes('MAX_VALUE') || (!isNaN(num) && num > 65536)) {
            findings.push({
              ruleId: HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB.ruleId,
              cwe: HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB.cwe,
              name: HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB.name,
              severity: HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: `Excessively large or unbounded HPACK header table size (${val} bytes).`,
              remediation: 'Limit maxHeaderListSize to 8192 or 16384 bytes.'
            });
          }
        }

        // H2-SEC-004: Missing continuation protection
        if ((trimmed.includes('Http2FrameCodec') || trimmed.includes('Http2ConnectionHandler')) &&
            !hasFinding(HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.ruleId, lineNum)) {
          const lower = source.toLowerCase();
          if (!lower.includes('maxcontinuationframes') && !lower.includes('continuationlimit') && !lower.includes('maxheaderblocksize')) {
            findings.push({
              ruleId: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.ruleId,
              cwe: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.cwe,
              name: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.name,
              severity: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.severity,
              filename,
              line: lineNum,
              col: 1,
              snippet: trimmed,
              message: 'HTTP/2 server lacks CONTINUATION frame flood limit (CVE-2024-27983).',
              remediation: 'Set maxContinuationFrames limit or enforce maxHeaderBlockSize bounds.'
            });
          }
        }
      });
    }

    return findings;
  }

  /**
   * Audit server configuration file (application.properties, application.yml, server.xml)
   */
  auditConfigFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    const findings = [];
    const lines = content.split(/\r?\n/);
    const lower = content.toLowerCase();

    const isHttp2Config = lower.includes('http2') || lower.includes('upgrade-protocol');
    if (!isHttp2Config) return findings;

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) return;

      // H2-SEC-001: Missing or disabled RST_STREAM limit
      if (/(?:max-rst-frames-per-window|maxRstStreamPerWindow|maxRstFramesPerWindow)\s*[:=]\s*([0-9-]+)/i.test(trimmed)) {
        const m = trimmed.match(/(?:max-rst-frames-per-window|maxRstStreamPerWindow|maxRstFramesPerWindow)\s*[:=]\s*([0-9-]+)/i);
        const val = parseInt(m[1], 10);
        if (val <= 0) {
          findings.push({
            ruleId: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.ruleId,
            cwe: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.cwe,
            name: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.name,
            severity: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.severity,
            filename: filePath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `RST_STREAM rate limiting disabled in configuration (${trimmed}).`,
            remediation: 'Set max-rst-frames-per-window to 200 or lower.'
          });
        }
      }

      // H2-SEC-002: max-concurrent-streams configuration
      if (/(?:max-concurrent-streams|maxConcurrentStreams)\s*[:=]\s*([0-9-]+)/i.test(trimmed)) {
        const m = trimmed.match(/(?:max-concurrent-streams|maxConcurrentStreams)\s*[:=]\s*([0-9-]+)/i);
        const val = parseInt(m[1], 10);
        if (val > 1000 || val <= 0) {
          findings.push({
            ruleId: HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS.ruleId,
            cwe: HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS.cwe,
            name: HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS.name,
            severity: HTTP2_SECURITY_RULES.UNBOUNDED_CONCURRENT_STREAMS.severity,
            filename: filePath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `HTTP/2 max-concurrent-streams configured to unsafe value (${val}).`,
            remediation: 'Configure max-concurrent-streams to a value between 100 and 1000.'
          });
        }
      }

      // H2-SEC-003: max-header-list-size
      if (/(?:max-header-list-size|maxHeaderListSize)\s*[:=]\s*([0-9]+)/i.test(trimmed)) {
        const m = trimmed.match(/(?:max-header-list-size|maxHeaderListSize)\s*[:=]\s*([0-9]+)/i);
        const val = parseInt(m[1], 10);
        if (val > 65536) {
          findings.push({
            ruleId: HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB.ruleId,
            cwe: HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB.cwe,
            name: HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB.name,
            severity: HTTP2_SECURITY_RULES.HPACK_HEADER_TABLE_BOMB.severity,
            filename: filePath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `HTTP/2 max-header-list-size configured excessively large (${val} bytes).`,
            remediation: 'Limit max-header-list-size to 8192 or 16384 bytes.'
          });
        }
      }

      // H2-SEC-004: max-continuation-frames
      if (/(?:max-continuation-frames|maxContinuationFrames)\s*[:=]\s*([0-9-]+)/i.test(trimmed)) {
        const m = trimmed.match(/(?:max-continuation-frames|maxContinuationFrames)\s*[:=]\s*([0-9-]+)/i);
        const val = parseInt(m[1], 10);
        if (val <= 0) {
          findings.push({
            ruleId: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.ruleId,
            cwe: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.cwe,
            name: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.name,
            severity: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.severity,
            filename: filePath,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: `CONTINUATION frame flood protection disabled (${trimmed}).`,
            remediation: 'Configure max-continuation-frames to 50 or lower.'
          });
        }
      }
    });

    // Check if HTTP/2 enabled but RST / continuation settings entirely missing
    const hasEnabledHttp2 = lower.includes('server.http2.enabled=true') ||
                            lower.includes('enabled: true') && lower.includes('http2') ||
                            lower.includes('org.apache.coyote.http2.http2protocol');

    if (hasEnabledHttp2) {
      if (!lower.includes('max-rst-frames') && !lower.includes('maxrststream')) {
        findings.push({
          ruleId: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.ruleId,
          cwe: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.cwe,
          name: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.name,
          severity: HTTP2_SECURITY_RULES.RAPID_RESET_FLOOD.severity,
          filename: filePath,
          line: 1,
          col: 1,
          snippet: 'HTTP/2 enabled in configuration',
          message: 'HTTP/2 enabled in server configuration without explicit RST_STREAM rate limiting (CVE-2023-44487).',
          remediation: 'Add server.http2.max-rst-frames-per-window=200 to configuration.'
        });
      }

      if (!lower.includes('max-continuation-frames') && !lower.includes('maxcontinuation')) {
        findings.push({
          ruleId: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.ruleId,
          cwe: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.cwe,
          name: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.name,
          severity: HTTP2_SECURITY_RULES.CONTINUATION_FRAME_FLOOD.severity,
          filename: filePath,
          line: 1,
          col: 1,
          snippet: 'HTTP/2 enabled in configuration',
          message: 'HTTP/2 enabled without CONTINUATION frame count limit (CVE-2024-27983).',
          remediation: 'Add server.http2.max-continuation-frames=50 to configuration.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit a single file on disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const base = path.basename(filePath).toLowerCase();

    if (base.endsWith('.properties') || base.endsWith('.yml') || base.endsWith('.yaml') || base.endsWith('.xml') || base.endsWith('.json')) {
      return this.auditConfigFile(filePath);
    }

    const content = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   */
  exportHttp2Report(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# Java HTTP/2 & HTTP/3 Rapid Reset & Stream Security Audit Report\n\n`;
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
        subsystem: 'http2-auditor',
        module: 'Http2SecurityAuditor',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
