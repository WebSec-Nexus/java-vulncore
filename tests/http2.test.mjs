import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Http2SecurityAuditor, HTTP2_SECURITY_RULES } from '../src/http2/http2_security_auditor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('H2-SEC-001 flags Netty Http2FrameCodecBuilder lacking RST_STREAM rate limit', () => {
  const code = `
    import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
    import io.netty.channel.ChannelHandler;

    public class NettyHttp2Server {
      public ChannelHandler createCodec() {
        return Http2FrameCodecBuilder.forServer().build();
      }
    }
  `;

  const auditor = new Http2SecurityAuditor();
  const findings = auditor.auditSource(code, 'NettyHttp2Server.java');

  const h2_001 = findings.filter(f => f.ruleId === 'H2-SEC-001');
  assert.ok(h2_001.length >= 1, `Expected H2-SEC-001 finding, got ${h2_001.length}`);
  assert.equal(h2_001[0].severity, 'CRITICAL');
  assert.equal(h2_001[0].cwe, 'CWE-400');
});

test('H2-SEC-001 approves Http2FrameCodec when maxRstFramesPerWindow is configured', () => {
  const code = `
    import io.netty.handler.codec.http2.Http2FrameCodecBuilder;

    public class SafeHttp2Server {
      public void configure() {
        Http2FrameCodecBuilder builder = Http2FrameCodecBuilder.forServer();
        builder.maxRstFramesPerWindow(200, 30);
      }
    }
  `;

  const auditor = new Http2SecurityAuditor();
  const findings = auditor.auditSource(code, 'SafeHttp2Server.java');

  const h2_001 = findings.filter(f => f.ruleId === 'H2-SEC-001');
  assert.equal(h2_001.length, 0, 'Must NOT flag when maxRstFramesPerWindow is configured');
});

test('H2-SEC-002 flags excessive maxConcurrentStreams exceeding 1000', () => {
  const code = `
    import io.netty.handler.codec.http2.Http2Settings;

    public class HighStreamServer {
      public Http2Settings getSettings() {
        Http2Settings settings = new Http2Settings();
        settings.maxConcurrentStreams(10000);
        return settings;
      }
    }
  `;

  const auditor = new Http2SecurityAuditor();
  const findings = auditor.auditSource(code, 'HighStreamServer.java');

  const h2_002 = findings.filter(f => f.ruleId === 'H2-SEC-002');
  assert.ok(h2_002.length >= 1, `Expected H2-SEC-002 finding, got ${h2_002.length}`);
  assert.equal(h2_002[0].severity, 'HIGH');
  assert.equal(h2_002[0].cwe, 'CWE-770');
});

test('H2-SEC-002 approves bounded maxConcurrentStreams <= 1000', () => {
  const code = `
    import io.netty.handler.codec.http2.Http2Settings;

    public class BoundedStreamServer {
      public Http2Settings getSettings() {
        Http2Settings settings = new Http2Settings();
        settings.maxConcurrentStreams(250);
        return settings;
      }
    }
  `;

  const auditor = new Http2SecurityAuditor();
  const findings = auditor.auditSource(code, 'BoundedStreamServer.java');

  const h2_002 = findings.filter(f => f.ruleId === 'H2-SEC-002');
  assert.equal(h2_002.length, 0, 'Must NOT flag when maxConcurrentStreams <= 1000');
});

test('H2-SEC-003 flags excessively large maxHeaderListSize exposing to HPACK bombs', () => {
  const code = `
    import io.netty.handler.codec.http2.Http2Settings;

    public class UnboundedHpackServer {
      public void setup(Http2Settings settings) {
        settings.maxHeaderListSize(1048576); // 1MB header table size
      }
    }
  `;

  const auditor = new Http2SecurityAuditor();
  const findings = auditor.auditSource(code, 'UnboundedHpackServer.java');

  const h2_003 = findings.filter(f => f.ruleId === 'H2-SEC-003');
  assert.ok(h2_003.length >= 1, `Expected H2-SEC-003 finding, got ${h2_003.length}`);
  assert.equal(h2_003[0].severity, 'HIGH');
  assert.equal(h2_003[0].cwe, 'CWE-400');
});

test('H2-SEC-004 flags Http2FrameCodec lacking CONTINUATION frame limit', () => {
  const code = `
    import io.netty.handler.codec.http2.Http2FrameCodecBuilder;

    public class VulnerableContinuationServer {
      public void init() {
        Http2FrameCodecBuilder.forServer().build();
      }
    }
  `;

  const auditor = new Http2SecurityAuditor();
  const findings = auditor.auditSource(code, 'VulnerableContinuationServer.java');

  const h2_004 = findings.filter(f => f.ruleId === 'H2-SEC-004');
  assert.ok(h2_004.length >= 1, `Expected H2-SEC-004 finding, got ${h2_004.length}`);
  assert.equal(h2_004[0].severity, 'CRITICAL');
});

test('Http2SecurityAuditor audits configuration files for application properties', () => {
  const config = `
    server.http2.enabled=true
    server.http2.max-concurrent-streams=5000
    server.http2.max-rst-frames-per-window=0
  `;

  const tmpFile = path.join(ROOT_DIR, 'tests', 'temp_http2_config.properties');
  fs.writeFileSync(tmpFile, config, 'utf8');

  try {
    const auditor = new Http2SecurityAuditor();
    const findings = auditor.auditConfigFile(tmpFile);

    assert.ok(findings.some(f => f.ruleId === 'H2-SEC-001'), 'Expected H2-SEC-001 on disabled RST limit');
    assert.ok(findings.some(f => f.ruleId === 'H2-SEC-002'), 'Expected H2-SEC-002 on 5000 streams');
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('Http2SecurityAuditor exports JSON and Markdown audit reports', () => {
  const auditor = new Http2SecurityAuditor();
  const findings = [
    {
      ruleId: 'H2-SEC-001',
      cwe: 'CWE-400',
      name: 'HTTP/2 Rapid Reset',
      severity: 'CRITICAL',
      filename: 'Server.java',
      line: 12,
      remediation: 'Configure maxRstFramesPerWindow'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_http2_report.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_http2_report.md');

  auditor.exportHttp2Report(findings, tmpJson, 'json');
  auditor.exportHttp2Report(findings, tmpMd, 'markdown');

  assert.ok(fs.existsSync(tmpJson));
  assert.ok(fs.existsSync(tmpMd));

  const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(jsonContent.subsystem, 'http2-auditor');
  assert.equal(jsonContent.totalFindings, 1);

  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert.ok(mdContent.includes('H2-SEC-001'));

  fs.unlinkSync(tmpJson);
  fs.unlinkSync(tmpMd);
});
