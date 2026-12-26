import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { NettyLeakDetector, NETTY_SECURITY_RULES } from '../src/netty/netty_leak_detector.mjs';

test('NettyLeakDetector flags missing ByteBuf.release() in channelRead (NETTY-SEC-001)', () => {
  const code = `
    import io.netty.channel.ChannelHandlerContext;
    import io.netty.channel.ChannelInboundHandlerAdapter;
    import io.netty.buffer.ByteBuf;

    public class DiscardServerHandler extends ChannelInboundHandlerAdapter {
      @Override
      public void channelRead(ChannelHandlerContext ctx, Object msg) {
        ByteBuf in = (ByteBuf) msg;
        while (in.isReadable()) {
          System.out.print((char) in.readByte());
        }
        // Missing in.release() or ReferenceCountUtil.release(msg)!
      }
    }
  `;

  const detector = new NettyLeakDetector();
  const findings = detector.auditSource(code, 'DiscardServerHandler.java');

  assert.ok(findings.length > 0, 'Expected findings for unreleased ByteBuf');
  const f = findings.find(x => x.ruleId === 'NETTY-SEC-001');
  assert.ok(f, 'Expected NETTY-SEC-001 finding');
  assert.equal(f.severity, 'HIGH');
});

test('NettyLeakDetector passes when ReferenceCountUtil.release() is invoked', () => {
  const code = `
    import io.netty.channel.ChannelHandlerContext;
    import io.netty.channel.ChannelInboundHandlerAdapter;
    import io.netty.util.ReferenceCountUtil;

    public class SafeHandler extends ChannelInboundHandlerAdapter {
      @Override
      public void channelRead(ChannelHandlerContext ctx, Object msg) {
        try {
          // Process msg
        } finally {
          ReferenceCountUtil.release(msg);
        }
      }
    }
  `;

  const detector = new NettyLeakDetector();
  const findings = detector.auditSource(code, 'SafeHandler.java');
  const f = findings.find(x => x.ruleId === 'NETTY-SEC-001');
  assert.equal(f, undefined, 'Did not expect NETTY-SEC-001 when release is invoked');
});

test('NettyLeakDetector flags ResourceLeakDetector set to DISABLED or SIMPLE (NETTY-SEC-002)', () => {
  const code = `
    import io.netty.util.ResourceLeakDetector;

    public class AppBootstrap {
      public static void main(String[] args) {
        ResourceLeakDetector.setLevel(ResourceLeakDetector.Level.DISABLED);
      }
    }
  `;

  const detector = new NettyLeakDetector();
  const findings = detector.auditSource(code, 'AppBootstrap.java');

  const f = findings.find(x => x.ruleId === 'NETTY-SEC-002');
  assert.ok(f, 'Expected NETTY-SEC-002 finding for disabled leak detection');
  assert.equal(f.severity, 'HIGH');
});

test('NettyLeakDetector flags direct ByteBuf allocation inside loops (NETTY-SEC-003)', () => {
  const code = `
    import io.netty.buffer.Unpooled;
    import io.netty.buffer.ByteBuf;

    public class PacketLoop {
      public void processBatch(int count) {
        for (int i = 0; i < count; i++) {
          ByteBuf buf = Unpooled.directBuffer(1024);
          buf.writeBytes(new byte[1024]);
        }
      }
    }
  `;

  const detector = new NettyLeakDetector();
  const findings = detector.auditSource(code, 'PacketLoop.java');

  const f = findings.find(x => x.ruleId === 'NETTY-SEC-003');
  assert.ok(f, 'Expected NETTY-SEC-003 finding for loop unpooled directBuffer');
  assert.equal(f.severity, 'HIGH');
});

test('NettyLeakDetector flags duplicate release() / use-after-free (NETTY-SEC-004)', () => {
  const code = `
    import io.netty.buffer.ByteBuf;

    public class DoubleFreeExample {
      public void badMethod(ByteBuf buf) {
        buf.release();
        buf.release();
      }
    }
  `;

  const detector = new NettyLeakDetector();
  const findings = detector.auditSource(code, 'DoubleFreeExample.java');

  const f = findings.find(x => x.ruleId === 'NETTY-SEC-004');
  assert.ok(f, 'Expected NETTY-SEC-004 finding for double release');
  assert.equal(f.severity, 'MEDIUM');
});

test('NettyLeakDetector audits Netty configuration properties', () => {
  const config = `
    io.netty.leakDetection.level=disabled
    io.netty.allocator.type=unpooled
    io.netty.maxDirectMemory=0
  `;

  const detector = new NettyLeakDetector();
  const findings = detector.auditConfig('application.properties', config);

  assert.ok(findings.length >= 2, 'Expected multiple config findings');
  assert.ok(findings.some(f => f.ruleId === 'NETTY-SEC-002'));
  assert.ok(findings.some(f => f.ruleId === 'NETTY-SEC-003'));
});

test('NettyLeakDetector exports report in JSON and Markdown formats', () => {
  const findings = [
    {
      ruleId: 'NETTY-SEC-001',
      cwe: 'CWE-401',
      name: 'Missing ByteBuf.release() in Netty Channel Handlers',
      severity: 'HIGH',
      filename: 'DiscardServerHandler.java',
      line: 8,
      col: 1,
      snippet: 'channelRead(...)',
      message: 'ByteBuf message not released.',
      remediation: 'Call ReferenceCountUtil.release(msg).'
    }
  ];

  const tmpJson = path.resolve('tests/temp_netty_report.json');
  const tmpMd = path.resolve('tests/temp_netty_report.md');

  try {
    const detector = new NettyLeakDetector();
    detector.exportNettyReport(findings, tmpJson, 'json');
    detector.exportNettyReport(findings, tmpMd, 'markdown');

    assert.ok(fs.existsSync(tmpJson));
    assert.ok(fs.existsSync(tmpMd));

    const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(jsonContent.totalFindings, 1);
    assert.equal(jsonContent.findings[0].ruleId, 'NETTY-SEC-001');

    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('Netty ByteBuf Leak Audit Report'));
    assert.ok(mdContent.includes('NETTY-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
