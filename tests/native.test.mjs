import { test } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { NativeMemoryAuditor, NATIVE_SECURITY_RULES } from '../src/native/native_memory_auditor.mjs';

test('NativeMemoryAuditor detects sensitive internals in GraalVM descriptors (GRAAL-SEC-001)', () => {
  const config = JSON.stringify([
    {
      name: 'sun.misc.Unsafe',
      allDeclaredConstructors: true,
      allDeclaredMethods: true
    },
    {
      name: 'com.example.security.SecretKeyVaultProvider',
      allDeclaredFields: true,
      allDeclaredMethods: true
    },
    {
      name: 'com.example.dto.UserResponse',
      allDeclaredFields: true
    }
  ], null, 2);

  const auditor = new NativeMemoryAuditor();
  const findings = auditor.auditGraalConfig(config, 'reflect-config.json');

  assert.strictEqual(findings.length, 2, 'Should detect Unsafe and SecretKeyVaultProvider');
  const unsafeFinding = findings.find(f => f.context.className === 'sun.misc.Unsafe');
  assert.ok(unsafeFinding);
  assert.strictEqual(unsafeFinding.ruleId, 'GRAAL-SEC-001');
  assert.strictEqual(unsafeFinding.severity, 'HIGH');
  assert.strictEqual(unsafeFinding.cwe, 'CWE-200');
});

test('NativeMemoryAuditor approves benign DTOs in GraalVM reflection configuration', () => {
  const config = JSON.stringify([
    {
      name: 'com.example.model.Customer',
      allPublicMethods: true
    }
  ], null, 2);

  const auditor = new NativeMemoryAuditor();
  const findings = auditor.auditGraalConfig(config, 'reflect-config.json');
  assert.strictEqual(findings.length, 0, 'Benign model class should not produce findings');
});

test('NativeMemoryAuditor detects Panama FFM unbounded reinterpret (FFM-SEC-001)', () => {
  const code = `
package com.example.panama;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.Arena;

public class NativeBridge {
    public void readNativeBuffer(MemorySegment base) {
        MemorySegment raw = base.reinterpret(Long.MAX_VALUE);
        byte b = raw.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 0);
    }
}
`;
  const auditor = new NativeMemoryAuditor();
  const findings = auditor.auditSource(code, 'src/NativeBridge.java');

  const ffmFinding = findings.find(f => f.ruleId === 'FFM-SEC-001');
  assert.ok(ffmFinding, 'Should detect unbounded reinterpret');
  assert.strictEqual(ffmFinding.cwe, 'CWE-119');
  assert.strictEqual(ffmFinding.severity, 'HIGH');
  assert.ok(ffmFinding.message.includes('unbounded memory reinterpretation'));
});

test('NativeMemoryAuditor detects Panama FFM use-after-free returning confined segment (FFM-SEC-002)', () => {
  const code = `
package com.example.panama;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

public class DanglingPointerExample {
    public MemorySegment leakConfinedSegment() {
        try (var arena = Arena.ofConfined()) {
            var seg = arena.allocate(1024);
            seg.set(ValueLayout.JAVA_INT, 0, 42);
            return seg;
        }
    }
}
`;
  const auditor = new NativeMemoryAuditor();
  const findings = auditor.auditSource(code, 'src/DanglingPointerExample.java');

  const uafFinding = findings.find(f => f.ruleId === 'FFM-SEC-002');
  assert.ok(uafFinding, 'Should detect returning segment from confined Arena');
  assert.strictEqual(uafFinding.cwe, 'CWE-416');
  assert.ok(uafFinding.message.includes('use-after-free hazard'));
});

test('NativeMemoryAuditor detects raw off-heap pointer arithmetic (FFM-SEC-002)', () => {
  const code = `
package com.example.panama;

import java.lang.foreign.MemorySegment;

public class PointerArithmeticExample {
    public long computeAddress(MemorySegment seg, long offset) {
        long ptr = seg.address() + offset;
        return ptr;
    }
}
`;
  const auditor = new NativeMemoryAuditor();
  const findings = auditor.auditSource(code, 'src/PointerArithmeticExample.java');

  const uafFinding = findings.find(f => f.ruleId === 'FFM-SEC-002');
  assert.ok(uafFinding, 'Should detect raw off-heap pointer arithmetic');
  assert.ok(uafFinding.message.includes('pointer arithmetic'));
});

test('NativeMemoryAuditor detects unchecked buffer bounds in JNI native bridge (JNI-SEC-001)', () => {
  const code = `
package com.example.jni;

public class UncheckedJniBridge {
    private native void writeToKernel(byte[] buffer, int offset, int length);

    public void forwardPayload(byte[] userPayload, int userLen) {
        writeToKernel(userPayload, 0, userLen);
    }
}
`;
  const auditor = new NativeMemoryAuditor();
  const findings = auditor.auditSource(code, 'src/UncheckedJniBridge.java');

  const jniFinding = findings.find(f => f.ruleId === 'JNI-SEC-001');
  assert.ok(jniFinding, 'Should detect unchecked JNI buffer boundary');
  assert.strictEqual(jniFinding.cwe, 'CWE-120');
});

test('NativeMemoryAuditor approves checked buffer boundary before JNI invocation', () => {
  const code = `
package com.example.jni;

public class CheckedJniBridge {
    private native void writeToKernel(byte[] buffer, int offset, int length);

    public void safeForward(byte[] buffer, int offset, int length) {
        if (offset < 0 || length < 0 || offset + length > buffer.length) {
            throw new IllegalArgumentException("Bounds violated");
        }
        writeToKernel(buffer, offset, length);
    }
}
`;
  const auditor = new NativeMemoryAuditor();
  const findings = auditor.auditSource(code, 'src/CheckedJniBridge.java');

  const jniFindings = findings.filter(f => f.ruleId === 'JNI-SEC-001');
  assert.strictEqual(jniFindings.length, 0, 'Checked buffer boundary should not be flagged');
});

test('NativeMemoryAuditor exportNativeReport writes structured JSON report to disk', () => {
  const auditor = new NativeMemoryAuditor();
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'native-test-'));
  const reportPath = path.join(tempDir, 'native-report.json');

  try {
    const mockFindings = [
      auditor.createFinding(NATIVE_SECURITY_RULES.GRAALVM_SENSITIVE_REFLECTION, {
        file: 'reflect-config.json',
        line: 1,
        message: 'Sensitive class exposed',
        snippet: '{"name": "sun.misc.Unsafe"}'
      })
    ];

    auditor.exportNativeReport(mockFindings, reportPath, 'json');
    assert.ok(fs.existsSync(reportPath), 'Report file must exist on disk');

    const content = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    assert.strictEqual(content.tool, 'java-vulncore');
    assert.strictEqual(content.findingsCount, 1);
    assert.strictEqual(content.findings[0].ruleId, 'GRAAL-SEC-001');
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});
