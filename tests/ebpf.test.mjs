import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { EbpfPolicyGenerator, SYSCALL_PROBES } from '../src/index.mjs';

test('EbpfPolicyGenerator resolves probe groups from SAST rule findings', () => {
  const generator = new EbpfPolicyGenerator();

  const findings = [
    { ruleId: 'JAVA-SEC-003', severity: 'HIGH' },
    { ruleId: 'JAVA-SEC-006', severity: 'HIGH' }
  ];

  const probes = generator.resolveRequiredProbes(findings);
  assert.ok(probes.includes('COMMAND_EXEC'));
  assert.ok(probes.includes('NETWORK_EGRESS'));
  assert.ok(!probes.includes('MEMORY_INTEGRITY'));
});

test('EbpfPolicyGenerator generates bpftrace script with process filter', () => {
  const generator = new EbpfPolicyGenerator({ targetProcessName: 'myapp' });

  const findings = [
    { ruleId: 'JAVA-SEC-003', severity: 'HIGH' },
    { ruleId: 'JAVA-SEC-007', severity: 'HIGH' }
  ];

  const script = generator.generateBpftraceScript(findings, { pid: 1337 });
  assert.ok(script.includes('#!/usr/bin/env bpftrace'));
  assert.ok(script.includes('pid == 1337'));
  assert.ok(script.includes('tracepoint:syscalls:sys_enter_execve'));
  assert.ok(script.includes('tracepoint:syscalls:sys_enter_openat'));
  assert.ok(script.includes('[ALERT: EXECVE]'));
});

test('EbpfPolicyGenerator generates Cilium Tetragon Kubernetes TracingPolicy YAML', () => {
  const generator = new EbpfPolicyGenerator({ clusterName: 'prod-us-east' });

  const findings = [
    { ruleId: 'JAVA-SEC-003', severity: 'HIGH' },
    { ruleId: 'JAVA-SEC-007', severity: 'HIGH' }
  ];

  const yaml = generator.generateTetragonPolicy(findings, { name: 'java-security-guard' });
  assert.ok(yaml.includes('apiVersion: cilium.io/v1alpha1'));
  assert.ok(yaml.includes('kind: TracingPolicy'));
  assert.ok(yaml.includes('name: java-security-guard'));
  assert.ok(yaml.includes('cluster: prod-us-east'));
  assert.ok(yaml.includes('call: "sys_execve"'));
  assert.ok(yaml.includes('call: "sys_openat"'));
});

test('EbpfPolicyGenerator generates standalone libbpf C code', () => {
  const generator = new EbpfPolicyGenerator();
  const cCode = generator.generateLibbpfC([{ ruleId: 'JAVA-SEC-003' }]);

  assert.ok(cCode.includes('#include <vmlinux.h>'));
  assert.ok(cCode.includes('BPF_MAP_TYPE_RINGBUF'));
  assert.ok(cCode.includes('SEC("tracepoint/syscalls/sys_enter_execve")'));
  assert.ok(cCode.includes('bpf_ringbuf_submit'));
});

test('EbpfPolicyGenerator exports policy bundle to disk', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulncore-ebpf-export-'));
  try {
    const generator = new EbpfPolicyGenerator();
    const findings = [
      { ruleId: 'JAVA-SEC-003', severity: 'HIGH' },
      { ruleId: 'JAVA-SEC-001', severity: 'CRITICAL' }
    ];

    const manifest = generator.exportPolicies(findings, tmpDir, ['bpftrace', 'tetragon', 'bcc']);
    assert.strictEqual(manifest.files.length, 3);

    assert.ok(fs.existsSync(path.join(tmpDir, 'java_runtime_observability.bt')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'tetragon_tracing_policy.yaml')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'java_runtime_probe.bpf.c')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'ebpf_manifest.json')));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
