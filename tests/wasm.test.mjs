import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  WasmPolicyAuditor,
  validateWasmBinary,
  generateWasiPolicy,
  readVarUint,
  readWasmString,
  WASM_SECURITY_RULES,
  scanProject
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('readVarUint and readWasmString decode LEB128 and UTF-8 strings accurately', () => {
  // Single-byte LEB128: 42
  const b1 = Buffer.from([42]);
  const res1 = readVarUint(b1, 0);
  assert.equal(res1.value, 42);
  assert.equal(res1.bytesRead, 1);

  // Multi-byte LEB128: 624485 (0xe5 0x8e 0x26)
  const b2 = Buffer.from([0xe5, 0x8e, 0x26]);
  const res2 = readVarUint(b2, 0);
  assert.equal(res2.value, 624485);
  assert.equal(res2.bytesRead, 3);

  // String with LEB128 length: "wasi_snapshot_preview1"
  const str = 'wasi_snapshot_preview1';
  const strBuf = Buffer.concat([Buffer.from([str.length]), Buffer.from(str, 'utf8')]);
  const decoded = readWasmString(strBuf, 0);
  assert.equal(decoded.str, str);
  assert.equal(decoded.bytesRead, 1 + str.length);
});

test('validateWasmBinary validates valid WebAssembly header and version', () => {
  // Valid minimal WASM binary (\0asm, version 1)
  const validWasm = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const res = validateWasmBinary(validWasm);

  assert.equal(res.valid, true);
  assert.equal(res.version, 1);
  assert.ok(res.sha256);
  assert.equal(res.findings.length, 0);
});

test('validateWasmBinary rejects non-WASM or truncated binary buffers', () => {
  // Truncated buffer
  const shortBuf = Buffer.from([0x00, 0x61]);
  const resShort = validateWasmBinary(shortBuf);
  assert.equal(resShort.valid, false);
  assert.ok(resShort.error.includes('smaller than 8-byte'));

  // Corrupted magic
  const badMagic = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x01, 0x00, 0x00, 0x00]); // ELF header
  const resBad = validateWasmBinary(badMagic);
  assert.equal(resBad.valid, false);
  assert.ok(resBad.error.includes('Invalid WASM magic'));
});

test('validateWasmBinary detects unbounded memory in Section 5 (WASM-SEC-001)', () => {
  // WASM binary with Memory Section (id: 5, length: 3, count: 1, flag: 0 (no max), initial: 2)
  const wasmWithUnboundedMem = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, // magic
    0x01, 0x00, 0x00, 0x00, // version
    0x05, 0x03, 0x01, 0x00, 0x02 // section 5: 3 bytes, 1 memory, flag=0 (no max), 2 pages
  ]);

  const res = validateWasmBinary(wasmWithUnboundedMem);
  assert.equal(res.valid, true);
  assert.equal(res.memories.length, 1);
  assert.equal(res.memories[0].unbounded, true);

  const memFinding = res.findings.find(f => f.ruleId === WASM_SECURITY_RULES.UNBOUNDED_MEMORY.ruleId);
  assert.ok(memFinding, 'Should flag unbounded linear memory');
  assert.equal(memFinding.severity, 'HIGH');
});

test('validateWasmBinary detects privileged WASI imports in Section 2 (WASM-SEC-002)', () => {
  // Import: module = "wasi_snapshot_preview1", field = "fd_write", kind = 0 (func), typeIdx = 0
  const modStr = Buffer.from('wasi_snapshot_preview1');
  const fieldStr = Buffer.from('fd_write');
  const importPayload = Buffer.concat([
    Buffer.from([0x01]), // 1 import
    Buffer.from([modStr.length]),
    modStr,
    Buffer.from([fieldStr.length]),
    fieldStr,
    Buffer.from([0x00, 0x00]) // kind = 0 (func), type = 0
  ]);

  const wasmWithWasi = Buffer.concat([
    Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    Buffer.from([0x02, importPayload.length]),
    importPayload
  ]);

  const res = validateWasmBinary(wasmWithWasi);
  assert.equal(res.valid, true);
  assert.equal(res.imports.length, 1);
  assert.equal(res.imports[0].module, 'wasi_snapshot_preview1');
  assert.equal(res.imports[0].field, 'fd_write');

  const wasiFinding = res.findings.find(f => f.ruleId === WASM_SECURITY_RULES.INSECURE_WASI_IMPORTS.ruleId);
  assert.ok(wasiFinding, 'Should detect privileged WASI host system call imports');
  assert.equal(wasiFinding.severity, 'CRITICAL');
});

test('WasmPolicyAuditor flags insecure WASI capability escapes in Java AST (WASM-SEC-002)', () => {
  const javaCode = `
package com.example.wasm;

import io.github.kawamuray.wasmtime.WasiCtx;
import io.github.kawamuray.wasmtime.WasiCtxBuilder;

public class WasmRunner {
    public void execute() {
        WasiCtx wasi = new WasiCtxBuilder()
            .inheritAll()
            .preopenedDir("/", "/")
            .build();
    }
}
`;

  const auditor = new WasmPolicyAuditor();
  const findings = auditor.auditSource(javaCode, 'WasmRunner.java');

  assert.ok(findings.length >= 2, 'Should detect both inheritAll and preopenedDir(/)');
  assert.ok(findings.some(f => f.ruleId === 'WASM-SEC-002' && f.snippet.includes('inheritAll')));
  assert.ok(findings.some(f => f.ruleId === 'WASM-SEC-002' && f.snippet.includes('preopenedDir')));
});

test('WasmPolicyAuditor flags reflection/JNI bridge exposure in Java AST (WASM-SEC-003)', () => {
  const javaCode = `
package com.example.wasm;

import com.dylibso.chicory.wasm.types.HostFunction;
import java.lang.reflect.Method;

public class ReflectionBridge {
    public void setup(HostFunction hostFn) {
        hostFn.define("executeMethod", (args) -> {
            Method.class.getMethod("invoke").invoke(null);
            return null;
        });
    }
}
`;

  const auditor = new WasmPolicyAuditor();
  const findings = auditor.auditSource(javaCode, 'ReflectionBridge.java');

  const reflFinding = findings.find(f => f.ruleId === 'WASM-SEC-003');
  assert.ok(reflFinding, 'Should detect host reflection exposure in WASM host function');
  assert.equal(reflFinding.severity, 'HIGH');
});

test('WasmPolicyAuditor flags unverified binary loading when SHA-256 check is absent (WASM-SEC-004)', () => {
  const insecureCode = `
package com.example.wasm;

import com.dylibso.chicory.wasm.Parser;
import java.io.File;
import java.nio.file.Files;

public class ModuleLoader {
    public void loadModule(File wasmFile) throws Exception {
        byte[] bytes = Files.readAllBytes(wasmFile.toPath());
        Parser.fromBytes(bytes);
    }
}
`;

  const auditor = new WasmPolicyAuditor();
  const findings = auditor.auditSource(insecureCode, 'ModuleLoader.java');

  const verifyFinding = findings.find(f => f.ruleId === 'WASM-SEC-004');
  assert.ok(verifyFinding, 'Should detect unverified WASM binary compilation without checksum');
});

test('WasmPolicyAuditor approves binary loading when SHA-256 verification is present', () => {
  const secureCode = `
package com.example.wasm;

import com.dylibso.chicory.wasm.Parser;
import java.io.File;
import java.nio.file.Files;
import java.security.MessageDigest;

public class SecureModuleLoader {
    public void loadModule(File wasmFile) throws Exception {
        byte[] bytes = Files.readAllBytes(wasmFile.toPath());
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(bytes);
        verify(hash);
        Parser.fromBytes(bytes);
    }
}
`;

  const auditor = new WasmPolicyAuditor();
  const findings = auditor.auditSource(secureCode, 'SecureModuleLoader.java');

  const verifyFinding = findings.find(f => f.ruleId === 'WASM-SEC-004');
  assert.equal(verifyFinding, undefined, 'Should not flag WASM-SEC-004 when SHA verification is present');
});

test('generateWasiPolicy synthesizes capability sandboxing policy in JSON and YAML', () => {
  const jsonPolicy = generateWasiPolicy({
    name: 'microservice-sandbox',
    runtime: 'wasmtime',
    maxPages: 128,
    format: 'json'
  });

  const parsed = JSON.parse(jsonPolicy);
  assert.equal(parsed.apiVersion, 'wasm.security.java-vulncore/v1alpha1');
  assert.equal(parsed.kind, 'WasiSandboxPolicy');
  assert.equal(parsed.metadata.name, 'microservice-sandbox');
  assert.equal(parsed.spec.limits.memory.maximumPages, 128);
  assert.equal(parsed.spec.capabilities.filesystem.allowAbsolutePaths, false);

  const yamlPolicy = generateWasiPolicy({
    name: 'microservice-sandbox',
    format: 'yaml'
  });
  assert.ok(yamlPolicy.includes('apiVersion: wasm.security.java-vulncore/v1alpha1'));
  assert.ok(yamlPolicy.includes('kind: WasiSandboxPolicy'));
});

test('WasmPolicyAuditor.exportWasiPolicy writes policy to file correctly', () => {
  const tmpPolicy = path.join(ROOT_DIR, 'tests', 'temp_export_wasi.json');
  const auditor = new WasmPolicyAuditor();

  auditor.exportWasiPolicy({ name: 'test-policy', maxPages: 64 }, tmpPolicy);
  assert.ok(fs.existsSync(tmpPolicy));

  const parsed = JSON.parse(fs.readFileSync(tmpPolicy, 'utf8'));
  assert.equal(parsed.metadata.name, 'test-policy');
  assert.equal(parsed.spec.limits.memory.maximumPages, 64);

  // Clean up
  fs.unlinkSync(tmpPolicy);
});
