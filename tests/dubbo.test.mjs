import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DubboSecurityVerifier, DUBBO_SECURITY_RULES } from '../src/dubbo/dubbo_security_verifier.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('DUBBO-SEC-001 flags Hessian2 serialization without check-serializable in config', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_dubbo_vuln.properties');
  fs.writeFileSync(tmpConfig, 'dubbo.protocol.name=dubbo\ndubbo.protocol.serialization=hessian2\n', 'utf8');

  try {
    const verifier = new DubboSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpConfig);

    const dub001 = findings.filter(f => f.ruleId === 'DUBBO-SEC-001');
    assert.ok(dub001.length >= 1, `Expected DUBBO-SEC-001 finding, got ${dub001.length}`);
    assert.equal(dub001[0].severity, 'CRITICAL');
    assert.equal(dub001[0].cwe, 'CWE-502');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('DUBBO-SEC-001 approves Hessian2 when check-serializable is enabled', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_dubbo_safe.properties');
  fs.writeFileSync(tmpConfig, 'dubbo.protocol.name=dubbo\ndubbo.protocol.serialization=hessian2\ndubbo.security.serialize.check-serializable=true\n', 'utf8');

  try {
    const verifier = new DubboSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpConfig);

    const dub001 = findings.filter(f => f.ruleId === 'DUBBO-SEC-001');
    assert.equal(dub001.length, 0, 'Must NOT flag when check-serializable is enabled');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('DUBBO-SEC-002 flags qos-accept-foreign-ip=true in config', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_dubbo_qos.properties');
  fs.writeFileSync(tmpConfig, 'dubbo.application.qos-enable=true\ndubbo.application.qos-accept-foreign-ip=true\n', 'utf8');

  try {
    const verifier = new DubboSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpConfig);

    const dub002 = findings.filter(f => f.ruleId === 'DUBBO-SEC-002');
    assert.ok(dub002.length >= 1, `Expected DUBBO-SEC-002 finding, got ${dub002.length}`);
    assert.equal(dub002[0].severity, 'HIGH');
    assert.equal(dub002[0].cwe, 'CWE-306');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('DUBBO-SEC-003 flags dynamic user method name passed to GenericService.$invoke', () => {
  const code = `
    import org.apache.dubbo.rpc.service.GenericService;

    public class DynamicRpcGateway {
      public Object executeRpc(GenericService genericService, String userMethod, String[] types, Object[] args) {
        return genericService.$invoke(userMethod, types, args);
      }
    }
  `;

  const verifier = new DubboSecurityVerifier();
  const findings = verifier.auditSource(code, 'DynamicRpcGateway.java');

  const dub003 = findings.filter(f => f.ruleId === 'DUBBO-SEC-003');
  assert.ok(dub003.length >= 1, `Expected DUBBO-SEC-003 finding, got ${dub003.length}`);
  assert.equal(dub003[0].severity, 'HIGH');
  assert.equal(dub003[0].cwe, 'CWE-470');
});

test('DUBBO-SEC-003 approves GenericService.$invoke when method is guarded by allowlist', () => {
  const code = `
    import org.apache.dubbo.rpc.service.GenericService;
    import java.util.Set;

    public class SafeRpcGateway {
      private static final Set<String> ALLOWED_METHODS = Set.of("getUserInfo", "listProducts");

      public Object executeRpc(GenericService genericService, String userMethod, String[] types, Object[] args) {
        if (!ALLOWED_METHODS.contains(userMethod)) {
          throw new IllegalArgumentException("Method not allowed");
        }
        return genericService.$invoke(userMethod, types, args);
      }
    }
  `;

  const verifier = new DubboSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafeRpcGateway.java');

  const dub003 = findings.filter(f => f.ruleId === 'DUBBO-SEC-003');
  assert.equal(dub003.length, 0, 'Must NOT flag when ALLOWED_METHODS validation is present');
});

test('DUBBO-SEC-004 flags plaintext unauthenticated zookeeper registry URL', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_dubbo_zk.properties');
  fs.writeFileSync(tmpConfig, 'dubbo.registry.address=zookeeper://zk-cluster.prod:2181\n', 'utf8');

  try {
    const verifier = new DubboSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpConfig);

    const dub004 = findings.filter(f => f.ruleId === 'DUBBO-SEC-004');
    assert.ok(dub004.length >= 1, `Expected DUBBO-SEC-004 finding, got ${dub004.length}`);
    assert.equal(dub004[0].severity, 'MEDIUM');
    assert.equal(dub004[0].cwe, 'CWE-319');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('DubboSecurityVerifier exports JSON and Markdown reports', () => {
  const verifier = new DubboSecurityVerifier();
  const sampleFindings = [
    {
      ruleId: 'DUBBO-SEC-001',
      cwe: 'CWE-502',
      name: 'Missing Serialization Filter & Unchecked Hessian2 Deserialization',
      severity: 'CRITICAL',
      filename: 'dubbo.properties',
      line: 2,
      col: 1,
      snippet: 'dubbo.protocol.serialization=hessian2',
      message: 'Missing serializable check filter.',
      remediation: 'Enable dubbo.security.serialize.check-serializable=true'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'temp_dubbo_report.json');
  const tmpMd = path.join(ROOT_DIR, 'temp_dubbo_report.md');

  try {
    verifier.exportDubboReport(sampleFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(jsonContent.totalFindings, 1);

    verifier.exportDubboReport(sampleFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('DUBBO-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
