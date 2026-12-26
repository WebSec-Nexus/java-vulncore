import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ImdgSecurityVerifier, IMDG_SECURITY_RULES } from '../src/imdg/imdg_security_verifier.mjs';

test('IMDG-SEC-001 flags Apache Ignite setPeerClassLoadingEnabled(true)', () => {
  const verifier = new ImdgSecurityVerifier();
  const javaCode = `
    public class IgniteClusterConfig {
      public IgniteConfiguration createConfig() {
        IgniteConfiguration cfg = new IgniteConfiguration();
        cfg.setPeerClassLoadingEnabled(true);
        return cfg;
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'IgniteClusterConfig.java');
  const f = findings.find(x => x.ruleId === 'IMDG-SEC-001');
  assert.ok(f, 'Should flag peer class loading enabled');
  assert.equal(f.severity, 'CRITICAL');
});

test('IMDG-SEC-001 does not flag setPeerClassLoadingEnabled(false)', () => {
  const verifier = new ImdgSecurityVerifier();
  const javaCode = `
    public class SecureIgniteConfig {
      public IgniteConfiguration createConfig() {
        IgniteConfiguration cfg = new IgniteConfiguration();
        cfg.setPeerClassLoadingEnabled(false);
        return cfg;
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SecureIgniteConfig.java');
  const f = findings.filter(x => x.ruleId === 'IMDG-SEC-001');
  assert.equal(f.length, 0, 'Disabled peer class loading should not be flagged');
});

test('IMDG-SEC-002 flags Hazelcast SSLConfig explicitly disabled', () => {
  const verifier = new ImdgSecurityVerifier();
  const javaCode = `
    public class HazelcastNetworkSetup {
      public Config configure() {
        Config config = new Config();
        SSLConfig sslConfig = new SSLConfig();
        sslConfig.setEnabled(false);
        config.getNetworkConfig().setSSLConfig(sslConfig);
        return config;
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'HazelcastNetworkSetup.java');
  const f = findings.find(x => x.ruleId === 'IMDG-SEC-002');
  assert.ok(f, 'Should flag SSLConfig disabled');
  assert.equal(f.severity, 'HIGH');
});

test('IMDG-SEC-003 flags hardcoded password in SimpleAuthenticationProcessor', () => {
  const verifier = new ImdgSecurityVerifier();
  const javaCode = `
    public class IgniteAuthConfig {
      public void setupAuth(SimpleAuthenticationProcessor authProcessor) {
        authProcessor.setUserPassword("hardcoded_master_secret");
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'IgniteAuthConfig.java');
  const f = findings.find(x => x.ruleId === 'IMDG-SEC-003');
  assert.ok(f, 'Should flag hardcoded cluster password');
  assert.equal(f.severity, 'HIGH');
});

test('IMDG-SEC-004 flags Hazelcast ManagementCenterConfig with unencrypted HTTP URL', () => {
  const verifier = new ImdgSecurityVerifier();
  const javaCode = `
    public class HazelcastMgmtConfig {
      public void configure(Config config) {
        ManagementCenterConfig mc = new ManagementCenterConfig();
        mc.setUrl("http://hazelcast-mc.internal:8080");
        config.setManagementCenterConfig(mc);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'HazelcastMgmtConfig.java');
  const f = findings.find(x => x.ruleId === 'IMDG-SEC-004');
  assert.ok(f, 'Should flag HTTP management center URL');
  assert.equal(f.severity, 'MEDIUM');
});

test('auditConfigFile detects XML peer class loading and disabled SSL', () => {
  const verifier = new ImdgSecurityVerifier();
  const tmpXml = path.join(process.cwd(), 'tests', 'temp_hazelcast_cluster.xml');
  const xmlContent = `
<hazelcast>
  <network>
    <ssl enabled="false"/>
  </network>
  <property name="peerClassLoadingEnabled" value="true"/>
</hazelcast>
  `.trim();

  fs.writeFileSync(tmpXml, xmlContent, 'utf8');
  try {
    const findings = verifier.auditConfigFile(tmpXml);
    assert.ok(findings.some(x => x.ruleId === 'IMDG-SEC-001'), 'Should flag peerClassLoadingEnabled in XML');
    assert.ok(findings.some(x => x.ruleId === 'IMDG-SEC-002'), 'Should flag disabled SSL in XML');
  } finally {
    if (fs.existsSync(tmpXml)) fs.unlinkSync(tmpXml);
  }
});

test('auditSource handles Kotlin IMDG setup correctly', () => {
  const verifier = new ImdgSecurityVerifier();
  const ktCode = `
    class ClusterBuilder {
      fun buildIgnite(): IgniteConfiguration {
        val cfg = IgniteConfiguration()
        cfg.setPeerClassLoadingEnabled(true)
        return cfg
      }
    }
  `;
  const findings = verifier.auditSource(ktCode, 'ClusterBuilder.kt');
  const f = findings.find(x => x.ruleId === 'IMDG-SEC-001');
  assert.ok(f, 'Should audit Kotlin IMDG configuration AST');
});

test('exportImdgReport generates valid JSON and Markdown reports', () => {
  const verifier = new ImdgSecurityVerifier();
  const mockFindings = [
    {
      ruleId: 'IMDG-SEC-001',
      cwe: 'CWE-94',
      name: 'Insecure Peer Class Loading Remote Code Execution',
      severity: 'CRITICAL',
      filename: 'IgniteConfig.java',
      line: 15,
      col: 1,
      snippet: 'cfg.setPeerClassLoadingEnabled(true);',
      message: 'Apache Ignite peer class loading enabled.'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'temp_imdg_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'temp_imdg_report.md');

  try {
    verifier.exportImdgReport(mockFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsed.subsystem, 'imdg-security-verifier');
    assert.equal(parsed.summary.critical, 1);

    verifier.exportImdgReport(mockFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('Apache Ignite & Hazelcast IMDG Security Audit Report'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
