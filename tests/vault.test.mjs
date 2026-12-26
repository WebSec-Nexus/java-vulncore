import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { VaultSecurityVerifier, VAULT_SECURITY_RULES } from '../src/vault/vault_security_verifier.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('VAULT-SEC-001 flags hardcoded Vault token in VaultToken.of()', () => {
  const code = `
    import org.springframework.vault.support.VaultToken;

    public class VaultConfig {
      public VaultToken getCredentials() {
        return VaultToken.of("s.1234567890abcdef12345678");
      }
    }
  `;

  const verifier = new VaultSecurityVerifier();
  const findings = verifier.auditSource(code, 'VaultConfig.java');

  const v001 = findings.filter(f => f.ruleId === 'VAULT-SEC-001');
  assert.ok(v001.length >= 1, `Expected VAULT-SEC-001 finding, got ${v001.length}`);
  assert.equal(v001[0].severity, 'CRITICAL');
  assert.equal(v001[0].cwe, 'CWE-798');
});

test('VAULT-SEC-001 flags hardcoded root token in setToken()', () => {
  const code = `
    public class VaultService {
      public void setupClient(VaultClient client) {
        client.setToken("root");
      }
    }
  `;

  const verifier = new VaultSecurityVerifier();
  const findings = verifier.auditSource(code, 'VaultService.java');

  const v001 = findings.filter(f => f.ruleId === 'VAULT-SEC-001');
  assert.ok(v001.length >= 1, `Expected VAULT-SEC-001 finding, got ${v001.length}`);
  assert.equal(v001[0].severity, 'CRITICAL');
});

test('VAULT-SEC-001 flags hardcoded token in application.properties', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_vault_token.properties');
  fs.writeFileSync(tmpConfig, 'spring.cloud.vault.token=s.9876543210fedcba98765432\n', 'utf8');

  try {
    const verifier = new VaultSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpConfig);

    const v001 = findings.filter(f => f.ruleId === 'VAULT-SEC-001');
    assert.ok(v001.length >= 1, `Expected VAULT-SEC-001 finding, got ${v001.length}`);
    assert.equal(v001[0].severity, 'CRITICAL');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('VAULT-SEC-001 approves token injected via placeholder in application.properties', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_vault_safe.properties');
  fs.writeFileSync(tmpConfig, 'spring.cloud.vault.token=${VAULT_TOKEN}\n', 'utf8');

  try {
    const verifier = new VaultSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpConfig);

    const v001 = findings.filter(f => f.ruleId === 'VAULT-SEC-001');
    assert.equal(v001.length, 0, 'Must NOT flag parameterized placeholder token');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('VAULT-SEC-002 flags VaultTemplate instantiated without lifecycle renewal listener', () => {
  const code = `
    import org.springframework.vault.core.VaultTemplate;
    import org.springframework.vault.client.VaultEndpoint;

    public class CustomVaultService {
      private VaultTemplate vaultTemplate;

      public void init() {
        this.vaultTemplate = new VaultTemplate(new VaultEndpoint());
      }
    }
  `;

  const verifier = new VaultSecurityVerifier();
  const findings = verifier.auditSource(code, 'CustomVaultService.java');

  const v002 = findings.filter(f => f.ruleId === 'VAULT-SEC-002');
  assert.ok(v002.length >= 1, `Expected VAULT-SEC-002 finding, got ${v002.length}`);
  assert.equal(v002[0].severity, 'HIGH');
  assert.equal(v002[0].cwe, 'CWE-404');
});

test('VAULT-SEC-002 approves VaultTemplate when LifecycleAwareSessionManager is configured', () => {
  const code = `
    import org.springframework.vault.core.VaultTemplate;
    import org.springframework.vault.authentication.LifecycleAwareSessionManager;

    public class SafeVaultService {
      private VaultTemplate vaultTemplate;
      private LifecycleAwareSessionManager sessionManager;

      public void init(LifecycleAwareSessionManager manager) {
        this.sessionManager = manager;
        this.vaultTemplate = new VaultTemplate(manager.getVaultEndpoint());
      }
    }
  `;

  const verifier = new VaultSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafeVaultService.java');

  const v002 = findings.filter(f => f.ruleId === 'VAULT-SEC-002');
  assert.equal(v002.length, 0, 'Must NOT flag when LifecycleAwareSessionManager is used');
});

test('VAULT-SEC-002 flags lifecycle.enabled=false in config', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_vault_lifecycle.properties');
  fs.writeFileSync(tmpConfig, 'spring.cloud.vault.config.lifecycle.enabled=false\n', 'utf8');

  try {
    const verifier = new VaultSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpConfig);

    const v002 = findings.filter(f => f.ruleId === 'VAULT-SEC-002');
    assert.ok(v002.length >= 1, `Expected VAULT-SEC-002 finding, got ${v002.length}`);
    assert.equal(v002[0].severity, 'HIGH');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('VAULT-SEC-003 flags unencrypted transit secret emitted to logger', () => {
  const code = `
    import org.springframework.vault.support.Plaintext;
    import org.slf4j.Logger;
    import org.slf4j.LoggerFactory;

    public class TransitService {
      private static final Logger logger = LoggerFactory.getLogger(TransitService.class);

      public void processSecret(Plaintext plaintext) {
        logger.info("Decrypted secret payload: {}", plaintext.asString());
      }
    }
  `;

  const verifier = new VaultSecurityVerifier();
  const findings = verifier.auditSource(code, 'TransitService.java');

  const v003 = findings.filter(f => f.ruleId === 'VAULT-SEC-003');
  assert.ok(v003.length >= 1, `Expected VAULT-SEC-003 finding, got ${v003.length}`);
  assert.equal(v003[0].severity, 'HIGH');
  assert.equal(v003[0].cwe, 'CWE-532');
});

test('VAULT-SEC-004 flags SslConfiguration.unverified() in Vault client builder', () => {
  const code = `
    import org.springframework.vault.support.SslConfiguration;

    public class InsecureClient {
      public void configure() {
        SslConfiguration sslConfig = SslConfiguration.unverified();
      }
    }
  `;

  const verifier = new VaultSecurityVerifier();
  const findings = verifier.auditSource(code, 'InsecureClient.java');

  const v004 = findings.filter(f => f.ruleId === 'VAULT-SEC-004');
  assert.ok(v004.length >= 1, `Expected VAULT-SEC-004 finding, got ${v004.length}`);
  assert.equal(v004[0].severity, 'MEDIUM');
  assert.equal(v004[0].cwe, 'CWE-295');
});

test('VAULT-SEC-004 flags ssl.verify=false in application.properties', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_vault_ssl.properties');
  fs.writeFileSync(tmpConfig, 'spring.cloud.vault.ssl.verify=false\n', 'utf8');

  try {
    const verifier = new VaultSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpConfig);

    const v004 = findings.filter(f => f.ruleId === 'VAULT-SEC-004');
    assert.ok(v004.length >= 1, `Expected VAULT-SEC-004 finding, got ${v004.length}`);
    assert.equal(v004[0].severity, 'MEDIUM');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('VaultSecurityVerifier exports structured reports to disk (.json and .md)', () => {
  const verifier = new VaultSecurityVerifier();
  const mockFindings = [
    {
      ruleId: 'VAULT-SEC-001',
      cwe: 'CWE-798',
      name: 'Hardcoded HashiCorp Vault Root / Admin Token',
      severity: 'CRITICAL',
      filename: 'VaultConfig.java',
      line: 6,
      col: 9,
      snippet: 'VaultToken.of("s.1234567890abcdef12345678")',
      message: 'Hardcoded Vault token literal in VaultToken.of()',
      remediation: 'Externalize credentials'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'temp_vault_report.json');
  const tmpMd = path.join(ROOT_DIR, 'temp_vault_report.md');

  try {
    verifier.exportVaultReport(mockFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const data = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(data.subsystem, 'vault-security-verifier');
    assert.equal(data.summary.totalFindings, 1);

    verifier.exportVaultReport(mockFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const md = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(md.includes('VAULT-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
