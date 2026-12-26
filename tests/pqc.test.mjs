import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PqcValidator, PQC_RULES, PQC_STANDARDS } from '../src/crypto/pqc_validator.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('PqcValidator flags classical RSA KeyPairGenerator (PQC-SEC-001)', () => {
  const validator = new PqcValidator();
  const code = `
    package com.example.crypto;
    import java.security.KeyPairGenerator;

    public class LegacyCryptoService {
      public void generateKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
      }
    }
  `;

  const findings = validator.auditSource(code, 'LegacyCryptoService.java');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, PQC_RULES.CLASSICAL_PUBLIC_KEY.ruleId);
  assert.equal(findings[0].severity, 'HIGH');
  assert(findings[0].message.includes('Shor\'s algorithm'));
  assert(findings[0].remediation.includes('ML-KEM-768'));
});

test('PqcValidator flags classical ECDSA and ECDH (PQC-SEC-001)', () => {
  const validator = new PqcValidator();
  const code = `
    package com.example.crypto;
    import java.security.Signature;
    import javax.crypto.KeyAgreement;

    public class EccService {
      public void run() throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
      }
    }
  `;

  const findings = validator.auditSource(code, 'EccService.java');
  assert.equal(findings.length, 2);
  assert.equal(findings[0].ruleId, PQC_RULES.CLASSICAL_PUBLIC_KEY.ruleId);
  assert.equal(findings[1].ruleId, PQC_RULES.CLASSICAL_PUBLIC_KEY.ruleId);
});

test('PqcValidator flags deprecated pre-standard draft parameter sets (PQC-SEC-002)', () => {
  const validator = new PqcValidator();
  const code = `
    package com.example.crypto;
    import java.security.KeyPairGenerator;

    public class DraftPqcService {
      public void init() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Kyber768");
      }
    }
  `;

  const findings = validator.auditSource(code, 'DraftPqcService.java');
  const draftFindings = findings.filter(f => f.ruleId === PQC_RULES.DEPRECATED_DRAFT_PQC_PARAMS.ruleId);
  assert.equal(draftFindings.length, 1);
  assert.equal(draftFindings[0].severity, 'MEDIUM');
  assert(draftFindings[0].message.includes('Pre-standard draft'));
});

test('PqcValidator flags lack of hybrid quantum-safe KEM in TLS setup (PQC-SEC-003)', () => {
  const validator = new PqcValidator();
  const code = `
    package com.example.crypto;
    import javax.net.ssl.SSLEngine;

    public class TlsConfig {
      public void configure(SSLEngine engine) {
        String[] suites = new String[] { "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384" };
        engine.setEnabledCipherSuites(suites);
      }
    }
  `;

  const findings = validator.auditSource(code, 'TlsConfig.java');
  const hybridFindings = findings.filter(f => f.ruleId === PQC_RULES.LACK_OF_HYBRID_KEM.ruleId);
  assert.equal(hybridFindings.length, 1);
  assert.equal(hybridFindings[0].severity, 'LOW');
  assert(hybridFindings[0].message.includes('Harvest Now, Decrypt Later'));
});

test('PqcValidator flags quantum downgrade hazard (PQC-SEC-004)', () => {
  const validator = new PqcValidator();
  const code = `
    package com.example.crypto;

    public class DowngradeService {
      public void init(Object negotiationContext) {
        negotiationContext.setAllowClassicalFallback(true);
      }
    }
  `;

  const findings = validator.auditSource(code, 'DowngradeService.java');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, PQC_RULES.QUANTUM_DOWNGRADE_HAZARD.ruleId);
  assert.equal(findings[0].severity, 'HIGH');
});

test('PqcValidator generates comprehensive migration plan and exports report', () => {
  const validator = new PqcValidator();
  const code = `
    package com.example.crypto;
    import java.security.KeyPairGenerator;
    import java.security.Signature;

    public class ComprehensiveService {
      public void run() throws Exception {
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        Signature dsaSig = Signature.getInstance("SHA256withECDSA");
      }
    }
  `;

  const findings = validator.auditSource(code, 'ComprehensiveService.java');
  assert.equal(findings.length, 2);

  const plan = validator.generateMigrationPlan(findings);
  assert.equal(plan.migrationPhases.length, 3);
  assert.equal(plan.totalVulnerableInstances, 2);

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_pqc_report.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_pqc_report.md');

  validator.exportPqcReport(findings, tmpJson, 'json');
  assert.ok(fs.existsSync(tmpJson));
  const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(parsed.subsystem, 'pqc-migration-validator');

  validator.exportPqcReport(findings, tmpMd, 'markdown');
  assert.ok(fs.existsSync(tmpMd));
  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert(mdContent.includes('NIST FIPS 203'));

  fs.unlinkSync(tmpJson);
  fs.unlinkSync(tmpMd);
});
