import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { OpenPgpVerifier, PGP_SECURITY_RULES } from '../src/pgp/openpgp_verifier.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('PGP-SEC-001 flags signature verification without checking subkey expiration or revocation', () => {
  const code = `
    import org.bouncycastle.openpgp.PGPSignature;
    import org.bouncycastle.openpgp.PGPPublicKey;

    public class PgpVerificationService {
      public boolean verifyDetachedSignature(PGPSignature sig, PGPPublicKey key, byte[] data) throws Exception {
        sig.init(new org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider().setProvider("BC"), key);
        sig.update(data);
        return sig.verify();
      }
    }
  `;

  const verifier = new OpenPgpVerifier();
  const findings = verifier.auditSource(code, 'PgpVerificationService.java');

  const pgp001 = findings.filter(f => f.ruleId === 'PGP-SEC-001');
  assert.ok(pgp001.length >= 1, `Expected PGP-SEC-001 finding, got ${pgp001.length}`);
  assert.equal(pgp001[0].severity, 'CRITICAL');
  assert.equal(pgp001[0].cwe, 'CWE-295');
});

test('PGP-SEC-001 approves signature verification when revocation and expiration are verified', () => {
  const code = `
    import org.bouncycastle.openpgp.PGPSignature;
    import org.bouncycastle.openpgp.PGPPublicKey;

    public class SecurePgpVerifier {
      public boolean verifySignature(PGPSignature sig, PGPPublicKey key, byte[] data) throws Exception {
        if (key.isRevoked()) {
          throw new SecurityException("Revoked PGP signing key");
        }
        if (key.getKeyExpirationTime() != null && key.getKeyExpirationTime().before(new java.util.Date())) {
          throw new SecurityException("Expired PGP signing subkey");
        }
        sig.init(new org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider().setProvider("BC"), key);
        sig.update(data);
        return sig.verify();
      }
    }
  `;

  const verifier = new OpenPgpVerifier();
  const findings = verifier.auditSource(code, 'SecurePgpVerifier.java');

  const pgp001 = findings.filter(f => f.ruleId === 'PGP-SEC-001');
  assert.equal(pgp001.length, 0, 'Must NOT flag signature verification when isRevoked() and getKeyExpirationTime() are present');
});

test('PGP-SEC-002 flags weak SHA-1 and MD5 digest algorithms in PGP signature generator', () => {
  const code = `
    import org.bouncycastle.openpgp.PGPSignatureGenerator;
    import org.bouncycastle.bcpg.HashAlgorithmTags;
    import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder;

    public class PgpSigningFactory {
      public PGPSignatureGenerator createSigner(int keyAlgorithm) {
        return new PGPSignatureGenerator(new JcaPGPContentSignerBuilder(keyAlgorithm, HashAlgorithmTags.SHA1).setProvider("BC"));
      }

      public PGPSignatureGenerator createLegacySigner(int keyAlgorithm) {
        return new PGPSignatureGenerator(new JcaPGPContentSignerBuilder(keyAlgorithm, HashAlgorithmTags.MD5).setProvider("BC"));
      }
    }
  `;

  const verifier = new OpenPgpVerifier();
  const findings = verifier.auditSource(code, 'PgpSigningFactory.java');

  const pgp002 = findings.filter(f => f.ruleId === 'PGP-SEC-002');
  assert.ok(pgp002.length >= 2, `Expected at least 2 PGP-SEC-002 findings, got ${pgp002.length}`);
  assert.equal(pgp002[0].severity, 'HIGH');
  assert.equal(pgp002[0].cwe, 'CWE-328');
});

test('PGP-SEC-002 approves modern SHA-256 and SHA-512 digest algorithms', () => {
  const code = `
    import org.bouncycastle.openpgp.PGPSignatureGenerator;
    import org.bouncycastle.bcpg.HashAlgorithmTags;
    import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder;

    public class ModernPgpSigner {
      public PGPSignatureGenerator createSigner(int keyAlgorithm) {
        return new PGPSignatureGenerator(new JcaPGPContentSignerBuilder(keyAlgorithm, HashAlgorithmTags.SHA256).setProvider("BC"));
      }
    }
  `;

  const verifier = new OpenPgpVerifier();
  const findings = verifier.auditSource(code, 'ModernPgpSigner.java');

  const pgp002 = findings.filter(f => f.ruleId === 'PGP-SEC-002');
  assert.equal(pgp002.length, 0, 'Must NOT flag HashAlgorithmTags.SHA256');
});

test('PGP-SEC-003 flags PGPPublicKeyRingCollection loaded from stream without fingerprint validation', () => {
  const code = `
    import org.bouncycastle.openpgp.PGPPublicKeyRingCollection;
    import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator;
    import java.io.InputStream;

    public class KeyringImporter {
      public PGPPublicKeyRingCollection importKeyring(InputStream in) throws Exception {
        return new PGPPublicKeyRingCollection(in, new JcaKeyFingerprintCalculator());
      }
    }
  `;

  const verifier = new OpenPgpVerifier();
  const findings = verifier.auditSource(code, 'KeyringImporter.java');

  const pgp003 = findings.filter(f => f.ruleId === 'PGP-SEC-003');
  assert.ok(pgp003.length >= 1, `Expected PGP-SEC-003 finding, got ${pgp003.length}`);
  assert.equal(pgp003[0].severity, 'HIGH');
  assert.equal(pgp003[0].cwe, 'CWE-347');
});

test('PGP-SEC-004 flags ArmoredInputStream instantiated without clearText or header check', () => {
  const code = `
    import org.bouncycastle.bcpg.ArmoredInputStream;
    import java.io.InputStream;

    public class ArmoredReader {
      public void processArmored(InputStream in) throws Exception {
        ArmoredInputStream armored = new ArmoredInputStream(in);
        byte[] buf = new byte[1024];
        armored.read(buf);
      }
    }
  `;

  const verifier = new OpenPgpVerifier();
  const findings = verifier.auditSource(code, 'ArmoredReader.java');

  const pgp004 = findings.filter(f => f.ruleId === 'PGP-SEC-004');
  assert.ok(pgp004.length >= 1, `Expected PGP-SEC-004 finding, got ${pgp004.length}`);
  assert.equal(pgp004[0].severity, 'MEDIUM');
  assert.equal(pgp004[0].cwe, 'CWE-20');
});

test('auditKeyringFile detects missing CRC-24 checksum and legacy generator comments', () => {
  const malformedArmoredKey = `-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: GnuPG v1.4.12
Comment: Generated with old PGP tool

mQENBF2...
-----END PGP PUBLIC KEY BLOCK-----`;

  const tmpPath = path.join(ROOT_DIR, 'tests', 'temp_test_key.asc');
  fs.writeFileSync(tmpPath, malformedArmoredKey, 'utf8');

  try {
    const verifier = new OpenPgpVerifier();
    const findings = verifier.auditKeyringFile(tmpPath);
    assert.ok(findings.length >= 2, `Expected at least 2 findings, got ${findings.length}`);
    assert(findings.some(f => f.ruleId === 'PGP-SEC-004'));
    assert(findings.some(f => f.ruleId === 'PGP-SEC-002'));
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('exportPgpReport exports valid JSON and Markdown reports', () => {
  const findings = [
    {
      ruleId: PGP_SECURITY_RULES.UNVERIFIED_SUBKEY_EXPIRATION.ruleId,
      cwe: PGP_SECURITY_RULES.UNVERIFIED_SUBKEY_EXPIRATION.cwe,
      name: PGP_SECURITY_RULES.UNVERIFIED_SUBKEY_EXPIRATION.name,
      severity: 'CRITICAL',
      filename: 'CryptoService.java',
      line: 42,
      remediation: 'Check key expiration time before trusting.'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_pgp.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_pgp.md');

  const verifier = new OpenPgpVerifier();
  verifier.exportPgpReport(findings, tmpJson, 'json');
  verifier.exportPgpReport(findings, tmpMd, 'markdown');

  assert(fs.existsSync(tmpJson));
  assert(fs.existsSync(tmpMd));

  const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(jsonContent.totalFindings, 1);
  assert.equal(jsonContent.findings[0].ruleId, 'PGP-SEC-001');

  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert(mdContent.includes('# OpenPGP & Signed Detached Armor Security Audit Report'));
  assert(mdContent.includes('PGP-SEC-001'));

  fs.unlinkSync(tmpJson);
  fs.unlinkSync(tmpMd);
});
