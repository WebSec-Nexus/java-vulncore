import test from 'node:test';
import assert from 'node:assert/strict';
import { PatchGenerator } from '../src/remediation/patch_generator.mjs';

test('PatchGenerator identifies remediable rule IDs', () => {
  assert.equal(PatchGenerator.canRemediate({ ruleId: 'JAVA-SEC-004' }), true);
  assert.equal(PatchGenerator.canRemediate({ ruleId: 'JAVA-SEC-010' }), true);
  assert.equal(PatchGenerator.canRemediate({ ruleId: 'JAVA-SEC-008' }), true);
  assert.equal(PatchGenerator.canRemediate({ ruleId: 'UNKNOWN-RULE' }), false);
});

test('PatchGenerator generates safe replacement for Weak Cryptography (JAVA-SEC-010)', () => {
  const code = `
public class CryptoService {
    public void hash() throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
        Random rng = new Random();
    }
}
`;

  // MD5
  const findingMd5 = { ruleId: 'JAVA-SEC-010', line: 4, col: 29 };
  const patchMd5 = PatchGenerator.generatePatch(code, findingMd5);
  assert(patchMd5);
  assert(patchMd5.replacementText.includes('MessageDigest.getInstance("SHA-256")'));
  assert(patchMd5.diff.includes('+'));

  // DES
  const findingDes = { ruleId: 'JAVA-SEC-010', line: 6, col: 25 };
  const patchDes = PatchGenerator.generatePatch(code, findingDes);
  assert(patchDes);
  assert(patchDes.replacementText.includes('Cipher.getInstance("AES/GCM/NoPadding")'));

  // Random
  const findingRng = { ruleId: 'JAVA-SEC-010', line: 7, col: 22 };
  const patchRng = PatchGenerator.generatePatch(code, findingRng);
  assert(patchRng);
  assert(patchRng.replacementText.includes('new java.security.SecureRandom()'));
});

test('PatchGenerator converts SQL Injection into Parameterized Query (JAVA-SEC-004)', () => {
  const code = `
public class UserDao {
    public void updateUser(String email) {
        jdbcTemplate.update("UPDATE accounts SET email = '" + email + "'");
    }
}
`;

  const finding = { ruleId: 'JAVA-SEC-004', line: 4, col: 9 };
  const patch = PatchGenerator.generatePatch(code, finding);
  assert(patch);
  assert(patch.replacementText.includes('jdbcTemplate.update("UPDATE accounts SET email = ?", email);'));
  assert(patch.diff.includes('@@'));
});

test('PatchGenerator restricts SpEL evaluation context (JAVA-SEC-005)', () => {
  const code = `
public class SpelService {
    public Object eval(String expr) {
        return parser.parseExpression(expr).getValue();
    }
}
`;

  const finding = { ruleId: 'JAVA-SEC-005', line: 4, col: 16 };
  const patch = PatchGenerator.generatePatch(code, finding);
  assert(patch);
  assert(patch.replacementText.includes('SimpleEvaluationContext.forReadOnlyDataBinding().build()'));
});

test('PatchGenerator injects secure features for XXE parsers (JAVA-SEC-008)', () => {
  const code = `
public class XmlService {
    public void parse() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
    }
}
`;

  const finding = { ruleId: 'JAVA-SEC-008', line: 4, col: 9 };
  const patch = PatchGenerator.generatePatch(code, finding);
  assert(patch);
  assert(patch.replacementText.includes('factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'));
  assert(patch.replacementText.includes('factory.setFeature("http://xml.org/sax/features/external-general-entities", false);'));
});

test('PatchGenerator applies multiple patches in reverse line order without skewing', () => {
  const code = `public class Service {
    public void run() throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
    }
}`;

  const findings = [
    { ruleId: 'JAVA-SEC-010', line: 3, col: 9 },
    { ruleId: 'JAVA-SEC-010', line: 4, col: 9 }
  ];

  const result = PatchGenerator.applyAllPatches(code, findings, { filePath: 'Service.java' });
  assert.equal(result.appliedCount, 2);
  assert(result.remediatedSource.includes('SHA-256'));
  assert(result.remediatedSource.includes('AES/GCM/NoPadding'));
  assert(result.diff.includes('--- a/Service.java'));
  assert(result.diff.includes('+++ b/Service.java'));
});
