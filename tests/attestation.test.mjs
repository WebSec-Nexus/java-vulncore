import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  VexAttestation,
  generateCycloneDxVex,
  generateSpdxVex,
  buildInTotoEnvelope,
  computePae,
  signEnvelope,
  verifyEnvelope,
  CYCLONEDX_JUSTIFICATIONS,
  SPDX_JUSTIFICATIONS,
  scanProject
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const sampleFindings = [
  {
    ruleId: 'JAVA-SEC-001',
    cveId: 'CVE-2021-44228',
    name: 'Log4Shell JNDI Injection',
    description: 'Untrusted user input passed into Log4j Logger message lookup',
    severity: 'CRITICAL',
    cvssScore: 10.0,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    file: 'src/main/java/com/example/LogController.java',
    line: 24,
    snippet: 'logger.error("User login failed: " + username);',
    package: 'org.apache.logging.log4j:log4j-core',
    version: '2.14.1',
    remediation: 'Upgrade to log4j-core version 2.17.1 or higher'
  },
  {
    ruleId: 'JAVA-SEC-004',
    name: 'SQL Injection via Statement Execution',
    description: 'Dynamic SQL query constructed via concatenation',
    severity: 'HIGH',
    cvssScore: 8.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    file: 'src/main/java/com/example/UserDao.java',
    line: 42,
    snippet: 'statement.executeQuery("SELECT * FROM users WHERE id = " + id);',
    remediation: 'Use parameterized PreparedStatement queries with ? placeholders'
  }
];

test('generateCycloneDxVex creates valid CycloneDX v1.5 VEX specification', () => {
  const vex = generateCycloneDxVex(sampleFindings, {
    componentName: 'my-microservice',
    componentVersion: '2.4.0'
  });

  assert.equal(vex.bomFormat, 'CycloneDX');
  assert.equal(vex.specVersion, '1.5');
  assert.ok(vex.serialNumber.startsWith('urn:uuid:'));
  assert.equal(vex.metadata.component.name, 'my-microservice');
  assert.equal(vex.metadata.component.version, '2.4.0');
  assert.equal(vex.vulnerabilities.length, 2);

  // Check first vulnerability (Log4Shell with CVE and package)
  const v1 = vex.vulnerabilities[0];
  assert.equal(v1.id, 'CVE-2021-44228');
  assert.equal(v1.ratings[0].severity, 'critical');
  assert.equal(v1.ratings[0].score, 10.0);
  assert.equal(v1.ratings[0].method, 'CVSSv31');
  assert.equal(v1.analysis.state, 'affected');
  assert.ok(v1.affects[0].ref.includes('pkg:maven/org.apache.logging.log4j:log4j-core@2.14.1'));

  // Check second vulnerability (SQLi SAST finding)
  const v2 = vex.vulnerabilities[1];
  assert.equal(v2.id, 'JAVA-SEC-004');
  assert.equal(v2.ratings[0].severity, 'high');
  assert.equal(v2.ratings[0].score, 8.8);
});

test('generateCycloneDxVex supports not_affected state with standard justification', () => {
  const vex = generateCycloneDxVex(sampleFindings, {
    state: 'not_affected',
    justification: CYCLONEDX_JUSTIFICATIONS.PROTECTED_AT_PERIMETER,
    detail: 'WAF rules block JNDI lookup strings'
  });

  assert.equal(vex.vulnerabilities[0].analysis.state, 'not_affected');
  assert.equal(vex.vulnerabilities[0].analysis.justification, 'protected_at_perimeter');
  assert.equal(vex.vulnerabilities[0].analysis.detail, 'WAF rules block JNDI lookup strings');
});

test('generateSpdxVex creates valid SPDX v3.0 JSON-LD document', () => {
  const spdx = generateSpdxVex(sampleFindings, {
    componentName: 'auth-service',
    componentVersion: '1.2.0'
  });

  assert.equal(spdx['@context'], 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld');
  assert.ok(Array.isArray(spdx['@graph']));

  // Root document node
  const doc = spdx['@graph'].find(el => el.type === 'SpdxDocument');
  assert.ok(doc);
  assert.equal(doc.creationInfo.specVersion, '3.0.1');

  // Root software package
  const rootPkg = spdx['@graph'].find(el => el.type === 'software_Package' && el.name === 'auth-service');
  assert.ok(rootPkg);
  assert.equal(rootPkg.packageVersion, '1.2.0');

  // Vulnerability nodes
  const vulns = spdx['@graph'].filter(el => el.type === 'security_Vulnerability');
  assert.equal(vulns.length, 2);
  assert.ok(vulns.some(v => v.name === 'CVE-2021-44228'));

  // VEX relationship nodes
  const rels = spdx['@graph'].filter(el => el.type.includes('VulnAssessmentRelationship'));
  assert.equal(rels.length, 2);
  assert.equal(rels[0].relationshipType, 'affects');
  assert.equal(rels[0].status, 'affected');
});

test('computePae produces deterministic DSSE Pre-Authentication Encoding', () => {
  const type = 'application/vnd.in-toto+json';
  const body = Buffer.from('{"hello":"world"}', 'utf8');
  const pae = computePae(type, body);

  const expectedPrefix = `DSSEv1 ${type.length} ${type} ${body.length} `;
  assert.ok(pae.toString('utf8').startsWith(expectedPrefix));
  assert.equal(pae.length, Buffer.from(expectedPrefix, 'utf8').length + body.length);
});

test('buildInTotoEnvelope creates properly structured DSSE envelope', () => {
  const predicate = { test: 'payload' };
  const envelope = buildInTotoEnvelope(
    { name: 'app.jar', sha256: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890' },
    'https://cyclonedx.org/bom',
    predicate
  );

  assert.equal(envelope.payloadType, 'application/vnd.in-toto+json');
  assert.ok(typeof envelope.payload === 'string');
  assert.deepEqual(envelope.signatures, []);

  const decoded = JSON.parse(Buffer.from(envelope.payload, 'base64').toString('utf8'));
  assert.equal(decoded._type, 'https://in-toto.io/Statement/v1');
  assert.equal(decoded.subject[0].name, 'app.jar');
  assert.equal(decoded.predicateType, 'https://cyclonedx.org/bom');
  assert.deepEqual(decoded.predicate, predicate);
});

test('signEnvelope and verifyEnvelope perform cryptographic signing with Ed25519', () => {
  const keys = VexAttestation.generateKeyPair('ed25519');
  assert.equal(keys.type, 'ed25519');
  assert.ok(keys.publicKey.includes('BEGIN PUBLIC KEY'));
  assert.ok(keys.privateKey.includes('BEGIN PRIVATE KEY'));

  const envelope = buildInTotoEnvelope({ name: 'build.war' }, 'https://cyclonedx.org/bom', { test: true });
  signEnvelope(envelope, keys.privateKey, 'deploy-key');

  assert.equal(envelope.signatures.length, 1);
  assert.equal(envelope.signatures[0].keyid, 'deploy-key');
  assert.ok(envelope.signatures[0].sig.length > 0);

  // Verify valid signature
  const verifyRes = verifyEnvelope(envelope, keys.publicKey);
  assert.equal(verifyRes.valid, true);
  assert.equal(verifyRes.signaturesChecked, 1);
  assert.deepEqual(verifyRes.verifiedKeyIds, ['deploy-key']);

  // Detect tampered payload
  const tamperedEnvelope = {
    ...envelope,
    payload: Buffer.from(JSON.stringify({ tampered: true })).toString('base64')
  };
  const tamperRes = verifyEnvelope(tamperedEnvelope, keys.publicKey);
  assert.equal(tamperRes.valid, false);

  // Detect tampered signature
  const badSigEnvelope = {
    ...envelope,
    signatures: [{ keyid: 'deploy-key', sig: Buffer.from('invalidsig').toString('base64') }]
  };
  const badSigRes = verifyEnvelope(badSigEnvelope, keys.publicKey);
  assert.equal(badSigRes.valid, false);
});

test('signEnvelope and verifyEnvelope perform cryptographic signing with ECDSA (P-256)', () => {
  const keys = VexAttestation.generateKeyPair('ec');
  assert.equal(keys.type, 'ec-p256');

  const envelope = buildInTotoEnvelope({ name: 'core.jar' }, 'https://cyclonedx.org/bom', { data: 123 });
  signEnvelope(envelope, keys.privateKey, 'ec-key');

  assert.equal(envelope.signatures.length, 1);
  const verifyRes = verifyEnvelope(envelope, keys.publicKey);
  assert.equal(verifyRes.valid, true);
  assert.deepEqual(verifyRes.verifiedKeyIds, ['ec-key']);
});

test('VexAttestation class exports formatted VEX and creates signed in-toto attestation', () => {
  const vexSuite = new VexAttestation();
  const keys = VexAttestation.generateKeyPair('ed25519');

  // Export CycloneDX JSON
  const cdxJson = vexSuite.exportVex(sampleFindings, { format: 'cyclonedx', componentName: 'demo' });
  const parsedCdx = JSON.parse(cdxJson);
  assert.equal(parsedCdx.bomFormat, 'CycloneDX');

  // Export SPDX JSON-LD
  const spdxJson = vexSuite.exportVex(sampleFindings, { format: 'spdx', componentName: 'demo' });
  const parsedSpdx = JSON.parse(spdxJson);
  assert.ok(parsedSpdx['@graph']);

  // Create signed attestation envelope
  const envelope = vexSuite.createAttestation(sampleFindings, {
    format: 'cyclonedx',
    componentName: 'demo-service',
    privateKey: keys.privateKey,
    keyId: keys.keyId
  });

  assert.equal(envelope.signatures.length, 1);
  const verified = vexSuite.verify(envelope, keys.publicKey);
  assert.equal(verified.valid, true);
});

test('scanProject exports VEX attestation to disk when options.exportVex is set', () => {
  const tmpOut = path.join(ROOT_DIR, 'tests', 'temp_scan_vex.json');
  const targetDir = path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable', '03_CommandInjection.java');

  const res = scanProject(targetDir, {
    exportVex: 'cyclonedx',
    vexOutput: tmpOut
  });

  assert.ok(res.findings.length > 0);
  assert.ok(fs.existsSync(tmpOut));

  const parsed = JSON.parse(fs.readFileSync(tmpOut, 'utf8'));
  assert.equal(parsed.bomFormat, 'CycloneDX');
  assert.ok(parsed.vulnerabilities.some(v => v.id === 'JAVA-SEC-003'));

  // Clean up
  fs.unlinkSync(tmpOut);
});
