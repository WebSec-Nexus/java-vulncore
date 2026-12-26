import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { AdvisoryStream } from '../src/advisory/advisory_stream.mjs';

test('parseOsvEntry correctly parses OSV v1 schema with CVSS v3, ranges and aliases', () => {
  const stream = new AdvisoryStream();
  const rawOsv = {
    schema_version: '1.6.0',
    id: 'GHSA-jfh8-c2jp-5v3q',
    modified: '2023-04-11T01:34:53Z',
    published: '2021-12-10T20:44:48Z',
    aliases: ['CVE-2021-44228'],
    summary: 'Remote code injection in Log4j',
    details: 'Log4j JNDI injection vulnerability',
    severity: [
      {
        type: 'CVSS_V3',
        score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'
      }
    ],
    affected: [
      {
        package: {
          ecosystem: 'Maven',
          name: 'org.apache.logging.log4j:log4j-core'
        },
        ranges: [
          {
            type: 'ECOSYSTEM',
            events: [
              { introduced: '2.0-beta9' },
              { fixed: '2.15.0' }
            ]
          }
        ],
        versions: ['2.0-beta9', '2.14.1'],
        database_specific: {
          severity: 'CRITICAL',
          cwe_ids: ['CWE-502']
        }
      }
    ],
    references: [
      { type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228' }
    ]
  };

  const parsed = stream.parseOsvEntry(rawOsv);

  assert.equal(parsed.id, 'GHSA-jfh8-c2jp-5v3q');
  assert.equal(parsed.cve, 'CVE-2021-44228');
  assert.deepEqual(parsed.aliases, ['CVE-2021-44228']);
  assert.equal(parsed.severity, 'CRITICAL');
  assert.equal(parsed.cvssScore, 10.0);
  assert.equal(parsed.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H');
  assert.deepEqual(parsed.cwe, ['CWE-502']);
  assert.equal(parsed.affectedPackages.length, 1);

  const aff = parsed.affectedPackages[0];
  assert.equal(aff.groupId, 'org.apache.logging.log4j');
  assert.equal(aff.artifactId, 'log4j-core');
  assert.equal(aff.component, 'org.apache.logging.log4j:log4j-core');
  assert.equal(aff.fixedVersion, '2.15.0');
  assert.equal(aff.rangeStrings[0], '[2.0-beta9, 2.15.0)');
  assert.deepEqual(parsed.references, ['https://nvd.nist.gov/vuln/detail/CVE-2021-44228']);
});

test('verifyIntegrity computes and validates SHA-256 digests accurately', () => {
  const stream = new AdvisoryStream();
  const data = Buffer.from('hello world', 'utf8');
  const expectedHash = 'b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9';

  assert.equal(stream.verifyIntegrity(data, expectedHash), true);
  // GNU sha256sum line format
  assert.equal(stream.verifyIntegrity(data, `${expectedHash}  snapshot.json\n`), true);
  // Mismatch
  assert.equal(stream.verifyIntegrity(data, '0000000000000000000000000000000000000000000000000000000000000000'), false);
  // Empty / null inputs
  assert.equal(stream.verifyIntegrity(null, expectedHash), false);
  assert.equal(stream.verifyIntegrity(data, null), false);
});

test('createSnapshot outputs deterministic JSON and companion .sha256 file', () => {
  const stream = new AdvisoryStream();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'advisory-test-'));
  const targetFile = path.join(tmpDir, 'snapshot.json');

  const rawEntries = [
    { id: 'GHSA-bbb', summary: 'Advisory B' },
    { id: 'GHSA-aaa', summary: 'Advisory A' }
  ];

  const meta = stream.createSnapshot(rawEntries, targetFile);

  assert.equal(meta.outputPath, targetFile);
  assert.equal(meta.sha256Path, `${targetFile}.sha256`);
  assert.equal(meta.count, 2);
  assert(fs.existsSync(targetFile));
  assert(fs.existsSync(`${targetFile}.sha256`));

  // Check deterministic sorting: GHSA-aaa should come first
  const fileContent = fs.readFileSync(targetFile, 'utf8');
  const parsed = JSON.parse(fileContent);
  assert.equal(parsed[0].id, 'GHSA-aaa');
  assert.equal(parsed[1].id, 'GHSA-bbb');

  // Verify that companion .sha256 matches file bytes
  const shaContent = fs.readFileSync(`${targetFile}.sha256`, 'utf8');
  assert.equal(stream.verifyIntegrity(fileContent, shaContent), true);

  // Clean up
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('loadSnapshot loads sample_advisory fixture and verifies cryptographic integrity', () => {
  const stream = new AdvisoryStream();
  const fixturePath = path.resolve('tests/fixtures/advisory/sample_advisory.json');

  const res = stream.loadSnapshot(fixturePath);
  assert.equal(res.count, 3);
  assert.equal(res.verified, true);
  assert.equal(stream.size, 3);

  // Query loaded advisories
  const log4j = stream.getAdvisory('GHSA-jfh8-c2jp-5v3q');
  assert(log4j !== null);
  assert.equal(log4j.cve, 'CVE-2021-44228');

  const fastjson = stream.getAdvisory('GHSA-v2mc-v4rh-6453');
  assert(fastjson !== null);
  assert.equal(fastjson.cve, 'CVE-2022-25845');
});

test('loadSnapshot throws error if SHA-256 integrity verification fails', () => {
  const stream = new AdvisoryStream();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'advisory-corrupt-'));
  const jsonPath = path.join(tmpDir, 'corrupt.json');
  const shaPath = `${jsonPath}.sha256`;

  fs.writeFileSync(jsonPath, '[{"id":"GHSA-test"}]', 'utf8');
  // Write invalid hash in companion file
  fs.writeFileSync(shaPath, 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  corrupt.json\n', 'utf8');

  assert.throws(
    () => stream.loadSnapshot(jsonPath, { verifySha256: true }),
    /SHA-256 integrity verification failed/
  );

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('queryPackage matches vulnerable versions and filters non-vulnerable versions', () => {
  const stream = new AdvisoryStream();
  stream.loadSnapshot(path.resolve('tests/fixtures/advisory/sample_advisory.json'));

  // Vulnerable log4j version (2.14.1)
  const log4jVuln = stream.queryPackage('org.apache.logging.log4j', 'log4j-core', '2.14.1');
  assert.equal(log4jVuln.length, 1);
  assert.equal(log4jVuln[0].id, 'GHSA-jfh8-c2jp-5v3q');
  assert.equal(log4jVuln[0].cve, 'CVE-2021-44228');
  assert.equal(log4jVuln[0].fixedVersion, '2.15.0');

  // Fixed log4j version (2.16.0)
  const log4jFixed = stream.queryPackage('org.apache.logging.log4j:log4j-core', '2.16.0');
  assert.equal(log4jFixed.length, 0);

  // Fastjson vulnerable version (1.2.80)
  const fastjsonVuln = stream.queryPackage('com.alibaba', 'fastjson', '1.2.80');
  assert.equal(fastjsonVuln.length, 1);
  assert.equal(fastjsonVuln[0].cve, 'CVE-2022-25845');

  // Fastjson fixed version (1.2.83)
  const fastjsonFixed = stream.queryPackage('com.alibaba:fastjson', '1.2.83');
  assert.equal(fastjsonFixed.length, 0);

  // Spring beans vulnerable (5.3.17)
  const springVuln = stream.queryPackage('org.springframework:spring-beans', '5.3.17');
  assert.equal(springVuln.length, 1);
  assert.equal(springVuln[0].cve, 'CVE-2022-22965');

  // Spring beans fixed (5.3.18)
  const springFixed = stream.queryPackage('org.springframework', 'spring-beans', '5.3.18');
  assert.equal(springFixed.length, 0);

  // Non-existent package
  const nonExistent = stream.queryPackage('com.safe', 'library', '1.0.0');
  assert.equal(nonExistent.length, 0);
});

test('enrichScaFindings augments SCA findings with live advisory metadata', () => {
  const stream = new AdvisoryStream();
  stream.loadSnapshot(path.resolve('tests/fixtures/advisory/sample_advisory.json'));

  const scaFindings = [
    {
      ruleId: 'CVE-2021-44228',
      ruleName: 'Log4Shell',
      type: 'SCA',
      component: 'org.apache.logging.log4j:log4j-core',
      version: '2.14.1',
      severity: 'HIGH',
      cvssScore: 8.5
    },
    {
      ruleId: 'CVE-2022-25845',
      ruleName: 'fastjson Deserialization',
      type: 'SCA',
      component: 'com.alibaba:fastjson',
      version: '1.2.80',
      severity: 'CRITICAL',
      cvssScore: 9.8
    },
    {
      ruleId: 'SAFE-001',
      ruleName: 'Clean Library',
      type: 'SCA',
      component: 'org.junit.jupiter:junit-jupiter',
      version: '5.9.2',
      severity: 'LOW',
      cvssScore: 0.0
    }
  ];

  const enriched = stream.enrichScaFindings(scaFindings);

  assert.equal(enriched.length, 3);

  // Log4j finding was enriched
  const eLog4j = enriched[0];
  assert.equal(eLog4j.enriched, true);
  assert.deepEqual(eLog4j.liveAdvisories, ['GHSA-jfh8-c2jp-5v3q']);
  assert(eLog4j.aliases.includes('CVE-2021-44228'));
  assert.equal(eLog4j.cvssScore, 10.0); // Upgraded from 8.5 to 10.0 based on live CVSS
  assert.equal(eLog4j.fixedVersion, '2.15.0');
  assert(eLog4j.remediation.includes('2.15.0'));
  assert(eLog4j.references.length > 0);

  // Fastjson finding was enriched
  const eFastjson = enriched[1];
  assert.equal(eFastjson.enriched, true);
  assert.deepEqual(eFastjson.liveAdvisories, ['GHSA-v2mc-v4rh-6453']);
  assert.equal(eFastjson.fixedVersion, '1.2.83');

  // Clean library was untouched
  const eClean = enriched[2];
  assert.equal(eClean.enriched, undefined);
  assert.equal(eClean.cvssScore, 0.0);
});
