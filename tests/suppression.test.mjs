import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { SuppressionStore } from '../src/triage/suppression_store.mjs';

test('SuppressionStore loads sample suppressions JSON correctly', () => {
  const store = new SuppressionStore();
  const loaded = store.load('tests/fixtures/suppression/sample_suppressions.json');

  assert.equal(loaded.length, 4);
  const sup2 = loaded.find(s => s.id === 'SUP-002');
  assert.ok(sup2);
  assert.equal(sup2.ruleId, 'JAVA-SEC-003');
  assert.equal(sup2.status, 'accepted');
  assert.equal(sup2.author, 'security-architect');
});

test('SuppressionStore matches active suppression on ruleId, file and line', () => {
  const store = new SuppressionStore({ filePath: 'tests/fixtures/suppression/sample_suppressions.json' });

  const activeFinding = {
    ruleId: 'JAVA-SEC-003',
    file: 'tests/fixtures/vulnerable/03_CommandInjection.java',
    line: 13,
    snippet: 'Runtime.getRuntime().exec(cmd);'
  };

  assert.equal(store.isSuppressed(activeFinding), true);

  const nonMatchingFinding = {
    ruleId: 'JAVA-SEC-004',
    file: 'tests/fixtures/vulnerable/03_CommandInjection.java',
    line: 13
  };

  assert.equal(store.isSuppressed(nonMatchingFinding), false);
});

test('SuppressionStore honors expiration date and does not suppress expired findings', () => {
  const store = new SuppressionStore({ filePath: 'tests/fixtures/suppression/sample_suppressions.json' });

  // SUP-004 expired in 2023
  const expiredFinding = {
    ruleId: 'JAVA-SEC-007',
    file: 'tests/fixtures/vulnerable/07_PathTraversalZipSlip.java',
    line: 18
  };

  assert.equal(store.isSuppressed(expiredFinding), false);
});

test('SuppressionStore ignores rejected suppressions', () => {
  const store = new SuppressionStore({ filePath: 'tests/fixtures/suppression/sample_suppressions.json' });

  // SUP-001 has status: 'rejected'
  const rejectedFinding = {
    ruleId: 'JAVA-SEC-001',
    file: 'tests/fixtures/vulnerable/01_Log4jJndi.java',
    line: 15
  };

  assert.equal(store.isSuppressed(rejectedFinding), false);
});

test('SuppressionStore resolves location drift using SHA-256 lineHash', () => {
  const store = new SuppressionStore();
  const lineContent = 'Runtime.getRuntime().exec(payload);';
  const lineHash = SuppressionStore.computeLineHash(lineContent);

  store.addSuppression({
    ruleId: 'JAVA-SEC-003',
    file: 'src/com/example/Service.java',
    line: 10,
    lineHash,
    status: 'accepted',
    justification: 'Guarded by regex in wrapper'
  });

  // Source code where 4 lines were inserted at the top, shifting line 10 to line 14
  const driftedSource = [
    'package com.example;',
    '// line 2 comment',
    '// line 3 comment',
    '// line 4 comment',
    'public class Service {',
    '    public void run() {',
    '        int a = 1;',
    '        int b = 2;',
    '        int c = 3;',
    '        int d = 4;',
    '        int e = 5;',
    '        int f = 6;',
    '        int g = 7;',
    '        Runtime.getRuntime().exec(payload);', // Now at line 14
    '    }',
    '}'
  ].join('\n');

  const findingAtDriftedLine = {
    ruleId: 'JAVA-SEC-003',
    file: 'src/com/example/Service.java',
    line: 14
  };

  assert.equal(store.isSuppressed(findingAtDriftedLine, driftedSource), true);
});

test('SuppressionStore filterFindings partitions active and suppressed findings', () => {
  const store = new SuppressionStore({ filePath: 'tests/fixtures/suppression/sample_suppressions.json' });

  const findings = [
    {
      ruleId: 'JAVA-SEC-003',
      file: 'tests/fixtures/vulnerable/03_CommandInjection.java',
      line: 13,
      message: 'Command Injection'
    },
    {
      ruleId: 'JAVA-SEC-001',
      file: 'tests/fixtures/vulnerable/01_Log4jJndi.java',
      line: 15,
      message: 'Log4Shell Vulnerability'
    },
    {
      ruleId: 'JAVA-SEC-009',
      file: 'tests/fixtures/vulnerable/09_HardcodedSecrets.java',
      line: 10,
      message: 'Hardcoded Secret'
    }
  ];

  const result = store.filterFindings(findings, { showSuppressed: true });

  assert.equal(result.suppressed.length, 1);
  assert.equal(result.suppressed[0].ruleId, 'JAVA-SEC-003');
  assert.ok(result.suppressed[0].suppression);
  assert.equal(result.suppressed[0].suppression.kind, 'external');
  assert.equal(result.suppressed[0].suppression.status, 'accepted');

  assert.equal(result.active.length, 2);
  const activeRuleIds = result.active.map(a => a.ruleId).sort();
  assert.deepEqual(activeRuleIds, ['JAVA-SEC-001', 'JAVA-SEC-009']);
});

test('SuppressionStore toSarifSuppression formats OASIS SARIF v2.1.0 compliant object', () => {
  const store = new SuppressionStore();
  const sarifSupp = store.toSarifSuppression({
    id: 'SUP-TEST-123',
    ruleId: 'JAVA-SEC-004',
    file: 'com/example/Repo.java',
    line: 42,
    lineHash: 'aabbcc112233',
    status: 'accepted',
    justification: 'Stored procedure validated',
    author: 'auditor@example.com'
  });

  assert.equal(sarifSupp.guid, 'SUP-TEST-123');
  assert.equal(sarifSupp.kind, 'external');
  assert.equal(sarifSupp.status, 'accepted');
  assert.equal(sarifSupp.justification, 'Stored procedure validated');
  assert.equal(sarifSupp.location.physicalLocation.artifactLocation.uri, 'com/example/Repo.java');
  assert.equal(sarifSupp.location.physicalLocation.region.startLine, 42);
  assert.equal(sarifSupp.properties.author, 'auditor@example.com');
  assert.equal(sarifSupp.properties.lineHash, 'aabbcc112233');
});

test('SuppressionStore saves deterministic structured JSON with sorted suppressions', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'suppression-test-'));
  const targetFile = path.join(tmpDir, '.sarif-suppressions.json');

  try {
    const store = new SuppressionStore();
    store.addSuppression({
      ruleId: 'JAVA-SEC-009',
      file: 'b/FileB.java',
      line: 30,
      justification: 'Test Secret B'
    });
    store.addSuppression({
      ruleId: 'JAVA-SEC-001',
      file: 'a/FileA.java',
      line: 10,
      justification: 'Test JNDI A'
    });

    store.save(targetFile);

    const reloaded = new SuppressionStore();
    reloaded.load(targetFile);

    assert.equal(reloaded.suppressions.length, 2);
    // RuleId ordering: JAVA-SEC-001 first, then JAVA-SEC-009
    assert.equal(reloaded.suppressions[0].ruleId, 'JAVA-SEC-001');
    assert.equal(reloaded.suppressions[1].ruleId, 'JAVA-SEC-009');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
