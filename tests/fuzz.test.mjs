import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { FuzzSeedGenerator } from '../src/fuzz/seed_generator.mjs';

test('FuzzSeedGenerator retrieves sink-specific seed payloads for SQLi and Command Injection', () => {
  const fuzzer = new FuzzSeedGenerator();

  const sqliFinding = { ruleId: 'JAVA-SEC-004', name: 'SQL Injection' };
  const sqliSeeds = fuzzer.getSeedsForFinding(sqliFinding);
  assert(sqliSeeds.length > 0, 'Must provide SQLi payload seeds');
  assert(sqliSeeds.some(s => s.includes('OR')), 'Must include SQL logical injection seeds');

  const cmdFinding = { ruleId: 'JAVA-SEC-003', name: 'Command Injection' };
  const cmdSeeds = fuzzer.getSeedsForFinding(cmdFinding);
  assert(cmdSeeds.length > 0, 'Must provide Command Injection payload seeds');
  assert(cmdSeeds.some(s => s.includes('id') || s.includes('cat')), 'Must include command separator seeds');
});

test('FuzzSeedGenerator generates valid Jazzer Java harness code', () => {
  const fuzzer = new FuzzSeedGenerator();
  const finding = {
    ruleId: 'JAVA-SEC-004',
    name: 'SQL Injection in UserSearch',
    file: 'src/main/java/com/example/UserSearch.java',
    line: 42,
    snippet: 'executeQuery(userInput)'
  };

  const harness = fuzzer.generateJazzerHarness(finding, 'UserSearchFuzzHarness');
  assert(harness.includes('public class UserSearchFuzzHarness'), 'Must declare harness class name');
  assert(harness.includes('fuzzerTestOneInput(FuzzedDataProvider data)'), 'Must declare Jazzer entrypoint');
  assert(harness.includes('UserSearch target = new UserSearch()'), 'Must instantiate target class');
});

test('FuzzSeedGenerator exports corpus, harnesses, and dictionary to disk', () => {
  const fuzzer = new FuzzSeedGenerator();
  const tmpDir = path.join(os.tmpdir(), `fuzz-test-${Date.now()}`);

  try {
    const findings = [
      {
        ruleId: 'JAVA-SEC-001',
        name: 'Log4Shell JNDI',
        file: 'LogService.java',
        line: 15,
        snippet: 'logger.error(param)'
      },
      {
        ruleId: 'JAVA-SEC-004',
        name: 'SQL Injection',
        file: 'OrderDao.java',
        line: 88,
        snippet: 'statement.execute(query)'
      }
    ];

    const result = fuzzer.exportCorpus(findings, tmpDir);

    assert(fs.existsSync(result.dictFile), 'Must generate java_vulncore.dict');
    assert.equal(result.harnesses.length, 2, 'Must generate 2 Jazzer harnesses');
    assert(result.seeds.length > 4, 'Must generate concrete seed files');

    for (const h of result.harnesses) {
      assert(fs.existsSync(h), `Harness ${h} must exist on disk`);
    }
  } finally {
    if (fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});
