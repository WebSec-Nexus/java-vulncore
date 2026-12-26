import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { PoCSynthesizer, ConstraintSolver } from '../src/index.mjs';

test('ConstraintSolver satisfies AST path conditions with prefix and suffix', () => {
  const taintTrace = {
    steps: [
      { description: 'Sanitizer check: startsWith("SAFE_")' },
      { description: 'Sanitizer check: endsWith(".json")' },
      { description: 'Length check: length > 8' }
    ]
  };

  const constraints = ConstraintSolver.solvePathConstraints(taintTrace, 'JAVA-SEC-004');
  assert.strictEqual(constraints.requiredPrefix, 'SAFE_');
  assert.strictEqual(constraints.requiredSuffix, '.json');
  assert.ok(constraints.suggestedPayload.startsWith('SAFE_'));
  assert.ok(constraints.suggestedPayload.endsWith('.json'));
});

test('PoCSynthesizer calculates exploitability score and CVSS maturity vector', () => {
  const synthesizer = new PoCSynthesizer();

  const criticalFinding = {
    ruleId: 'JAVA-SEC-001',
    severity: 'CRITICAL',
    taintTrace: { steps: [{ description: 'source' }, { description: 'sink' }] },
    snippet: '@GetMapping("/lookup") public String search(@RequestParam String query) { ... }'
  };

  const evalCrit = synthesizer.computeExploitabilityScore(criticalFinding);
  assert.ok(evalCrit.score >= 0.8);
  assert.strictEqual(evalCrit.maturity, 'H');
  assert.strictEqual(evalCrit.vector, 'CVSS:3.1/E:H');

  const lowFinding = {
    ruleId: 'JAVA-SEC-010',
    severity: 'LOW',
    snippet: '@PreAuthorize("hasRole(\'ADMIN\')") public void run() { ... }'
  };

  const evalLow = synthesizer.computeExploitabilityScore(lowFinding);
  assert.ok(evalLow.score < 0.5);
});

test('PoCSynthesizer generates HTTP curl and Python verification replay scripts', () => {
  const synthesizer = new PoCSynthesizer({ targetBaseUrl: 'http://test-server:9090' });

  const finding = {
    ruleId: 'JAVA-SEC-004',
    file: 'src/main/UserController.java',
    line: 35,
    snippet: '@PostMapping("/users/query") public ResponseEntity findUser(@RequestBody UserQuery query) { ... }'
  };

  const poc = synthesizer.generateHttpPoC(finding);
  assert.strictEqual(poc.httpMethod, 'POST');
  assert.strictEqual(poc.endpoint, '/users/query');
  assert.ok(poc.curlCommand.includes('curl -X POST "http://test-server:9090/users/query"'));
  assert.ok(poc.rawHttp.includes('POST /users/query HTTP/1.1'));
  assert.ok(poc.pythonScript.includes('TARGET_URL = "http://test-server:9090/users/query"'));
});

test('PoCSynthesizer generates standalone JUnit 5 test harness', () => {
  const synthesizer = new PoCSynthesizer();

  const finding = {
    ruleId: 'JAVA-SEC-003',
    file: 'src/main/ExecService.java',
    line: 52,
    cwe: 'CWE-78',
    severity: 'HIGH'
  };

  const junitCode = synthesizer.generateJavaTestPoC(finding);
  assert.ok(junitCode.includes('public class AuditVerification_JAVA_SEC_003_Test'));
  assert.ok(junitCode.includes('@Test'));
  assert.ok(junitCode.includes('testPayloadReachability()'));
});

test('PoCSynthesizer exports batch verification artifacts to disk', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulncore-poc-export-'));
  try {
    const synthesizer = new PoCSynthesizer();
    const findings = [
      {
        ruleId: 'JAVA-SEC-001',
        file: 'src/Jndi.java',
        line: 12,
        severity: 'CRITICAL',
        snippet: '@GetMapping("/jndi") public void log(@RequestParam String name) {}'
      },
      {
        ruleId: 'JAVA-SEC-007',
        file: 'src/FileDownload.java',
        line: 45,
        severity: 'HIGH',
        snippet: '@GetMapping("/download") public void dl(@RequestParam String path) {}'
      }
    ];

    const manifest = synthesizer.exportAllPoCs(findings, tmpDir);
    assert.strictEqual(manifest.length, 2);

    assert.ok(fs.existsSync(path.join(tmpDir, 'http', '001_JAVA-SEC-001.sh')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'http', '001_JAVA-SEC-001.http')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'python', '001_JAVA-SEC-001_verify.py')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'junit', '001_JAVA-SEC-001Test.java')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'verification_manifest.json')));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
