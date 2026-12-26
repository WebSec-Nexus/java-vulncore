import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { JavaParser } from '../src/core/java_ast_parser.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const VULN_DIR = path.join(__dirname, 'fixtures', 'vulnerable');
const SAFE_DIR = path.join(__dirname, 'fixtures', 'safe');

test('RuleManager detects all 12 vulnerable fixtures', () => {
  const manager = new RuleManager();
  const vulnFiles = [
    { file: '01_Log4jJndi.java', rule: 'JAVA-SEC-001' },
    { file: '02_Deserialization.java', rule: 'JAVA-SEC-002' },
    { file: '03_CommandInjection.java', rule: 'JAVA-SEC-003' },
    { file: '04_SqlInjection.java', rule: 'JAVA-SEC-004' },
    { file: '05_SpelInjection.java', rule: 'JAVA-SEC-005' },
    { file: '06_Ssrf.java', rule: 'JAVA-SEC-006' },
    { file: '07_PathTraversalZipSlip.java', rule: 'JAVA-SEC-007' },
    { file: '08_XxeInjection.java', rule: 'JAVA-SEC-008' },
    { file: '09_HardcodedSecrets.java', rule: 'JAVA-SEC-009' },
    { file: '10_WeakCrypto.java', rule: 'JAVA-SEC-010' },
    { file: '11_CorsMisconfig.java', rule: 'JAVA-SEC-011' },
    { file: '12_OpenRedirect.java', rule: 'JAVA-SEC-012' }
  ];

  for (const item of vulnFiles) {
    const code = fs.readFileSync(path.join(VULN_DIR, item.file), 'utf8');
    const ast = JavaParser.parse(code, item.file);
    const findings = manager.runAll(ast);

    const match = findings.filter(f => f.ruleId === item.rule);
    assert(
      match.length > 0,
      `Expected rule ${item.rule} to detect vulnerability in ${item.file}, but found 0 findings.`
    );
  }
});

test('RuleManager produces 0 false positives on all 12 safe fixtures', () => {
  const manager = new RuleManager();
  const safeFiles = fs.readdirSync(SAFE_DIR).filter(f => f.endsWith('.java'));
  assert.equal(safeFiles.length, 12, 'Must have 12 safe counterpart fixtures');

  for (const sf of safeFiles) {
    const code = fs.readFileSync(path.join(SAFE_DIR, sf), 'utf8');
    const ast = JavaParser.parse(code, sf);
    const findings = manager.runAll(ast);

    assert.equal(
      findings.length,
      0,
      `False positive detected in ${sf}: ${JSON.stringify(findings, null, 2)}`
    );
  }
});

test('PathTraversalRule flags unvalidated file even when another file is canonical-validated in same method', () => {
  const manager = new RuleManager();
  const code = `
    public class MixedPathController {
        public void processFiles(@RequestParam("safeName") String safeName, @RequestParam("vulnName") String vulnName) throws IOException {
            File base = new File("/safe/dir");
            File safeFile = new File(base, safeName);
            if (safeFile.getCanonicalPath().startsWith(base.getCanonicalPath())) {
                FileInputStream fis1 = new FileInputStream(safeFile);
            }

            File vulnFile = new File("/var/data/" + vulnName);
            FileInputStream fis2 = new FileInputStream(vulnFile);
        }
    }
  `;

  const ast = JavaParser.parse(code, 'MixedPathController.java');
  const findings = manager.runAll(ast);
  const pathFindings = findings.filter(f => f.ruleId === 'JAVA-SEC-007');

  assert(pathFindings.length > 0, 'Must detect unvalidated vulnFile operation');
  assert(pathFindings.some(f => f.line >= 9), 'Finding must be on the unvalidated vulnFile lines');
});
