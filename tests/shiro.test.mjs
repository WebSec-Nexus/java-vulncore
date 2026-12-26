import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ShiroSecurityVerifier, SHIRO_SECURITY_RULES } from '../src/shiro/shiro_security_verifier.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('SHIRO-SEC-001 flags known default RememberMe cipher key in Java source', () => {
  const code = `
    import org.apache.shiro.web.mgt.CookieRememberMeManager;
    import org.apache.shiro.codec.Base64;

    public class ShiroConfig {
      public CookieRememberMeManager rememberMeManager() {
        CookieRememberMeManager manager = new CookieRememberMeManager();
        manager.setCipherKey(Base64.decode("kPH+bIxk5D2deZiIxcaaaA=="));
        return manager;
      }
    }
  `;

  const verifier = new ShiroSecurityVerifier();
  const findings = verifier.auditSource(code, 'ShiroConfig.java');

  const s001 = findings.filter(f => f.ruleId === 'SHIRO-SEC-001');
  assert.ok(s001.length >= 1, `Expected SHIRO-SEC-001 finding, got ${s001.length}`);
  assert.equal(s001[0].severity, 'CRITICAL');
  assert.equal(s001[0].cwe, 'CWE-502');
});

test('SHIRO-SEC-001 flags cipherKey in shiro.ini', () => {
  const tmpIni = path.join(ROOT_DIR, 'temp_shiro.ini');
  fs.writeFileSync(tmpIni, '[main]\nsecurityManager.rememberMeManager.cipherKey = 2AvVhdsgUs0FSA3SDFAdag==\n', 'utf8');

  try {
    const verifier = new ShiroSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpIni);

    const s001 = findings.filter(f => f.ruleId === 'SHIRO-SEC-001');
    assert.ok(s001.length >= 1, `Expected SHIRO-SEC-001 finding, got ${s001.length}`);
    assert.equal(s001[0].severity, 'CRITICAL');
  } finally {
    if (fs.existsSync(tmpIni)) fs.unlinkSync(tmpIni);
  }
});

test('SHIRO-SEC-002 flags sessionFixation().none() in Spring Security configuration', () => {
  const code = `
    import org.springframework.security.config.annotation.web.builders.HttpSecurity;

    public class SecurityConfig {
      public void configure(HttpSecurity http) throws Exception {
        http.sessionManagement().sessionFixation().none();
      }
    }
  `;

  const verifier = new ShiroSecurityVerifier();
  const findings = verifier.auditSource(code, 'SecurityConfig.java');

  const s002 = findings.filter(f => f.ruleId === 'SHIRO-SEC-002');
  assert.ok(s002.length >= 1, `Expected SHIRO-SEC-002 finding, got ${s002.length}`);
  assert.equal(s002[0].severity, 'HIGH');
  assert.equal(s002[0].cwe, 'CWE-384');
});

test('SHIRO-SEC-003 flags single-wildcard administrative path in shiro.ini', () => {
  const tmpIni = path.join(ROOT_DIR, 'temp_shiro_path.ini');
  fs.writeFileSync(tmpIni, '[urls]\n/admin/* = authc\n/public/** = anon\n', 'utf8');

  try {
    const verifier = new ShiroSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpIni);

    const s003 = findings.filter(f => f.ruleId === 'SHIRO-SEC-003');
    assert.ok(s003.length >= 1, `Expected SHIRO-SEC-003 finding, got ${s003.length}`);
    assert.equal(s003[0].severity, 'HIGH');
    assert.equal(s003[0].cwe, 'CWE-287');
  } finally {
    if (fs.existsSync(tmpIni)) fs.unlinkSync(tmpIni);
  }
});

test('SHIRO-SEC-003 approves double-wildcard administrative path in shiro.ini', () => {
  const tmpIni = path.join(ROOT_DIR, 'temp_shiro_safe_path.ini');
  fs.writeFileSync(tmpIni, '[urls]\n/admin/** = authc\n/public/** = anon\n', 'utf8');

  try {
    const verifier = new ShiroSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpIni);

    const s003 = findings.filter(f => f.ruleId === 'SHIRO-SEC-003');
    assert.equal(s003.length, 0, 'Must NOT flag double-wildcard pattern');
  } finally {
    if (fs.existsSync(tmpIni)) fs.unlinkSync(tmpIni);
  }
});

test('SHIRO-SEC-004 flags cookie.httpOnly = false in shiro.ini', () => {
  const tmpIni = path.join(ROOT_DIR, 'temp_shiro_cookie.ini');
  fs.writeFileSync(tmpIni, '[main]\nsecurityManager.rememberMeManager.cookie.httpOnly = false\n', 'utf8');

  try {
    const verifier = new ShiroSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpIni);

    const s004 = findings.filter(f => f.ruleId === 'SHIRO-SEC-004');
    assert.ok(s004.length >= 1, `Expected SHIRO-SEC-004 finding, got ${s004.length}`);
    assert.equal(s004[0].severity, 'MEDIUM');
    assert.equal(s004[0].cwe, 'CWE-614');
  } finally {
    if (fs.existsSync(tmpIni)) fs.unlinkSync(tmpIni);
  }
});

test('SHIRO-SEC-004 flags setHttpOnly(false) on SimpleCookie in code', () => {
  const code = `
    import org.apache.shiro.web.servlet.SimpleCookie;

    public class CookieFactory {
      public SimpleCookie buildCookie() {
        SimpleCookie cookie = new SimpleCookie("rememberMe");
        cookie.setHttpOnly(false);
        return cookie;
      }
    }
  `;

  const verifier = new ShiroSecurityVerifier();
  const findings = verifier.auditSource(code, 'CookieFactory.java');

  const s004 = findings.filter(f => f.ruleId === 'SHIRO-SEC-004');
  assert.ok(s004.length >= 1, `Expected SHIRO-SEC-004 finding, got ${s004.length}`);
  assert.equal(s004[0].severity, 'MEDIUM');
});

test('ShiroSecurityVerifier exports structured reports to disk (.json and .md)', () => {
  const verifier = new ShiroSecurityVerifier();
  const mockFindings = [
    {
      ruleId: 'SHIRO-SEC-001',
      cwe: 'CWE-502',
      name: 'Apache Shiro Hardcoded / Default AES RememberMe Cipher Key Deserialization',
      severity: 'CRITICAL',
      filename: 'ShiroConfig.java',
      line: 8,
      col: 9,
      snippet: 'manager.setCipherKey(Base64.decode("kPH+bIxk5D2deZiIxcaaaA=="))',
      message: 'Hardcoded or known default AES cipher key assigned to CookieRememberMeManager.',
      remediation: 'Generate dynamic cipher keys.'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'temp_shiro_report.json');
  const tmpMd = path.join(ROOT_DIR, 'temp_shiro_report.md');

  try {
    verifier.exportShiroReport(mockFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const data = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(data.subsystem, 'shiro-security-verifier');
    assert.equal(data.summary.totalFindings, 1);

    verifier.exportShiroReport(mockFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const md = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(md.includes('SHIRO-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
