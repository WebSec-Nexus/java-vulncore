import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SecurityManagerAuditor, SM_SECURITY_RULES } from '../src/securitymanager/security_manager_auditor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('SM-MIG-001 flags System.setSecurityManager and AccessController.doPrivileged', () => {
  const code = `
    import java.security.AccessController;
    import java.security.PrivilegedAction;

    public class LegacySecurityConfig {
      public void init() {
        System.setSecurityManager(new SecurityManager());
      }

      public String readPrivileged() {
        return AccessController.doPrivileged((PrivilegedAction<String>) () -> System.getProperty("user.home"));
      }
    }
  `;

  const auditor = new SecurityManagerAuditor();
  const findings = auditor.auditSource(code, 'LegacySecurityConfig.java');

  const sm001 = findings.filter(f => f.ruleId === 'SM-MIG-001');
  assert.ok(sm001.length >= 2, `Expected at least 2 SM-MIG-001 findings, got ${sm001.length}`);
  assert.equal(sm001[0].severity, 'MEDIUM');
  assert.equal(sm001[0].cwe, 'CWE-477');
});

test('SM-SEC-002 flags custom SecurityManager that overrides checkPermission without calling super', () => {
  const code = `
    import java.security.Permission;

    public class PermissiveSecurityManager extends SecurityManager {
      @Override
      public void checkPermission(Permission perm) {
        // No-op permissive implementation allows all operations
      }
    }
  `;

  const auditor = new SecurityManagerAuditor();
  const findings = auditor.auditSource(code, 'PermissiveSecurityManager.java');

  const sm002 = findings.filter(f => f.ruleId === 'SM-SEC-002');
  assert.ok(sm002.length >= 1, `Expected SM-SEC-002 finding, got ${sm002.length}`);
  assert.equal(sm002[0].severity, 'HIGH');
  assert.equal(sm002[0].cwe, 'CWE-269');
});

test('SM-SEC-002 approves custom SecurityManager that properly delegates to super.checkPermission', () => {
  const code = `
    import java.security.Permission;

    public class StrictSecurityManager extends SecurityManager {
      @Override
      public void checkPermission(Permission perm) {
        if (perm.getName().contains("forbidden")) {
          throw new SecurityException("Forbidden access");
        }
        super.checkPermission(perm);
      }
    }
  `;

  const auditor = new SecurityManagerAuditor();
  const findings = auditor.auditSource(code, 'StrictSecurityManager.java');

  const sm002 = findings.filter(f => f.ruleId === 'SM-SEC-002');
  assert.equal(sm002.length, 0, 'Must NOT flag custom SecurityManager when super.checkPermission is invoked');
});

test('generateMigrationRecipe synthesizes valid OpenRewrite recipe YAML', () => {
  const auditor = new SecurityManagerAuditor();
  const recipe = auditor.generateMigrationRecipe();

  assert(recipe.includes('specs.openrewrite.org/v1beta/recipe'));
  assert(recipe.includes('ModernizeSecurityManagerDeprecation'));
  assert(recipe.includes('UnwrapDoPrivileged'));
});

test('exportSmReport exports valid JSON and Markdown reports', () => {
  const findings = [
    {
      ruleId: SM_SECURITY_RULES.DEPRECATED_SM_USAGE.ruleId,
      cwe: SM_SECURITY_RULES.DEPRECATED_SM_USAGE.cwe,
      name: SM_SECURITY_RULES.DEPRECATED_SM_USAGE.name,
      severity: 'MEDIUM',
      filename: 'LegacyService.java',
      line: 18,
      remediation: 'Migrate to modern container-level sandboxing.'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_sm.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_sm.md');

  const auditor = new SecurityManagerAuditor();
  auditor.exportSmReport(findings, tmpJson, 'json');
  auditor.exportSmReport(findings, tmpMd, 'markdown');

  assert(fs.existsSync(tmpJson));
  assert(fs.existsSync(tmpMd));

  const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(jsonContent.totalFindings, 1);
  assert.equal(jsonContent.findings[0].ruleId, 'SM-MIG-001');

  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert(mdContent.includes('# Java Security Manager Deprecation & Migration Report'));
  assert(mdContent.includes('SM-MIG-001'));

  fs.unlinkSync(tmpJson);
  fs.unlinkSync(tmpMd);
});
