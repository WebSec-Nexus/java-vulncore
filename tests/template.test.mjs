import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { TemplateSecurityVerifier, TEMPLATE_SECURITY_RULES } from '../src/template/template_security_verifier.mjs';

test('TEMPLATE-SEC-001 flags Velocity.evaluate() with dynamic string input', () => {
  const verifier = new TemplateSecurityVerifier();
  const javaCode = `
    public class TemplateController {
      public void render(VelocityEngine engine, VelocityContext context, String userInput) {
        StringWriter writer = new StringWriter();
        String dynamicTemplate = "Hello " + userInput;
        engine.evaluate(context, writer, "LOG", dynamicTemplate);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'TemplateController.java');
  const f = findings.find(x => x.ruleId === 'TEMPLATE-SEC-001');
  assert.ok(f, 'Should flag dynamic template string evaluation in Velocity');
  assert.equal(f.severity, 'CRITICAL');
});

test('TEMPLATE-SEC-001 flags FreeMarker new Template() with dynamic reader', () => {
  const verifier = new TemplateSecurityVerifier();
  const javaCode = `
    public class FreeMarkerController {
      public void process(Configuration cfg, String userTemplate) {
        Template t = new Template("name", new StringReader(userTemplate), cfg);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'FreeMarkerController.java');
  const f = findings.find(x => x.ruleId === 'TEMPLATE-SEC-001');
  assert.ok(f, 'Should flag dynamic Template creation from user input');
  assert.equal(f.severity, 'CRITICAL');
});

test('TEMPLATE-SEC-002 flags TemplateClassResolver.UNRESTRICTED_RESOLVER in FreeMarker setup', () => {
  const verifier = new TemplateSecurityVerifier();
  const javaCode = `
    public class FreeMarkerConfig {
      public void configure(Configuration cfg) {
        cfg.setNewBuiltinClassResolver(TemplateClassResolver.UNRESTRICTED_RESOLVER);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'FreeMarkerConfig.java');
  const f = findings.find(x => x.ruleId === 'TEMPLATE-SEC-002');
  assert.ok(f, 'Should flag UNRESTRICTED_RESOLVER in FreeMarker');
  assert.equal(f.severity, 'HIGH');
});

test('TEMPLATE-SEC-002 flags new_builtin_class_resolver = unrestricted in freemarker.properties', () => {
  const verifier = new TemplateSecurityVerifier();
  const prop = `
    new_builtin_class_resolver = unrestricted
    api_builtin_enabled = true
  `;
  const tmpPath = path.join(process.cwd(), 'temp_freemarker.properties');
  fs.writeFileSync(tmpPath, prop, 'utf8');
  try {
    const findings = verifier.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'TEMPLATE-SEC-002');
    assert.ok(f, 'Should flag unrestricted resolver in properties');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('TEMPLATE-SEC-003 flags Velocity file.resource.loader.path = /', () => {
  const verifier = new TemplateSecurityVerifier();
  const prop = `
    file.resource.loader.path = /
  `;
  const tmpPath = path.join(process.cwd(), 'temp_velocity.properties');
  fs.writeFileSync(tmpPath, prop, 'utf8');
  try {
    const findings = verifier.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'TEMPLATE-SEC-003');
    assert.ok(f, 'Should flag filesystem root resource loader path');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('TEMPLATE-SEC-004 flags auto_escaping_policy disabled in configuration', () => {
  const verifier = new TemplateSecurityVerifier();
  const prop = `
    auto_escaping_policy = false
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_escape.properties');
  fs.writeFileSync(tmpPath, prop, 'utf8');
  try {
    const findings = verifier.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'TEMPLATE-SEC-004');
    assert.ok(f, 'Should flag disabled auto escaping policy');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('TemplateSecurityVerifier exports JSON and Markdown reports', () => {
  const verifier = new TemplateSecurityVerifier();
  const findings = [
    {
      ruleId: 'TEMPLATE-SEC-001',
      cwe: 'CWE-1336',
      name: 'Template Injection',
      severity: 'CRITICAL',
      filename: 'TemplateController.java',
      line: 6,
      message: 'SSTI detected'
    }
  ];
  const outJson = path.join(process.cwd(), 'temp_tmpl_report.json');
  const outMd = path.join(process.cwd(), 'temp_tmpl_report.md');
  try {
    verifier.exportTemplateReport(findings, outJson, 'json');
    assert.ok(fs.existsSync(outJson));
    const parsed = JSON.parse(fs.readFileSync(outJson, 'utf8'));
    assert.equal(parsed.summary.critical, 1);

    verifier.exportTemplateReport(findings, outMd, 'markdown');
    assert.ok(fs.existsSync(outMd));
    const md = fs.readFileSync(outMd, 'utf8');
    assert.ok(md.includes('TEMPLATE-SEC-001'));
  } finally {
    if (fs.existsSync(outJson)) fs.unlinkSync(outJson);
    if (fs.existsSync(outMd)) fs.unlinkSync(outMd);
  }
});
