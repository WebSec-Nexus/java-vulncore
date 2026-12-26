import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { OidcSecurityVerifier, OIDC_SECURITY_RULES } from '../src/oidc/oidc_security_verifier.mjs';

test('OIDC-SEC-001 flags disabled expiration validation in JWT validator', () => {
  const verifier = new OidcSecurityVerifier();
  const javaCode = `
    public class CustomTokenValidator {
      public void configure(JwtValidatorConfiguration config) {
        config.setValidateExpiration(false);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'CustomTokenValidator.java');
  const f = findings.find(x => x.ruleId === 'OIDC-SEC-001');
  assert.ok(f, 'Should flag setValidateExpiration(false)');
  assert.equal(f.severity, 'HIGH');
});

test('OIDC-SEC-001 flags excessive clock skew in token validator code', () => {
  const verifier = new OidcSecurityVerifier();
  const javaCode = `
    public class SkewSetup {
      public void setup(JwtValidatorConfiguration config) {
        config.setClockSkewSeconds(600);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SkewSetup.java');
  const f = findings.find(x => x.ruleId === 'OIDC-SEC-001');
  assert.ok(f, 'Should flag excessive clock skew tolerance');
});

test('OIDC-SEC-002 flags JWSAlgorithm.NONE in token signature configuration', () => {
  const verifier = new OidcSecurityVerifier();
  const javaCode = `
    public class JwtParserConfig {
      public void configure(SignatureConfiguration config) {
        config.accept(JWSAlgorithm.NONE);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'JwtParserConfig.java');
  const f = findings.find(x => x.ruleId === 'OIDC-SEC-002');
  assert.ok(f, 'Should flag JWSAlgorithm.NONE');
  assert.equal(f.severity, 'CRITICAL');
});

test('OIDC-SEC-002 flags signatures.none.enabled=true in application.yml', () => {
  const verifier = new OidcSecurityVerifier();
  const yaml = `
    micronaut:
      security:
        token:
          jwt:
            signatures:
              none:
                enabled: true
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_oidc_none.yml');
  fs.writeFileSync(tmpPath, yaml, 'utf8');
  try {
    const findings = verifier.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'OIDC-SEC-002');
    assert.ok(f, 'Should flag none.enabled=true in config');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('OIDC-SEC-003 flags disabled refresh token revocation in code', () => {
  const verifier = new OidcSecurityVerifier();
  const javaCode = `
    public class RefreshService {
      public void setup(RefreshTokenHandler handler) {
        handler.setRevokeRefreshTokenOnUse(false);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'RefreshService.java');
  const f = findings.find(x => x.ruleId === 'OIDC-SEC-003');
  assert.ok(f, 'Should flag setRevokeRefreshTokenOnUse(false)');
});

test('OIDC-SEC-003 flags duplicate-revocation=false in application.properties', () => {
  const verifier = new OidcSecurityVerifier();
  const props = `
    micronaut.security.token.jwt.refresh.duplicate-revocation=false
  `;
  const tmpPath = path.join(process.cwd(), 'temp_test_oidc_refresh.properties');
  fs.writeFileSync(tmpPath, props, 'utf8');
  try {
    const findings = verifier.auditConfigFile(tmpPath);
    const f = findings.find(x => x.ruleId === 'OIDC-SEC-003');
    assert.ok(f, 'Should flag duplicate-revocation=false');
  } finally {
    if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
  }
});

test('OIDC-SEC-004 flags @CrossOrigin with wildcard origins on OAuth callback endpoint', () => {
  const verifier = new OidcSecurityVerifier();
  const javaCode = `
    @Controller("/oauth")
    public class OAuthCallbackController {
      @CrossOrigin(origins = "*")
      @Get("/callback")
      public HttpResponse<?> handleCallback(@QueryValue("code") String code) {
        return HttpResponse.ok();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'OAuthCallbackController.java');
  const f = findings.find(x => x.ruleId === 'OIDC-SEC-004');
  assert.ok(f, 'Should flag wildcard CORS on OAuth callback endpoint');
  assert.equal(f.severity, 'HIGH');
});

test('OIDC-SEC-004 approves restricted CORS origins on OAuth callback', () => {
  const verifier = new OidcSecurityVerifier();
  const javaCode = `
    @Controller("/oauth")
    public class SafeOAuthController {
      @CrossOrigin(origins = "https://app.company.internal")
      @Get("/callback")
      public HttpResponse<?> handleCallback() {
        return HttpResponse.ok();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SafeOAuthController.java');
  const f = findings.filter(x => x.ruleId === 'OIDC-SEC-004');
  assert.equal(f.length, 0, 'Restricted trusted origins should not be flagged');
});

test('OidcSecurityVerifier exports JSON and Markdown reports accurately', () => {
  const verifier = new OidcSecurityVerifier();
  const sampleFindings = [
    {
      ruleId: 'OIDC-SEC-002',
      cwe: 'CWE-347',
      name: 'Insecure JWS none Algorithm',
      severity: 'CRITICAL',
      filename: 'SecurityConfig.java',
      line: 18,
      col: 1,
      snippet: 'accept(JWSAlgorithm.NONE);',
      message: 'Unsigned tokens permitted.',
      remediation: 'Disallow none algorithm.'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'temp_oidc_report.json');
  const tmpMd = path.join(process.cwd(), 'temp_oidc_report.md');

  try {
    verifier.exportOidcReport(sampleFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsed.subsystem, 'oidc-security-verifier');
    assert.equal(parsed.summary.critical, 1);

    verifier.exportOidcReport(sampleFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('Micronaut Security & Keycloak OIDC Security Audit Report'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
