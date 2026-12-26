// Role: Unit tests for Enterprise OIDC / OAuth 2.1 MTLS & DPoP Token Binding Auditor
// Flow: Test OAUTH-SEC-001 to OAUTH-SEC-004 detection on Java, Kotlin, YAML, and report generation
// Boundary: Pure ESM, node:test and node:assert/strict

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DpopMtlsAuditor, OAUTH_SECURITY_RULES } from '../src/oauth/dpop_mtls_auditor.mjs';

test('1. OAUTH-SEC-001 flags resource server accepting Bearer token without DPoP / cnf token binding', () => {
  const javaCode = `
    package com.example.oauth;

    import org.springframework.context.annotation.Bean;
    import org.springframework.context.annotation.Configuration;
    import org.springframework.security.config.annotation.web.builders.HttpSecurity;
    import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
    import org.springframework.security.web.SecurityFilterChain;

    @Configuration
    @EnableWebSecurity
    public class InsecureResourceServerConfig {

        @Bean
        public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
            http
                .authorizeHttpRequests(authorize -> authorize
                    .anyRequest().authenticated()
                )
                .oauth2ResourceServer(oauth2 -> oauth2.jwt());
            return http.build();
        }
    }
  `;

  const auditor = new DpopMtlsAuditor();
  const findings = auditor.auditSource(javaCode, 'InsecureResourceServerConfig.java');

  const f001 = findings.find(f => f.ruleId === 'OAUTH-SEC-001');
  assert.ok(f001, 'Expected OAUTH-SEC-001 finding for resource server without token binding');
  assert.equal(f001.severity, 'CRITICAL');
  assert.equal(f001.cwe, 'CWE-287');
  assert.match(f001.message, /without DPoP/i);
});

test('2. OAUTH-SEC-001 approves properly configured DPoP / mTLS token binding resource server', () => {
  const secureDpopJava = `
    package com.example.oauth;

    import org.springframework.context.annotation.Bean;
    import org.springframework.context.annotation.Configuration;
    import org.springframework.security.config.Customizer;
    import org.springframework.security.config.annotation.web.builders.HttpSecurity;
    import org.springframework.security.web.SecurityFilterChain;

    @Configuration
    public class SecureDpopResourceServerConfig {

        @Bean
        public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
            http
                .authorizeHttpRequests(authorize -> authorize
                    .anyRequest().authenticated()
                )
                .oauth2ResourceServer(oauth2 -> oauth2
                    .jwt(Customizer.withDefaults())
                    .dpop(Customizer.withDefaults())
                );
            return http.build();
        }
    }
  `;

  const secureMtlsJava = `
    package com.example.oauth;

    import org.springframework.context.annotation.Bean;
    import org.springframework.context.annotation.Configuration;
    import org.springframework.security.config.Customizer;
    import org.springframework.security.config.annotation.web.builders.HttpSecurity;
    import org.springframework.security.web.SecurityFilterChain;

    @Configuration
    public class SecureMtlsResourceServerConfig {

        @Bean
        public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
            http
                .authorizeHttpRequests(authorize -> authorize
                    .anyRequest().authenticated()
                )
                .oauth2ResourceServer(oauth2 -> oauth2.jwt())
                .x509(Customizer.withDefaults());
            return http.build();
        }
    }
  `;

  const auditor = new DpopMtlsAuditor();

  const dpopFindings = auditor.auditSource(secureDpopJava, 'SecureDpopResourceServerConfig.java');
  assert.equal(
    dpopFindings.filter(f => f.ruleId === 'OAUTH-SEC-001').length,
    0,
    'Expected no OAUTH-SEC-001 for resource server with DPoP'
  );

  const mtlsFindings = auditor.auditSource(secureMtlsJava, 'SecureMtlsResourceServerConfig.java');
  assert.equal(
    mtlsFindings.filter(f => f.ruleId === 'OAUTH-SEC-001').length,
    0,
    'Expected no OAUTH-SEC-001 for resource server with mTLS x509'
  );
});

test('3. OAUTH-SEC-002 flags DPoP proof verifier lacking JTI replay cache or having excessive clock skew', () => {
  const javaCode = `
    package com.example.oauth;

    import com.nimbusds.oauth2.sdk.dpop.verifiers.DefaultDPoPProofVerifier;
    import com.nimbusds.jose.util.Base64URL;

    public class InsecureDPoPService {

        public void configure() {
            // Clock skew 600s (> 300s) and null replay cache
            DefaultDPoPProofVerifier verifier = new DefaultDPoPProofVerifier(
                600,
                null
            );
            verifier.setMaxClockSkewSeconds(600);
            verifier.setReplayCache(null);
        }

        public void verifyProof(DefaultDPoPProofVerifier verifier, String proof) {
            // verify with null HTTP method and null URI
            verifier.verify(proof, null, null);
            // replayCache.put(proof.getJti());
        }
    }
  `;

  const auditor = new DpopMtlsAuditor();
  const findings = auditor.auditSource(javaCode, 'InsecureDPoPService.java');

  const f002List = findings.filter(f => f.ruleId === 'OAUTH-SEC-002');
  assert.ok(f002List.length >= 2, 'Expected multiple OAUTH-SEC-002 findings for clock skew, null replay cache, null htm/htu');

  const clockSkewFinding = f002List.find(f => f.message.includes('clock skew'));
  assert.ok(clockSkewFinding, 'Expected clock skew finding');
  assert.equal(clockSkewFinding.severity, 'HIGH');
  assert.equal(clockSkewFinding.cwe, 'CWE-294');

  const replayCacheFinding = f002List.find(f => f.message.includes('replay cache') || f.message.includes('null'));
  assert.ok(replayCacheFinding, 'Expected replay cache finding');
});

test('4. OAUTH-SEC-003 flags plain PKCE code challenge method or missing PKCE in client config', () => {
  const javaCode = `
    package com.example.oauth;

    import org.springframework.security.oauth2.client.registration.ClientRegistration;
    import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

    public class ClientConfig {

        public void configure(OAuth2AuthorizationRequest.Builder builder) {
            builder.codeChallengeMethod("plain");
            builder.requireProofKeyForCodeExchange(false);
        }
    }
  `;

  const yamlConfig = `
spring:
  security:
    oauth2:
      client:
        registration:
          spa-client:
            client-id: spa-portal
            authorization-grant-type: authorization_code
            code-challenge-method: plain
            require-proof-key-for-code-exchange: false
  `;

  const auditor = new DpopMtlsAuditor();

  const javaFindings = auditor.auditSource(javaCode, 'ClientConfig.java');
  const java003 = javaFindings.find(f => f.ruleId === 'OAUTH-SEC-003');
  assert.ok(java003, 'Expected OAUTH-SEC-003 in Java source');
  assert.equal(java003.severity, 'HIGH');
  assert.equal(java003.cwe, 'CWE-384');

  const configFindings = auditor.auditConfig(yamlConfig, 'application.yml');
  const config003 = configFindings.filter(f => f.ruleId === 'OAUTH-SEC-003');
  assert.ok(config003.length >= 1, 'Expected OAUTH-SEC-003 in application.yml');
});

test('5. OAUTH-SEC-004 flags insecure client_secret_basic configuration in application.yml', () => {
  const yamlConfig = `
spring:
  security:
    oauth2:
      client:
        registration:
          order-service:
            client-id: order-service
            client-secret: my-static-super-secret-12345
            client-authentication-method: client_secret_basic
            authorization-grant-type: client_credentials
            scope: orders.read,orders.write
        provider:
          order-provider:
            token-uri: http://auth-server.corp.internal:9000/oauth2/token
  `;

  const auditor = new DpopMtlsAuditor();
  const findings = auditor.auditConfig(yamlConfig, 'application.yml');

  const f004List = findings.filter(f => f.ruleId === 'OAUTH-SEC-004');
  assert.ok(f004List.length >= 1, 'Expected OAUTH-SEC-004 findings for client_secret_basic and unencrypted HTTP URL');

  const basicFinding = f004List.find(f => f.message.includes('client_secret_basic'));
  assert.ok(basicFinding, 'Expected finding for client_secret_basic under client_credentials');
  assert.equal(basicFinding.severity, 'MEDIUM');
  assert.equal(basicFinding.cwe, 'CWE-522');

  const httpFinding = f004List.find(f => f.message.includes('http://'));
  assert.ok(httpFinding, 'Expected finding for unencrypted HTTP token-uri');
});

test('6. Kotlin OAuth2 configuration auditing', () => {
  const insecureKotlin = `
    package com.example.oauth

    import org.springframework.context.annotation.Bean
    import org.springframework.context.annotation.Configuration
    import org.springframework.security.config.annotation.web.builders.HttpSecurity
    import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
    import org.springframework.security.web.SecurityFilterChain

    @Configuration
    @EnableWebSecurity
    class SecurityConfig {
        @Bean
        fun filterChain(http: HttpSecurity): SecurityFilterChain {
            http {
                authorizeRequests {
                    authorize(anyRequest, authenticated)
                }
                oauth2ResourceServer {
                    jwt { }
                }
            }
            return http.build()
        }
    }
  `;

  const secureKotlin = `
    package com.example.oauth

    import org.springframework.context.annotation.Bean
    import org.springframework.context.annotation.Configuration
    import org.springframework.security.config.annotation.web.builders.HttpSecurity
    import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
    import org.springframework.security.web.SecurityFilterChain

    @Configuration
    @EnableWebSecurity
    class SecureSecurityConfig {
        @Bean
        fun filterChain(http: HttpSecurity): SecurityFilterChain {
            http {
                oauth2ResourceServer {
                    jwt { }
                    dpop { }
                }
            }
            return http.build()
        }
    }
  `;

  const auditor = new DpopMtlsAuditor();

  const insecureFindings = auditor.auditSource(insecureKotlin, 'SecurityConfig.kt');
  const f001 = insecureFindings.find(f => f.ruleId === 'OAUTH-SEC-001');
  assert.ok(f001, 'Expected OAUTH-SEC-001 finding for Kotlin resource server without DPoP');

  const secureFindings = auditor.auditSource(secureKotlin, 'SecureSecurityConfig.kt');
  assert.equal(
    secureFindings.filter(f => f.ruleId === 'OAUTH-SEC-001').length,
    0,
    'Expected no OAUTH-SEC-001 finding for Kotlin resource server with dpop { }'
  );
});

test('7. exportOAuthReport exports valid JSON and Markdown reports', () => {
  const auditor = new DpopMtlsAuditor();
  const sampleFindings = [
    {
      ruleId: 'OAUTH-SEC-001',
      cwe: 'CWE-287',
      name: 'Missing Token Binding Validation & Bearer Acceptance on DPoP/MTLS Endpoints',
      severity: 'CRITICAL',
      filename: 'SecurityConfig.java',
      line: 18,
      col: 1,
      snippet: '.oauth2ResourceServer(oauth2 -> oauth2.jwt())',
      message: 'Resource server accepts Bearer token without DPoP or mTLS binding.',
      remediation: 'Configure DPoP (.dpop()) or mTLS (.x509()).'
    },
    {
      ruleId: 'OAUTH-SEC-004',
      cwe: 'CWE-522',
      name: 'Insecure Client Credentials Flow & Unencrypted Secret Transmission',
      severity: 'MEDIUM',
      filename: 'application.yml',
      line: 8,
      col: 1,
      snippet: 'client-authentication-method: client_secret_basic',
      message: 'Client credentials flow uses static client_secret_basic without mTLS.',
      remediation: 'Use tls_client_auth or private_key_jwt.'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'fixtures', 'oauth_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'fixtures', 'oauth_report.md');

  try {
    auditor.exportOAuthReport(sampleFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson), 'JSON report file should exist');
    const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(jsonContent.totalFindings, 2);
    assert.equal(jsonContent.subsystem, 'oauth-dpop-mtls-auditor');
    assert.equal(jsonContent.findings.length, 2);

    auditor.exportOAuthReport(sampleFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd), 'Markdown report file should exist');
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('# Enterprise OIDC / OAuth 2.1 DPoP & MTLS Token Binding Security Report'));
    assert.ok(mdContent.includes('OAUTH-SEC-001'));
    assert.ok(mdContent.includes('OAUTH-SEC-004'));
    assert.ok(mdContent.includes('Total Findings:** 2'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});

test('8. auditFile on disk supports both Java source and YAML configuration files', () => {
  const auditor = new DpopMtlsAuditor();
  const tmpJava = path.join(process.cwd(), 'tests', 'fixtures', 'TempOAuth.java');
  const tmpYaml = path.join(process.cwd(), 'tests', 'fixtures', 'temp_app.yml');

  const javaSrc = `
    public class TempOAuth {
        public void setup() {
            builder.codeChallengeMethod("plain");
        }
    }
  `;

  const yamlSrc = `
spring:
  security:
    oauth2:
      client:
        registration:
          temp:
            authorization-grant-type: client_credentials
            client-authentication-method: client_secret_basic
  `;

  try {
    fs.writeFileSync(tmpJava, javaSrc, 'utf8');
    fs.writeFileSync(tmpYaml, yamlSrc, 'utf8');

    const javaFindings = auditor.auditFile(tmpJava);
    assert.ok(javaFindings.some(f => f.ruleId === 'OAUTH-SEC-003'), 'Expected OAUTH-SEC-003 via auditFile');

    const yamlFindings = auditor.auditFile(tmpYaml);
    assert.ok(yamlFindings.some(f => f.ruleId === 'OAUTH-SEC-004'), 'Expected OAUTH-SEC-004 via auditFile');
  } finally {
    if (fs.existsSync(tmpJava)) fs.unlinkSync(tmpJava);
    if (fs.existsSync(tmpYaml)) fs.unlinkSync(tmpYaml);
  }
});
