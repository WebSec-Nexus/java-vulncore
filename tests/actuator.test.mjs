import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ActuatorSecurityAuditor, ACTUATOR_SECURITY_RULES } from '../src/actuator/actuator_security_auditor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('ACTUATOR-SEC-001 flags wildcard * or heapdump in management.endpoints.web.exposure.include', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_test_actuator_vuln.properties');
  fs.writeFileSync(tmpConfig, 'management.endpoints.web.exposure.include=*\nserver.port=8080\n', 'utf8');

  try {
    const auditor = new ActuatorSecurityAuditor();
    const findings = auditor.auditConfigFile(tmpConfig);

    const act001 = findings.filter(f => f.ruleId === 'ACTUATOR-SEC-001');
    assert.ok(act001.length >= 1, `Expected ACTUATOR-SEC-001, got ${act001.length}`);
    assert.equal(act001[0].severity, 'CRITICAL');
    assert.equal(act001[0].cwe, 'CWE-200');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('ACTUATOR-SEC-001 approves safe enumerated actuator exposure list', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_test_actuator_safe.properties');
  fs.writeFileSync(tmpConfig, 'management.endpoints.web.exposure.include=health,info,metrics\nmanagement.server.port=9090\n', 'utf8');

  try {
    const auditor = new ActuatorSecurityAuditor();
    const findings = auditor.auditConfigFile(tmpConfig);

    const act001 = findings.filter(f => f.ruleId === 'ACTUATOR-SEC-001');
    assert.equal(act001.length, 0, 'Must NOT flag when safe endpoints are enumerated');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('ACTUATOR-SEC-002 flags permitAll() on /actuator/** endpoints in Spring Security', () => {
  const code = `
    import org.springframework.context.annotation.Bean;
    import org.springframework.security.config.annotation.web.builders.HttpSecurity;
    import org.springframework.security.web.SecurityFilterChain;

    public class ActuatorSecurityConfig {
      @Bean
      public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
          .requestMatchers("/actuator/**").permitAll()
          .anyRequest().authenticated()
        );
        return http.build();
      }
    }
  `;

  const auditor = new ActuatorSecurityAuditor();
  const findings = auditor.auditSource(code, 'ActuatorSecurityConfig.java');

  const act002 = findings.filter(f => f.ruleId === 'ACTUATOR-SEC-002');
  assert.ok(act002.length >= 1, `Expected ACTUATOR-SEC-002 finding, got ${act002.length}`);
  assert.equal(act002[0].severity, 'HIGH');
  assert.equal(act002[0].cwe, 'CWE-306');
});

test('ACTUATOR-SEC-002 approves /actuator/** when restricted to authenticated or ADMIN role', () => {
  const code = `
    import org.springframework.context.annotation.Bean;
    import org.springframework.security.config.annotation.web.builders.HttpSecurity;
    import org.springframework.security.web.SecurityFilterChain;

    public class SafeActuatorSecurityConfig {
      @Bean
      public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
          .requestMatchers("/actuator/**").hasRole("ADMIN")
          .anyRequest().authenticated()
        );
        return http.build();
      }
    }
  `;

  const auditor = new ActuatorSecurityAuditor();
  const findings = auditor.auditSource(code, 'SafeActuatorSecurityConfig.java');

  const act002 = findings.filter(f => f.ruleId === 'ACTUATOR-SEC-002');
  assert.equal(act002.length, 0, 'Must NOT flag when actuator is restricted to ADMIN role');
});

test('ACTUATOR-SEC-003 flags show-values=ALWAYS in env endpoint configuration', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_test_actuator_env.properties');
  fs.writeFileSync(tmpConfig, 'management.endpoint.env.show-values=ALWAYS\n', 'utf8');

  try {
    const auditor = new ActuatorSecurityAuditor();
    const findings = auditor.auditConfigFile(tmpConfig);

    const act003 = findings.filter(f => f.ruleId === 'ACTUATOR-SEC-003');
    assert.ok(act003.length >= 1, `Expected ACTUATOR-SEC-003 finding, got ${act003.length}`);
    assert.equal(act003[0].severity, 'HIGH');
    assert.equal(act003[0].cwe, 'CWE-200');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('ACTUATOR-SEC-004 flags dynamic user ID or client IP in Micrometer tags', () => {
  const code = `
    import io.micrometer.core.instrument.MeterRegistry;
    import io.micrometer.core.instrument.Tag;
    import io.micrometer.core.instrument.Counter;

    public class MetricsService {
      public void recordUserLogin(MeterRegistry registry, String userId, String clientIp) {
        Counter.builder("login.attempts")
          .tags("userId", userId)
          .tag("ip", clientIp)
          .register(registry)
          .increment();
      }
    }
  `;

  const auditor = new ActuatorSecurityAuditor();
  const findings = auditor.auditSource(code, 'MetricsService.java');

  const act004 = findings.filter(f => f.ruleId === 'ACTUATOR-SEC-004');
  assert.ok(act004.length >= 1, `Expected ACTUATOR-SEC-004 finding, got ${act004.length}`);
  assert.equal(act004[0].severity, 'MEDIUM');
  assert.equal(act004[0].cwe, 'CWE-400');
});

test('ACTUATOR-SEC-004 approves bounded or sanitized metrics tags', () => {
  const code = `
    import io.micrometer.core.instrument.MeterRegistry;
    import io.micrometer.core.instrument.Tag;
    import io.micrometer.core.instrument.Counter;

    public class SafeMetricsService {
      public void recordUserLogin(MeterRegistry registry, String userRole) {
        // Tagging by bounded category / role instead of raw userId
        Counter.builder("login.attempts")
          .tag("role", userRole)
          .register(registry)
          .increment();
      }
    }
  `;

  const auditor = new ActuatorSecurityAuditor();
  const findings = auditor.auditSource(code, 'SafeMetricsService.java');

  const act004 = findings.filter(f => f.ruleId === 'ACTUATOR-SEC-004');
  assert.equal(act004.length, 0, 'Must NOT flag when bounded role is used');
});

test('ActuatorSecurityAuditor exports JSON and Markdown reports', () => {
  const auditor = new ActuatorSecurityAuditor();
  const sampleFindings = [
    {
      ruleId: 'ACTUATOR-SEC-001',
      cwe: 'CWE-200',
      name: 'Unrestricted Spring Boot Actuator Heap Dump Endpoint Exposure',
      severity: 'CRITICAL',
      filename: 'application.yml',
      line: 5,
      col: 1,
      snippet: 'management.endpoints.web.exposure.include: "*"',
      message: 'Exposed heap dump over HTTP.',
      remediation: 'Exclude heapdump endpoint.'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'temp_actuator_report.json');
  const tmpMd = path.join(ROOT_DIR, 'temp_actuator_report.md');

  try {
    auditor.exportActuatorReport(sampleFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(jsonContent.totalFindings, 1);

    auditor.exportActuatorReport(sampleFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('ACTUATOR-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
