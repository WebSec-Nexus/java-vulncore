import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  ApmSecurityAuditor,
  APM_SECURITY_RULES,
  auditApm,
  exportApmReport
} from '../src/apm/apm_security_auditor.mjs';

// ==========================================
// 1. APM-SEC-001 (CWE-94, CRITICAL) - Bytecode Injection
// ==========================================

test('APM-SEC-001 flags appendToBootstrapClassLoaderSearch without verification in Java', () => {
  const auditor = new ApmSecurityAuditor();
  const javaCode = `
    import java.lang.instrument.Instrumentation;
    import java.util.jar.JarFile;

    public class DynamicAgentInjector {
      public static void premain(String args, Instrumentation inst) throws Exception {
        JarFile jar = new JarFile("/tmp/untrusted-patch.jar");
        inst.appendToBootstrapClassLoaderSearch(jar);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DynamicAgentInjector.java');
  const f = findings.find(x => x.ruleId === 'APM-SEC-001');
  assert.ok(f, 'Should detect unvalidated appendToBootstrapClassLoaderSearch');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.cwe, 'CWE-94');
});

test('APM-SEC-001 flags redefineClasses without verification', () => {
  const auditor = new ApmSecurityAuditor();
  const javaCode = `
    import java.lang.instrument.Instrumentation;
    import java.lang.instrument.ClassDefinition;

    public class HotSwapper {
      public void swap(Instrumentation inst, ClassDefinition[] defs) throws Exception {
        inst.redefineClasses(defs);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'HotSwapper.java');
  const f = findings.find(x => x.ruleId === 'APM-SEC-001');
  assert.ok(f, 'Should detect redefineClasses without verification');
  assert.equal(f.severity, 'CRITICAL');
});

test('APM-SEC-001 approves appendToBootstrapClassLoaderSearch when signature verification is present', () => {
  const auditor = new ApmSecurityAuditor();
  const javaCode = `
    import java.lang.instrument.Instrumentation;
    import java.util.jar.JarFile;

    public class SafeAgentInjector {
      public static void premain(String args, Instrumentation inst) throws Exception {
        JarFile jar = new JarFile("/opt/trusted/verified-agent.jar");
        if (JarVerifier.checkSignature(jar) && allowlist.contains(jar.getName())) {
          inst.appendToBootstrapClassLoaderSearch(jar);
        }
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeAgentInjector.java');
  const f = findings.find(x => x.ruleId === 'APM-SEC-001');
  assert.equal(f, undefined, 'Should not flag verified bytecode');
});

test('APM-SEC-001 flags ByteBuddy bootstrap injection in Kotlin', () => {
  const auditor = new ApmSecurityAuditor();
  const ktCode = `
    import net.bytebuddy.agent.builder.AgentBuilder
    import java.lang.instrument.Instrumentation

    class KotlinAgent {
      fun install(inst: Instrumentation) {
        AgentBuilder.Default()
          .appendToBootstrapClassLoaderSearch(inst, null)
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'KotlinAgent.kt');
  const f = findings.find(x => x.ruleId === 'APM-SEC-001');
  assert.ok(f, 'Should detect Kotlin ByteBuddy bootstrap classloader injection');
  assert.equal(f.severity, 'CRITICAL');
});

// ==========================================
// 2. APM-SEC-002 (CWE-347, HIGH) - Agent Attach
// ==========================================

test('APM-SEC-002 flags VirtualMachine.loadAgent without signature check in Java', () => {
  const auditor = new ApmSecurityAuditor();
  const javaCode = `
    import com.sun.tools.attach.VirtualMachine;

    public class AttachService {
      public void attachAgent(String pid, String agentPath) throws Exception {
        VirtualMachine vm = VirtualMachine.attach(pid);
        vm.loadAgent(agentPath);
        vm.detach();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'AttachService.java');
  const f = findings.find(x => x.ruleId === 'APM-SEC-002');
  assert.ok(f, 'Should detect unverified loadAgent');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-347');
});

test('APM-SEC-002 approves VirtualMachine.loadAgent when verifySignature is called', () => {
  const auditor = new ApmSecurityAuditor();
  const javaCode = `
    import com.sun.tools.attach.VirtualMachine;

    public class SecureAttachService {
      public void attachAgent(String pid, String agentPath) throws Exception {
        if (verifySignature(agentPath) && trustedAgent(agentPath)) {
          VirtualMachine vm = VirtualMachine.attach(pid);
          vm.loadAgent(agentPath);
          vm.detach();
        }
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SecureAttachService.java');
  const f = findings.find(x => x.ruleId === 'APM-SEC-002');
  assert.equal(f, undefined, 'Should not flag loadAgent with verifySignature');
});

test('APM-SEC-002 flags loadAgent in Kotlin without verification', () => {
  const auditor = new ApmSecurityAuditor();
  const ktCode = `
    import com.sun.tools.attach.VirtualMachine

    class KotlinAttachWorker {
      fun attach(targetPid: String, jarPath: String) {
        val vm = VirtualMachine.attach(targetPid)
        vm.loadAgent(jarPath)
        vm.detach()
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'KotlinAttachWorker.kt');
  const f = findings.find(x => x.ruleId === 'APM-SEC-002');
  assert.ok(f, 'Should detect unverified loadAgent in Kotlin');
});

// ==========================================
// 3. APM-SEC-003 (CWE-532, HIGH) - Span Data Leak
// ==========================================

test('APM-SEC-003 flags unmasked Authorization header in trace span in Java', () => {
  const auditor = new ApmSecurityAuditor();
  const javaCode = `
    import org.apache.skywalking.apm.toolkit.trace.TraceContext;

    public class AuthInterceptor {
      public void onIncomingRequest(String authHeader) {
        TraceContext.putTag("authorization", authHeader);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'AuthInterceptor.java');
  const f = findings.find(x => x.ruleId === 'APM-SEC-003');
  assert.ok(f, 'Should detect unmasked authorization span tag');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-532');
});

test('APM-SEC-003 flags unmasked cookie span tag in Kotlin', () => {
  const auditor = new ApmSecurityAuditor();
  const ktCode = `
    import org.apache.skywalking.apm.toolkit.trace.TraceContext

    class CookieTracker {
      fun recordCookie(cookieValue: String) {
        TraceContext.putTag("cookie", cookieValue)
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'CookieTracker.kt');
  const f = findings.find(x => x.ruleId === 'APM-SEC-003');
  assert.ok(f, 'Should detect unmasked cookie span tag in Kotlin');
});

test('APM-SEC-003 approves trace span tagging when mask() is applied', () => {
  const auditor = new ApmSecurityAuditor();
  const javaCode = `
    import org.apache.skywalking.apm.toolkit.trace.TraceContext;

    public class SafeAuthInterceptor {
      public void onIncomingRequest(String authHeader) {
        String masked = mask(authHeader);
        TraceContext.putTag("authorization", masked);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeAuthInterceptor.java');
  const f = findings.find(x => x.ruleId === 'APM-SEC-003');
  assert.equal(f, undefined, 'Should not flag masked span tag');
});

test('APM-SEC-003 flags include_http_headers containing authorization in agent.config', () => {
  const auditor = new ApmSecurityAuditor();
  const tmpConfig = path.join(process.cwd(), 'tests', 'temp_skywalking_agent.config');
  fs.writeFileSync(tmpConfig, 'plugin.http.include_http_headers=Authorization,Cookie\n', 'utf8');

  try {
    const findings = auditor.auditConfigFile(tmpConfig);
    const f = findings.find(x => x.ruleId === 'APM-SEC-003');
    assert.ok(f, 'Should flag Authorization/Cookie inclusion in agent.config');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

// ==========================================
// 4. APM-SEC-004 (CWE-306, HIGH) - Collector Transport
// ==========================================

test('APM-SEC-004 flags ManagedChannelBuilder.usePlaintext() in collector config', () => {
  const auditor = new ApmSecurityAuditor();
  const javaCode = `
    import io.grpc.ManagedChannel;
    import io.grpc.ManagedChannelBuilder;

    public class SkyWalkingCollectorChannel {
      public ManagedChannel buildChannel(String host, int port) {
        return ManagedChannelBuilder.forTarget(host + ":" + port)
          .usePlaintext()
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SkyWalkingCollectorChannel.java');
  const f = findings.find(x => x.ruleId === 'APM-SEC-004');
  assert.ok(f, 'Should detect usePlaintext() in collector channel');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-306');
});

test('APM-SEC-004 flags plaintext and missing token in skywalking config file', () => {
  const auditor = new ApmSecurityAuditor();
  const tmpConfig = path.join(process.cwd(), 'tests', 'temp_skywalking_plaintext.config');
  fs.writeFileSync(tmpConfig, 'collector.backend_service=http://collector.local:11800\nagent.authentication=\n', 'utf8');

  try {
    const findings = auditor.auditConfigFile(tmpConfig);
    const transportF = findings.find(x => x.ruleId === 'APM-SEC-004' && x.message.includes('plaintext'));
    const tokenF = findings.find(x => x.ruleId === 'APM-SEC-004' && x.message.includes('token'));
    assert.ok(transportF, 'Should flag plaintext HTTP collector backend');
    assert.ok(tokenF, 'Should flag empty agent authentication token');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

// ==========================================
// 5. Exporter & Helper APIs
// ==========================================

test('ApmSecurityAuditor exports JSON and Markdown reports', () => {
  const auditor = new ApmSecurityAuditor();
  const dummyFindings = [
    {
      ruleId: 'APM-SEC-001',
      cwe: 'CWE-94',
      name: 'Dynamic Bytecode Injection',
      severity: 'CRITICAL',
      filename: 'Agent.java',
      line: 12,
      snippet: 'inst.appendToBootstrapClassLoaderSearch(jar);',
      message: 'Unvalidated bytecode',
      remediation: 'Validate bytecode'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'temp_apm_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'temp_apm_report.md');

  try {
    exportApmReport(dummyFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsed.subsystem, 'apm-security-auditor');
    assert.equal(parsed.totalFindings, 1);

    exportApmReport(dummyFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('# Apache Pinpoint & SkyWalking APM Agent Security Audit Report'));
    assert.ok(mdContent.includes('APM-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});

test('auditApm helper audits file and directory cleanly', () => {
  const results = auditApm(path.join(process.cwd(), 'tests', 'fixtures', 'vulnerable'));
  assert.ok(Array.isArray(results));
});
