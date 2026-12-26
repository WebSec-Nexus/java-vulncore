import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { SpiffeWorkloadVerifier, SPIFFE_SECURITY_RULES } from '../src/spiffe/spiffe_workload_verifier.mjs';

test('SpiffeWorkloadVerifier flags empty custom TrustManager missing SPIFFE ID validation (SPIFFE-SEC-001)', () => {
  const code = `
    import javax.net.ssl.X509TrustManager;
    import java.security.cert.X509Certificate;

    public class InsecureSpiffeTrustManager implements X509TrustManager {
      @Override
      public void checkServerTrusted(X509Certificate[] chain, String authType) {
        // Accepts all certificates without inspecting SPIFFE ID or SAN!
      }
      @Override
      public void checkClientTrusted(X509Certificate[] chain, String authType) {}
      @Override
      public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }
  `;

  const verifier = new SpiffeWorkloadVerifier();
  const findings = verifier.auditSource(code, 'InsecureSpiffeTrustManager.java');

  assert.ok(findings.length > 0, 'Expected findings for insecure TrustManager');
  const f = findings.find(x => x.ruleId === 'SPIFFE-SEC-001');
  assert.ok(f, 'Expected SPIFFE-SEC-001 finding');
  assert.equal(f.severity, 'CRITICAL');
});

test('SpiffeWorkloadVerifier flags SSLParameters setEndpointIdentificationAlgorithm(null) (SPIFFE-SEC-001)', () => {
  const code = `
    import javax.net.ssl.SSLParameters;

    public class MtlsConfig {
      public void configure(SSLParameters params) {
        params.setEndpointIdentificationAlgorithm(null);
      }
    }
  `;

  const verifier = new SpiffeWorkloadVerifier();
  const findings = verifier.auditSource(code, 'MtlsConfig.java');

  const f = findings.find(x => x.ruleId === 'SPIFFE-SEC-001');
  assert.ok(f, 'Expected SPIFFE-SEC-001 for endpoint identification disabled');
  assert.equal(f.severity, 'CRITICAL');
});

test('SpiffeWorkloadVerifier flags static SVID loading preventing rotation (SPIFFE-SEC-002)', () => {
  const code = `
    import java.security.KeyStore;

    public class StaticCertHolder {
      private static KeyStore svidKeyStore = loadKeyStore("svid.crt");
      private static KeyStore loadKeyStore(String path) { return null; }
    }
  `;

  const verifier = new SpiffeWorkloadVerifier();
  const findings = verifier.auditSource(code, 'StaticCertHolder.java');

  const f = findings.find(x => x.ruleId === 'SPIFFE-SEC-002');
  assert.ok(f, 'Expected SPIFFE-SEC-002 for static SVID caching');
  assert.equal(f.severity, 'HIGH');
});

test('SpiffeWorkloadVerifier flags JWT-SVID fetch without audience constraint (SPIFFE-SEC-003)', () => {
  const code = `
    public class JwtService {
      public void authenticate(SpiffeClient client) {
        JwtSvid svid = client.fetchJwtSvid(source);
      }
    }
  `;

  const verifier = new SpiffeWorkloadVerifier();
  const findings = verifier.auditSource(code, 'JwtService.java');

  const f = findings.find(x => x.ruleId === 'SPIFFE-SEC-003');
  assert.ok(f, 'Expected SPIFFE-SEC-003 for missing audience');
  assert.equal(f.severity, 'HIGH');
});

test('SpiffeWorkloadVerifier flags plaintext channel fallback in catch block (SPIFFE-SEC-004)', () => {
  const code = `
    public class GrpcClient {
      public Channel createChannel() {
        try {
          return createSpiffeChannel();
        } catch (SpiffeException ex) {
          return ManagedChannelBuilder.forTarget("service:8080").usePlaintext().build();
        }
      }
    }
  `;

  const verifier = new SpiffeWorkloadVerifier();
  const findings = verifier.auditSource(code, 'GrpcClient.java');

  const f = findings.find(x => x.ruleId === 'SPIFFE-SEC-004');
  assert.ok(f, 'Expected SPIFFE-SEC-004 for plaintext fallback');
  assert.equal(f.severity, 'HIGH');
});

test('SpiffeWorkloadVerifier audits SPIRE agent configuration files', () => {
  const config = `
    agent {
      data_dir = "/var/spire/data"
      server_address = "spire-server"
      server_port = 8081
      socket_path = "/tmp/spire-agent/public/api.sock 0777"
      join_token = "static-secret-token-12345"
      bundle_ttl = "0"
    }
  `;

  const verifier = new SpiffeWorkloadVerifier();
  const findings = verifier.auditConfig('agent.conf', config);

  assert.ok(findings.length >= 2, 'Expected configuration findings');
  assert.ok(findings.some(f => f.snippet.includes('join_token')));
  assert.ok(findings.some(f => f.snippet.includes('0777') || f.snippet.includes('bundle_ttl')));
});

test('SpiffeWorkloadVerifier exports report in JSON and Markdown formats', () => {
  const findings = [
    {
      ruleId: 'SPIFFE-SEC-001',
      cwe: 'CWE-295',
      name: 'Missing / Insecure SPIFFE Workload Identity Validation',
      severity: 'CRITICAL',
      filename: 'MtlsConfig.java',
      line: 5,
      col: 1,
      snippet: 'params.setEndpointIdentificationAlgorithm(null);',
      message: 'Endpoint identification disabled.',
      remediation: 'Configure HTTPS or SpiffeId validator.'
    }
  ];

  const tmpJson = path.resolve('tests/temp_spiffe_report.json');
  const tmpMd = path.resolve('tests/temp_spiffe_report.md');

  try {
    const verifier = new SpiffeWorkloadVerifier();
    verifier.exportSpiffeReport(findings, tmpJson, 'json');
    verifier.exportSpiffeReport(findings, tmpMd, 'markdown');

    assert.ok(fs.existsSync(tmpJson));
    assert.ok(fs.existsSync(tmpMd));

    const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(jsonContent.totalFindings, 1);
    assert.equal(jsonContent.findings[0].ruleId, 'SPIFFE-SEC-001');

    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('Zero-Trust SPIFFE/SPIRE Workload Identity'));
    assert.ok(mdContent.includes('SPIFFE-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
