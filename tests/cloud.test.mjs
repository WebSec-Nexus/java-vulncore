import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CloudCredentialAuditor, CLOUD_SECURITY_RULES } from '../src/cloud/cloud_credential_auditor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('CLOUD-SEC-001 flags direct IMDSv1 query without IMDSv2 session token', () => {
  const code = `
    import java.net.URL;
    import java.net.HttpURLConnection;

    public class Ec2MetadataResolver {
      public String fetchMetadata() throws Exception {
        URL url = new URL("http://169.254.169.254/latest/meta-data/iam/security-credentials/");
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        return new String(conn.getInputStream().readAllBytes());
      }
    }
  `;

  const auditor = new CloudCredentialAuditor();
  const findings = auditor.auditSource(code, 'Ec2MetadataResolver.java');

  const cloud001 = findings.filter(f => f.ruleId === 'CLOUD-SEC-001');
  assert.ok(cloud001.length >= 1, `Expected CLOUD-SEC-001 finding, got ${cloud001.length}`);
  assert.equal(cloud001[0].severity, 'HIGH');
  assert.equal(cloud001[0].cwe, 'CWE-918');
});

test('CLOUD-SEC-001 approves IMDSv2 token-protected metadata queries', () => {
  const code = `
    import java.net.URL;
    import java.net.HttpURLConnection;

    public class SafeMetadataResolver {
      public String fetchWithToken(String token) throws Exception {
        URL url = new URL("http://169.254.169.254/latest/meta-data/");
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestProperty("X-aws-ec2-metadata-token", token);
        return new String(conn.getInputStream().readAllBytes());
      }
    }
  `;

  const auditor = new CloudCredentialAuditor();
  const findings = auditor.auditSource(code, 'SafeMetadataResolver.java');

  const cloud001 = findings.filter(f => f.ruleId === 'CLOUD-SEC-001');
  assert.equal(cloud001.length, 0, 'Must NOT flag when X-aws-ec2-metadata-token is present');
});

test('CLOUD-SEC-001 flags configuration permitting IMDSv1 fallback', () => {
  const config = `
    aws_ec2_metadata_v1_disabled=false
  `;

  const tmpFile = path.join(ROOT_DIR, 'tests', 'temp_aws_config.properties');
  fs.writeFileSync(tmpFile, config, 'utf8');

  try {
    const auditor = new CloudCredentialAuditor();
    const findings = auditor.auditConfigFile(tmpFile);

    assert.ok(findings.some(f => f.ruleId === 'CLOUD-SEC-001'), 'Expected CLOUD-SEC-001 on IMDSv1 fallback enabled');
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('CLOUD-SEC-002 flags STS AssumeRoleRequest missing externalId()', () => {
  const code = `
    import software.amazon.awssdk.services.sts.model.AssumeRoleRequest;

    public class CrossAccountDelegator {
      public AssumeRoleRequest createRequest(String roleArn, String sessionName) {
        return AssumeRoleRequest.builder()
          .roleArn(roleArn)
          .roleSessionName(sessionName)
          .build();
      }
    }
  `;

  const auditor = new CloudCredentialAuditor();
  const findings = auditor.auditSource(code, 'CrossAccountDelegator.java');

  const cloud002 = findings.filter(f => f.ruleId === 'CLOUD-SEC-002');
  assert.ok(cloud002.length >= 1, `Expected CLOUD-SEC-002 finding, got ${cloud002.length}`);
  assert.equal(cloud002[0].severity, 'CRITICAL');
  assert.equal(cloud002[0].cwe, 'CWE-287');
});

test('CLOUD-SEC-002 approves STS AssumeRoleRequest with externalId()', () => {
  const code = `
    import software.amazon.awssdk.services.sts.model.AssumeRoleRequest;

    public class SafeCrossAccountDelegator {
      public AssumeRoleRequest createRequest(String roleArn, String sessionName, String externalId) {
        return AssumeRoleRequest.builder()
          .roleArn(roleArn)
          .roleSessionName(sessionName)
          .externalId(externalId)
          .build();
      }
    }
  `;

  const auditor = new CloudCredentialAuditor();
  const findings = auditor.auditSource(code, 'SafeCrossAccountDelegator.java');

  const cloud002 = findings.filter(f => f.ruleId === 'CLOUD-SEC-002');
  assert.equal(cloud002.length, 0, 'Must NOT flag when externalId() is configured');
});

test('CLOUD-SEC-003 flags static temporary credentials and ThreadLocal tokens', () => {
  const code = `
    import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
    import com.azure.core.credential.AccessToken;

    public class StaleTokenHolder {
      private static AwsSessionCredentials cachedCredentials;
      private ThreadLocal<AccessToken> userToken = new ThreadLocal<>();
    }
  `;

  const auditor = new CloudCredentialAuditor();
  const findings = auditor.auditSource(code, 'StaleTokenHolder.java');

  const cloud003 = findings.filter(f => f.ruleId === 'CLOUD-SEC-003');
  assert.ok(cloud003.length >= 2, `Expected at least 2 CLOUD-SEC-003 findings, got ${cloud003.length}`);
  assert.equal(cloud003[0].severity, 'HIGH');
  assert.equal(cloud003[0].cwe, 'CWE-200');
});

test('CLOUD-SEC-004 flags permissive DefaultCredentialsProvider.create() without restrictions', () => {
  const code = `
    import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;

    public class AwsClientService {
      public void init() {
        DefaultCredentialsProvider provider = DefaultCredentialsProvider.create();
      }
    }
  `;

  const auditor = new CloudCredentialAuditor();
  const findings = auditor.auditSource(code, 'AwsClientService.java');

  const cloud004 = findings.filter(f => f.ruleId === 'CLOUD-SEC-004');
  assert.ok(cloud004.length >= 1, `Expected CLOUD-SEC-004 finding, got ${cloud004.length}`);
  assert.equal(cloud004[0].severity, 'MEDIUM');
  assert.equal(cloud004[0].cwe, 'CWE-285');
});

test('CLOUD-SEC-004 approves DefaultAzureCredential with managedIdentityClientId', () => {
  const code = `
    import com.azure.identity.DefaultAzureCredential;
    import com.azure.identity.DefaultAzureCredentialBuilder;

    public class SafeAzureService {
      public DefaultAzureCredential createCredential(String clientId) {
        return new DefaultAzureCredentialBuilder()
          .managedIdentityClientId(clientId)
          .build();
      }
    }
  `;

  const auditor = new CloudCredentialAuditor();
  const findings = auditor.auditSource(code, 'SafeAzureService.java');

  const cloud004 = findings.filter(f => f.ruleId === 'CLOUD-SEC-004');
  assert.equal(cloud004.length, 0, 'Must NOT flag when managedIdentityClientId is provided');
});

test('CloudCredentialAuditor exports JSON and Markdown audit reports', () => {
  const auditor = new CloudCredentialAuditor();
  const findings = [
    {
      ruleId: 'CLOUD-SEC-002',
      cwe: 'CWE-287',
      name: 'Missing ExternalId in AWS STS AssumeRole',
      severity: 'CRITICAL',
      filename: 'Delegator.java',
      line: 18,
      remediation: 'Provide .externalId(secretExternalId)'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_cloud_report.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_cloud_report.md');

  auditor.exportCloudReport(findings, tmpJson, 'json');
  auditor.exportCloudReport(findings, tmpMd, 'markdown');

  assert.ok(fs.existsSync(tmpJson));
  assert.ok(fs.existsSync(tmpMd));

  const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(jsonContent.subsystem, 'cloud-credential-auditor');
  assert.equal(jsonContent.totalFindings, 1);

  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert.ok(mdContent.includes('CLOUD-SEC-002'));

  fs.unlinkSync(tmpJson);
  fs.unlinkSync(tmpMd);
});
