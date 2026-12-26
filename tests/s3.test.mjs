import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { S3SecurityAuditor, S3_SECURITY_RULES } from '../src/s3/s3_security_auditor.mjs';

test('S3-SEC-001 flags excessive presigned URL expiration duration', () => {
  const auditor = new S3SecurityAuditor();
  const javaCode = `
    public class S3DownloadService {
      public URL generateDownloadUrl(S3Presigner presigner, String key) {
        GetObjectPresignRequest req = GetObjectPresignRequest.builder()
            .signatureDuration(Duration.ofDays(7))
            .build();
        return presigner.presignGetObject(req).url();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'S3DownloadService.java');
  const f = findings.find(x => x.ruleId === 'S3-SEC-001');
  assert.ok(f, 'Should flag 7-day presigned URL expiration');
  assert.equal(f.severity, 'HIGH');
});

test('S3-SEC-001 approves short presigned URL expiration', () => {
  const auditor = new S3SecurityAuditor();
  const javaCode = `
    public class SafeS3DownloadService {
      public URL generateDownloadUrl(S3Presigner presigner, String key) {
        GetObjectPresignRequest req = GetObjectPresignRequest.builder()
            .signatureDuration(Duration.ofMinutes(15))
            .build();
        return presigner.presignGetObject(req).url();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeS3DownloadService.java');
  const f = findings.filter(x => x.ruleId === 'S3-SEC-001');
  assert.equal(f.length, 0, '15-minute presigned duration should not be flagged');
});

test('S3-SEC-002 flags public read canned ACL on upload', () => {
  const auditor = new S3SecurityAuditor();
  const javaCode = `
    public class S3UploadService {
      public void uploadPublicAsset(S3Client client, String bucket, String key, Path file) {
        PutObjectRequest req = PutObjectRequest.builder()
            .bucket(bucket)
            .key(key)
            .acl(ObjectCannedACL.PUBLIC_READ)
            .serverSideEncryption(ServerSideEncryption.AES256)
            .build();
        client.putObject(req, file);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'S3UploadService.java');
  const f = findings.find(x => x.ruleId === 'S3-SEC-002');
  assert.ok(f, 'Should flag ObjectCannedACL.PUBLIC_READ');
  assert.equal(f.severity, 'CRITICAL');
});

test('S3-SEC-002 approves private canned ACL on upload', () => {
  const auditor = new S3SecurityAuditor();
  const javaCode = `
    public class SafeS3UploadService {
      public void uploadPrivateAsset(S3Client client, String bucket, String key, Path file) {
        PutObjectRequest req = PutObjectRequest.builder()
            .bucket(bucket)
            .key(key)
            .acl(ObjectCannedACL.PRIVATE)
            .serverSideEncryption(ServerSideEncryption.AWS_KMS)
            .build();
        client.putObject(req, file);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeS3UploadService.java');
  const f = findings.filter(x => x.ruleId === 'S3-SEC-002');
  assert.equal(f.length, 0, 'ObjectCannedACL.PRIVATE should not be flagged');
});

test('S3-SEC-003 flags PutObjectRequest without serverSideEncryption', () => {
  const auditor = new S3SecurityAuditor();
  const javaCode = `
    public class CleartextS3Upload {
      public void uploadDocument(S3Client client, String bucket, String key, Path file) {
        PutObjectRequest req = PutObjectRequest.builder()
            .bucket(bucket)
            .key(key)
            .build();
        client.putObject(req, file);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'CleartextS3Upload.java');
  const f = findings.find(x => x.ruleId === 'S3-SEC-003');
  assert.ok(f, 'Should flag missing serverSideEncryption');
});

test('S3-SEC-004 flags dynamic key concatenation without sanitization', () => {
  const auditor = new S3SecurityAuditor();
  const javaCode = `
    public class UserUploadController {
      public void handleUpload(S3Client client, String filename, Path content) {
        PutObjectRequest req = PutObjectRequest.builder()
            .bucket("my-bucket")
            .key("user-uploads/" + filename)
            .serverSideEncryption(ServerSideEncryption.AWS_KMS)
            .build();
        client.putObject(req, content);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'UserUploadController.java');
  const f = findings.find(x => x.ruleId === 'S3-SEC-004');
  assert.ok(f, 'Should flag path traversal in object key concatenation');
});

test('S3-SEC-004 does not flag object key when sanitized with FilenameUtils', () => {
  const auditor = new S3SecurityAuditor();
  const javaCode = `
    public class SafeUploadController {
      public void handleUpload(S3Client client, String filename, Path content) {
        String cleanName = FilenameUtils.getName(filename);
        PutObjectRequest req = PutObjectRequest.builder()
            .bucket("my-bucket")
            .key("user-uploads/" + cleanName)
            .serverSideEncryption(ServerSideEncryption.AWS_KMS)
            .build();
        client.putObject(req, content);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeUploadController.java');
  const f = findings.filter(x => x.ruleId === 'S3-SEC-004');
  assert.equal(f.length, 0, 'Sanitized object key should not be flagged');
});

test('auditConfigFile detects public default-acl and excessive presigned expiry', () => {
  const auditor = new S3SecurityAuditor();
  const tmpFile = path.join('tmp', 'test-s3-app.properties');
  fs.mkdirSync('tmp', { recursive: true });
  fs.writeFileSync(tmpFile, `
aws.s3.default-acl=public-read
aws.s3.sse.enabled=false
s3.presigned.expiry=604800
  `, 'utf8');

  try {
    const findings = auditor.auditConfigFile(tmpFile);
    assert.ok(findings.some(f => f.ruleId === 'S3-SEC-002'), 'Should flag public-read default-acl');
    assert.ok(findings.some(f => f.ruleId === 'S3-SEC-003'), 'Should flag sse.enabled=false');
    assert.ok(findings.some(f => f.ruleId === 'S3-SEC-001'), 'Should flag 604800 presigned expiry');
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('auditSource handles Kotlin S3 code correctly', () => {
  const auditor = new S3SecurityAuditor();
  const ktCode = `
    class KotlinS3Service {
      fun upload(client: S3Client, bucket: String, userKey: String, path: Path) {
        val req = PutObjectRequest.builder()
            .bucket(bucket)
            .key("uploads/" + userKey)
            .build()
        client.putObject(req, path)
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'KotlinS3Service.kt');
  assert.ok(findings.some(f => f.ruleId === 'S3-SEC-003'));
});

test('exportS3Report exports valid JSON and Markdown reports', () => {
  const auditor = new S3SecurityAuditor();
  const findings = [{
    ruleId: 'S3-SEC-002',
    cwe: 'CWE-732',
    name: 'Public Object ACL',
    severity: 'CRITICAL',
    filename: 'S3Service.java',
    line: 25,
    col: 1,
    snippet: 'acl(ObjectCannedACL.PUBLIC_READ)',
    message: 'Public read ACL assigned',
    remediation: 'Use private ACL'
  }];

  const jsonOut = path.join('tmp', 's3-report.json');
  const mdOut = path.join('tmp', 's3-report.md');

  try {
    auditor.exportS3Report(findings, jsonOut, 'json');
    assert.ok(fs.existsSync(jsonOut));
    const jsonContent = JSON.parse(fs.readFileSync(jsonOut, 'utf8'));
    assert.equal(jsonContent.summary.critical, 1);

    auditor.exportS3Report(findings, mdOut, 'markdown');
    assert.ok(fs.existsSync(mdOut));
    const mdContent = fs.readFileSync(mdOut, 'utf8');
    assert.ok(mdContent.includes('S3-SEC-002'));
  } finally {
    if (fs.existsSync(jsonOut)) fs.unlinkSync(jsonOut);
    if (fs.existsSync(mdOut)) fs.unlinkSync(mdOut);
  }
});

test('auditFile returns empty array on nonexistent file', () => {
  const auditor = new S3SecurityAuditor();
  assert.deepEqual(auditor.auditFile('nonexistent-s3.java'), []);
});
