import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AimlModelAuditor, AIML_SECURITY_RULES } from '../src/aiml/aiml_model_auditor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('AimlModelAuditor flags unverified ONNX createSession model deserialization (AIML-SEC-001)', () => {
  const auditor = new AimlModelAuditor();
  const code = `
    package com.example.ai;
    import ai.onnxruntime.OrtEnvironment;
    import ai.onnxruntime.OrtSession;

    public class ModelService {
      public OrtSession initSession(String modelPath) throws Exception {
        OrtEnvironment env = OrtEnvironment.getEnvironment();
        return env.createSession(modelPath);
      }
    }
  `;

  const findings = auditor.auditSource(code, 'ModelService.java');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, AIML_SECURITY_RULES.UNSAFE_MODEL_DESERIALIZATION.ruleId);
  assert.equal(findings[0].severity, 'CRITICAL');
  assert(findings[0].message.includes('Unverified AI/ML model loading'));
});

test('AimlModelAuditor approves model loading when SHA-256 verification is present', () => {
  const auditor = new AimlModelAuditor();
  const code = `
    package com.example.ai;
    import ai.onnxruntime.OrtEnvironment;
    import ai.onnxruntime.OrtSession;
    import java.security.MessageDigest;

    public class VerifiedModelService {
      public OrtSession initVerifiedSession(String modelPath, byte[] expectedSha256) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(modelPath)));
        if (!MessageDigest.isEqual(digest, expectedSha256)) {
          throw new SecurityException("Model digest mismatch");
        }
        OrtEnvironment env = OrtEnvironment.getEnvironment();
        return env.createSession(modelPath);
      }
    }
  `;

  const findings = auditor.auditSource(code, 'VerifiedModelService.java');
  assert.equal(findings.length, 0);
});

test('AimlModelAuditor flags custom operator registration (AIML-SEC-002)', () => {
  const auditor = new AimlModelAuditor();
  const code = `
    package com.example.ai;
    import ai.onnxruntime.OrtSession;

    public class CustomOpLoader {
      public void configure(OrtSession.SessionOptions options, String customOpLibPath) throws Exception {
        options.registerCustomOpLibrary(customOpLibPath);
      }
    }
  `;

  const findings = auditor.auditSource(code, 'CustomOpLoader.java');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, AIML_SECURITY_RULES.CUSTOM_OPERATOR_CODE_EXECUTION.ruleId);
  assert.equal(findings[0].severity, 'HIGH');
});

test('AimlModelAuditor flags remote model repo ingestion SSRF without allowlist (AIML-SEC-003)', () => {
  const auditor = new AimlModelAuditor();
  const code = `
    package com.example.ai;
    import java.net.URL;

    public class RemoteModelFetcher {
      public void fetch(String userUrl) throws Exception {
        URL url = new URL(userUrl);
        url.openStream(); // huggingface checkpoint download
      }
    }
  `;

  const findings = auditor.auditSource(code, 'RemoteModelFetcher.java');
  // RemoteModelFetcher will be flagged if it contains huggingface in url or text
  const huggingFaceCode = `
    package com.example.ai;
    import java.net.URL;

    public class RemoteModelFetcher {
      public void fetch(String modelName) throws Exception {
        URL url = new URL("https://huggingface.co/" + modelName);
        url.openStream();
      }
    }
  `;
  const hfFindings = auditor.auditSource(huggingFaceCode, 'RemoteModelFetcher.java');
  assert.equal(hfFindings.length, 1);
  assert.equal(hfFindings[0].ruleId, AIML_SECURITY_RULES.INSECURE_MODEL_REPO_SSRF.ruleId);
});

test('AimlModelAuditor flags unbounded tensor dimension allocation (AIML-SEC-004)', () => {
  const auditor = new AimlModelAuditor();
  const code = `
    package com.example.ai;
    import ai.onnxruntime.OnnxTensor;
    import ai.onnxruntime.OrtEnvironment;
    import java.nio.FloatBuffer;

    public class TensorService {
      public OnnxTensor allocate(OrtEnvironment env, FloatBuffer buffer, long[] shape) throws Exception {
        return OnnxTensor.createTensor(env, buffer, shape);
      }
    }
  `;

  const findings = auditor.auditSource(code, 'TensorService.java');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, AIML_SECURITY_RULES.UNBOUNDED_TENSOR_ALLOCATION.ruleId);
  assert.equal(findings[0].severity, 'MEDIUM');
});

test('AimlModelAuditor exports structured report to disk (.json and .md)', () => {
  const auditor = new AimlModelAuditor();
  const sampleFindings = [
    {
      ruleId: 'AIML-SEC-001',
      cwe: 'CWE-502',
      name: 'Unsafe AI/ML Deep Learning Model Deserialization & Weights Loading',
      severity: 'CRITICAL',
      filename: 'SampleModel.java',
      line: 15,
      col: 5,
      snippet: 'env.createSession(path)',
      message: 'Unverified model loading.',
      remediation: 'Verify SHA-256.'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_aiml_report.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_aiml_report.md');

  auditor.exportAimlReport(sampleFindings, tmpJson, 'json');
  assert.ok(fs.existsSync(tmpJson));
  const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(parsed.subsystem, 'aiml-model-auditor');
  assert.equal(parsed.totalFindings, 1);

  auditor.exportAimlReport(sampleFindings, tmpMd, 'markdown');
  assert.ok(fs.existsSync(tmpMd));
  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert(mdContent.includes('AI/ML Model Deserialization'));

  fs.unlinkSync(tmpJson);
  fs.unlinkSync(tmpMd);
});
