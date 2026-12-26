import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { JniBoundaryAuditor, JNI_SECURITY_RULES } from '../src/jni/jni_boundary_auditor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('JNI-SEC-001 flags public native method with array and offset/length without bounds validation', () => {
  const code = `
    public class NativeCodec {
      public native void decodeBuffer(byte[] buffer, int offset, int length);
      public native void transform(int[] data, int off, int len);
    }
  `;

  const auditor = new JniBoundaryAuditor();
  const findings = auditor.auditSource(code, 'NativeCodec.java');

  const jni001 = findings.filter(f => f.ruleId === 'JNI-SEC-001');
  assert.ok(jni001.length >= 1, `Expected JNI-SEC-001 finding, got ${jni001.length}`);
  assert.equal(jni001[0].severity, 'CRITICAL');
  assert.equal(jni001[0].cwe, 'CWE-129');
});

test('JNI-SEC-001 approves methods that perform Objects.checkFromIndexSize bounds validation', () => {
  const code = `
    import java.util.Objects;

    public class SafeNativeCodec {
      private native void decodeBuffer0(byte[] buffer, int offset, int length);

      public void decodeBuffer(byte[] buffer, int offset, int length) {
        Objects.checkFromIndexSize(offset, length, buffer.length);
        decodeBuffer0(buffer, offset, length);
      }
    }
  `;

  const auditor = new JniBoundaryAuditor();
  const findings = auditor.auditSource(code, 'SafeNativeCodec.java');

  const jni001 = findings.filter(f => f.ruleId === 'JNI-SEC-001');
  assert.equal(jni001.length, 0, 'Must NOT flag when Objects.checkFromIndexSize is present');
});

test('JNI-SEC-002 flags GetByteArrayElements without matching ReleaseByteArrayElements in C bridge', () => {
  const cCode = `
    #include <jni.h>

    JNIEXPORT void JNICALL Java_NativeCodec_process(JNIEnv *env, jobject obj, jbyteArray arr) {
      jbyte *bytes = (*env)->GetByteArrayElements(env, arr, NULL);
      // Missing (*env)->ReleaseByteArrayElements(env, arr, bytes, 0);
    }
  `;

  const auditor = new JniBoundaryAuditor();
  const findings = auditor.auditSource(cCode, 'native_bridge.c');

  const jni002 = findings.filter(f => f.ruleId === 'JNI-SEC-002');
  assert.ok(jni002.length >= 1, `Expected JNI-SEC-002 finding, got ${jni002.length}`);
  assert.equal(jni002[0].severity, 'HIGH');
  assert.equal(jni002[0].cwe, 'CWE-401');
});

test('JNI-SEC-002 approves GetByteArrayElements when matching ReleaseByteArrayElements is present', () => {
  const cCode = `
    #include <jni.h>

    JNIEXPORT void JNICALL Java_NativeCodec_process(JNIEnv *env, jobject obj, jbyteArray arr) {
      jbyte *bytes = (*env)->GetByteArrayElements(env, arr, NULL);
      // process data
      (*env)->ReleaseByteArrayElements(env, arr, bytes, 0);
    }
  `;

  const auditor = new JniBoundaryAuditor();
  const findings = auditor.auditSource(cCode, 'native_safe.c');

  const jni002 = findings.filter(f => f.ruleId === 'JNI-SEC-002');
  assert.equal(jni002.length, 0, 'Must NOT flag when matching ReleaseByteArrayElements is present');
});

test('JNI-SEC-003 flags JNI method invocation without ExceptionCheck prior to return', () => {
  const cCode = `
    #include <jni.h>

    JNIEXPORT void JNICALL Java_CallbackHandler_invoke(JNIEnv *env, jobject obj, jobject callback) {
      jclass cls = (*env)->GetObjectClass(env, callback);
      jmethodID mid = (*env)->GetMethodID(env, cls, "onEvent", "()V");
      (*env)->CallVoidMethod(env, callback, mid);
      // Missing (*env)->ExceptionCheck(env)
    }
  `;

  const auditor = new JniBoundaryAuditor();
  const findings = auditor.auditSource(cCode, 'callback.c');

  const jni003 = findings.filter(f => f.ruleId === 'JNI-SEC-003');
  assert.ok(jni003.length >= 1, `Expected JNI-SEC-003 finding, got ${jni003.length}`);
  assert.equal(jni003[0].severity, 'HIGH');
  assert.equal(jni003[0].cwe, 'CWE-703');
});

test('JNI-SEC-004 flags dynamic library loading and unverified System.load() calls', () => {
  const code = `
    public class DynamicLibLoader {
      public void loadCustom(String userLib) {
        System.loadLibrary(userLib);
      }

      public void loadFromPath(String path) {
        System.load(path);
      }
    }
  `;

  const auditor = new JniBoundaryAuditor();
  const findings = auditor.auditSource(code, 'DynamicLibLoader.java');

  const jni004 = findings.filter(f => f.ruleId === 'JNI-SEC-004');
  assert.ok(jni004.length >= 2, `Expected at least 2 JNI-SEC-004 findings, got ${jni004.length}`);
  assert.equal(jni004[0].severity, 'HIGH');
  assert.equal(jni004[0].cwe, 'CWE-426');
});

test('JNI-SEC-004 approves constant System.loadLibrary with fixed identifier', () => {
  const code = `
    public class StandardLibLoader {
      static {
        System.loadLibrary("crypto_native");
      }
    }
  `;

  const auditor = new JniBoundaryAuditor();
  const findings = auditor.auditSource(code, 'StandardLibLoader.java');

  const jni004 = findings.filter(f => f.ruleId === 'JNI-SEC-004');
  assert.equal(jni004.length, 0, 'Must NOT flag constant String literal System.loadLibrary("crypto_native")');
});

test('exportJniReport exports valid JSON and Markdown reports', () => {
  const findings = [
    {
      ruleId: JNI_SECURITY_RULES.UNVALIDATED_ARRAY_BOUNDS.ruleId,
      cwe: JNI_SECURITY_RULES.UNVALIDATED_ARRAY_BOUNDS.cwe,
      name: JNI_SECURITY_RULES.UNVALIDATED_ARRAY_BOUNDS.name,
      severity: 'CRITICAL',
      filename: 'NativeCodec.java',
      line: 12,
      remediation: 'Wrap native method with Objects.checkFromIndexSize.'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_jni.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_jni.md');

  const auditor = new JniBoundaryAuditor();
  auditor.exportJniReport(findings, tmpJson, 'json');
  auditor.exportJniReport(findings, tmpMd, 'markdown');

  assert(fs.existsSync(tmpJson));
  assert(fs.existsSync(tmpMd));

  const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(jsonContent.totalFindings, 1);
  assert.equal(jsonContent.findings[0].ruleId, 'JNI-SEC-001');

  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert(mdContent.includes('# Java Native Interface (JNI) Boundary Security Report'));
  assert(mdContent.includes('JNI-SEC-001'));

  fs.unlinkSync(tmpJson);
  fs.unlinkSync(tmpMd);
});
