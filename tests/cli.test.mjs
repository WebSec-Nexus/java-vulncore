import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'bin', 'cli.mjs');

test('CLI prints help on --help', () => {
  const res = spawnSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  assert(res.stdout.includes('java-vulncore — Enterprise Pure Java AST SAST'));
  assert(res.stdout.includes('USAGE:'));
  assert(res.stdout.includes('--patch'));
  assert(res.stdout.includes('--threads'));
  assert(res.stdout.includes('--advisory-file'));
  assert(res.stdout.includes('--baseline'));
  assert(res.stdout.includes('--monorepo'));
  assert(res.stdout.includes('--microservices'));
  assert(res.stdout.includes('--generate-seeds'));
  assert(res.stdout.includes('--generate-poc'));
  assert(res.stdout.includes('--generate-ebpf'));
  assert(res.stdout.includes('--cache-remote'));
  assert(res.stdout.includes('--export-vex'));
  assert(res.stdout.includes('--audit-wasm'));
  assert(res.stdout.includes('--audit-loom'));
  assert(res.stdout.includes('--rewrite-recipe'));
  assert(res.stdout.includes('--audit-native'));
  assert(res.stdout.includes('--audit-aiml'));
  assert(res.stdout.includes('--audit-pqc'));
  assert(res.stdout.includes('--dependency-firewall'));
  assert(res.stdout.includes('--audit-aot'));
  assert(res.stdout.includes('--audit-reactive'));
  assert(res.stdout.includes('--audit-hsm'));
  assert(res.stdout.includes('--audit-spiffe'));
  assert(res.stdout.includes('--audit-netty'));
  assert(res.stdout.includes('--audit-polyglot'));
  assert(res.stdout.includes('--audit-tracing'));
  assert(res.stdout.includes('--audit-kerberos'));
  assert(res.stdout.includes('--audit-jca'));
  assert(res.stdout.includes('--audit-jfr'));
  assert(res.stdout.includes('--audit-oauth'));
  assert(res.stdout.includes('--audit-zeroize'));
  assert(res.stdout.includes('--audit-pgp'));
  assert(res.stdout.includes('--audit-jni'));
  assert(res.stdout.includes('--audit-sm'));
  assert(res.stdout.includes('--sm-migrate'));
  assert(res.stdout.includes('--audit-http2'));
  assert(res.stdout.includes('--http2-report'));
  assert(res.stdout.includes('--audit-json'));
  assert(res.stdout.includes('--json-report'));
  assert(res.stdout.includes('--audit-cloud'));
  assert(res.stdout.includes('--cloud-report'));
  assert(res.stdout.includes('--audit-graphql'));
  assert(res.stdout.includes('--graphql-report'));
  assert(res.stdout.includes('--audit-r2dbc'));
  assert(res.stdout.includes('--r2dbc-report'));
  assert(res.stdout.includes('--audit-b3'));
  assert(res.stdout.includes('--b3-report'));
  assert(res.stdout.includes('--audit-gateway'));
  assert(res.stdout.includes('--gateway-report'));
  assert(res.stdout.includes('--audit-fault'));
  assert(res.stdout.includes('--fault-report'));
  assert(res.stdout.includes('--audit-geode'));
  assert(res.stdout.includes('--geode-report'));
  assert(res.stdout.includes('--review-pr'));
  assert(res.stdout.includes('--lsp'));
});

test('CLI prints version on -v', () => {
  const res = spawnSync(process.execPath, [CLI_PATH, '-v'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  assert(res.stdout.includes('java-vulncore v3.13.0'));
});

test('CLI scans fixtures directory and outputs JSON', () => {
  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_cli_out.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--format', 'json',
    '--output', tmpJson
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert(fs.existsSync(tmpJson));

  const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(parsed.scanner.name, 'java-vulncore');
  assert(parsed.summary.totalFindings >= 12);

  // Clean up
  fs.unlinkSync(tmpJson);
});

test('CLI respects --fail-on flag and exits with code 1', () => {
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable', '01_Log4jJndi.java'),
    '--fail-on', 'critical'
  ], { encoding: 'utf8' });

  assert.equal(res.status, 1, 'Should fail with exit code 1 when critical findings are detected');
});

test('CLI generates unified diff with --patch', () => {
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable', '10_WeakCrypto.java'),
    '--patch'
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert(res.stdout.includes('--- a/'));
  assert(res.stdout.includes('+++ b/'));
  assert(res.stdout.includes('SHA-256') || res.stdout.includes('AES/GCM/NoPadding'));
});

test('CLI runs multi-threaded worker scan with --threads', () => {
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--threads', '2',
    '--format', 'json'
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.scanner.name, 'java-vulncore');
  assert(parsed.summary.totalFindings >= 12);
});

test('CLI filters findings using --baseline', () => {
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--baseline', path.join(ROOT_DIR, 'tests', 'fixtures', 'suppression', 'sample_suppressions.json'),
    '--format', 'json'
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  const parsed = JSON.parse(res.stdout);
  // JAVA-SEC-003 at 03_CommandInjection.java:13 should be filtered out
  const cmdFinding = parsed.findings.find(f =>
    f.ruleId === 'JAVA-SEC-003' &&
    f.file.includes('03_CommandInjection.java') &&
    f.line === 13
  );
  assert.equal(cmdFinding, undefined);
});

test('CLI detects cross-module taint with --monorepo', () => {
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'monorepo'),
    '--monorepo',
    '--format', 'json'
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  const parsed = JSON.parse(res.stdout);
  const crossFinding = parsed.findings.find(f => f.ruleId === 'JAVA-SEC-003');
  assert.ok(crossFinding, 'Should detect cross-module command injection finding');
});

test('CLI exports PoC verification harnesses with --generate-poc', () => {
  const tmpOut = path.join(ROOT_DIR, 'tests', 'temp_cli_pocs');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable', '03_CommandInjection.java'),
    '--generate-poc', tmpOut
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert(fs.existsSync(path.join(tmpOut, 'verification_manifest.json')));
  assert(fs.existsSync(path.join(tmpOut, 'http')));
  assert(fs.existsSync(path.join(tmpOut, 'junit')));

  // Clean up
  fs.rmSync(tmpOut, { recursive: true, force: true });
});

test('CLI exports eBPF runtime observability policies with --generate-ebpf', () => {
  const tmpOut = path.join(ROOT_DIR, 'tests', 'temp_cli_ebpf');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable', '03_CommandInjection.java'),
    '--generate-ebpf', tmpOut
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert(fs.existsSync(path.join(tmpOut, 'ebpf_manifest.json')));
  assert(fs.existsSync(path.join(tmpOut, 'java_runtime_observability.bt')));
  assert(fs.existsSync(path.join(tmpOut, 'tetragon_tracing_policy.yaml')));

  // Clean up
  fs.rmSync(tmpOut, { recursive: true, force: true });
});

test('CLI exports CycloneDX VEX attestation with --export-vex and --vex-output', () => {
  const tmpVex = path.join(ROOT_DIR, 'tests', 'temp_cli_vex.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable', '03_CommandInjection.java'),
    '--export-vex', 'cyclonedx',
    '--vex-output', tmpVex
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert(fs.existsSync(tmpVex));
  const parsed = JSON.parse(fs.readFileSync(tmpVex, 'utf8'));
  assert.equal(parsed.bomFormat, 'CycloneDX');
  assert.equal(parsed.specVersion, '1.5');
  assert.ok(parsed.vulnerabilities.length > 0);

  // Clean up
  fs.unlinkSync(tmpVex);
});

test('CLI audits WASM and synthesizes policy with --audit-wasm and --wasm-policy', () => {
  const tmpPolicy = path.join(ROOT_DIR, 'tests', 'temp_wasi_policy.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable', '03_CommandInjection.java'),
    '--audit-wasm',
    '--wasm-policy', tmpPolicy
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert(fs.existsSync(tmpPolicy));
  const parsed = JSON.parse(fs.readFileSync(tmpPolicy, 'utf8'));
  assert.equal(parsed.kind, 'WasiSandboxPolicy');
  assert.ok(parsed.spec.limits.memory.maximumPages > 0);

  // Clean up
  fs.unlinkSync(tmpPolicy);
});

test('CLI reviews PR with --review-pr and --pr-diff', () => {
  const tmpDiff = path.join(ROOT_DIR, 'tests', 'temp_test.diff');
  const tmpOut = path.join(ROOT_DIR, 'tests', 'temp_pr_review.json');

  const diffContent = `diff --git a/03_CommandInjection.java b/03_CommandInjection.java
index 1111111..2222222 100644
--- a/03_CommandInjection.java
+++ b/03_CommandInjection.java
@@ -10,6 +10,7 @@ public class CommandService {
     public void run(String cmd) throws Exception {
+        Runtime.getRuntime().exec(cmd);
     }
 }
`;
  fs.writeFileSync(tmpDiff, diffContent, 'utf8');

  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable', '03_CommandInjection.java'),
    '--review-pr',
    '--pr-diff', tmpDiff,
    '--pr-output', tmpOut
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert(fs.existsSync(tmpOut));
  const parsed = JSON.parse(fs.readFileSync(tmpOut, 'utf8'));
  assert.ok(parsed.body.includes('java-vulncore Security Review Report'));
  assert.ok(Array.isArray(parsed.comments));

  // Clean up
  fs.unlinkSync(tmpDiff);
  fs.unlinkSync(tmpOut);
});

test('CLI audits Project Loom virtual threads with --audit-loom', () => {
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-loom',
    '--format', 'json'
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(res.stdout.includes('java-vulncore'));
});

test('CLI runs OpenRewrite recipes and exports migration patch with --rewrite-recipe and --rewrite-patch', () => {
  const tmpPatch = path.join(ROOT_DIR, 'tests', 'temp_cli_migration.patch');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--rewrite-recipe', 'jakarta-namespace-migration',
    '--rewrite-patch', tmpPatch
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(res.stdout.includes('OpenRewrite Security Recipes Summary'));
  if (fs.existsSync(tmpPatch)) {
    fs.unlinkSync(tmpPatch);
  }
});

test('CLI audits native memory and exports report with --audit-native and --native-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_native_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-native',
    '--native-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Native report file should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'native-memory-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits AI/ML model loading and exports report with --audit-aiml and --aiml-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_aiml_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-aiml',
    '--aiml-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'AIML report file should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'aiml-model-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits PQC cryptographic readiness with --audit-pqc and --pqc-report and --pqc-plan', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_pqc_report.json');
  const tmpPlan = path.join(ROOT_DIR, 'tests', 'temp_cli_pqc_plan.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-pqc',
    '--pqc-report', tmpReport,
    '--pqc-plan', tmpPlan
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'PQC report should be created');
  assert.ok(fs.existsSync(tmpPlan), 'PQC plan should be created');
  fs.unlinkSync(tmpReport);
  fs.unlinkSync(tmpPlan);
});

test('CLI runs dependency firewall and exports report with --dependency-firewall and --firewall-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_firewall_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures'),
    '--dependency-firewall',
    '--firewall-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Firewall report should be created');
  assert.ok(res.stdout.includes('Supply Chain Continuous Dependency Firewall'));
  fs.unlinkSync(tmpReport);
});

test('CLI audits Java 25 AOT cache and exports report with --audit-aot and --aot-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_aot_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-aot',
    '--aot-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'AOT report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'aot-cache-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits reactive streams and exports report with --audit-reactive and --reactive-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_reactive_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-reactive',
    '--reactive-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Reactive report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'reactive-stream-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits HSM PKCS#11 keys and exports report with --audit-hsm and --hsm-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_hsm_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-hsm',
    '--hsm-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'HSM report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'hsm-key-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits SPIFFE workload identity and exports report with --audit-spiffe and --spiffe-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_spiffe_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-spiffe',
    '--spiffe-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'SPIFFE report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'spiffe-workload-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Netty ByteBuf leaks and exports report with --audit-netty and --netty-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_netty_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-netty',
    '--netty-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Netty report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'netty-leak-detector');
  fs.unlinkSync(tmpReport);
});

test('CLI audits GraalVM Polyglot isolation and exports report with --audit-polyglot and --polyglot-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_polyglot_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-polyglot',
    '--polyglot-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Polyglot report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'polyglot-isolation-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits OpenTelemetry distributed tracing and exports report with --audit-tracing and --tracing-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_tracing_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-tracing',
    '--tracing-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Tracing report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'distributed-trace-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Kerberos GSS-API and exports report with --audit-kerberos and --kerberos-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_kerberos_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-kerberos',
    '--kerberos-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Kerberos report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'kerberos-gss-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits JCA Provider integrity and exports report with --audit-jca and --jca-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_jca_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-jca',
    '--jca-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'JCA report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'jca-provider-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits JFR custom events and exports report with --audit-jfr and --jfr-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_jfr_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-jfr',
    '--jfr-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'JFR report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'jfr-event-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits OAuth 2.1 DPoP & MTLS token binding with --audit-oauth and --oauth-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_oauth_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-oauth',
    '--oauth-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'OAuth report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'oauth-dpop-mtls-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits static secret zeroization with --audit-zeroize and --zeroize-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_zeroize_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-zeroize',
    '--zeroize-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Zeroize report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'secret-zeroization-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits OpenPGP signatures with --audit-pgp and --pgp-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_pgp_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-pgp',
    '--pgp-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'PGP report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'openpgp-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits JNI boundary safety with --audit-jni and --jni-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_jni_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-jni',
    '--jni-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'JNI report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'jni-boundary-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits SecurityManager deprecation with --audit-sm, --sm-report and --sm-migrate', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_sm_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-sm',
    '--sm-report', tmpReport,
    '--sm-migrate'
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'SecurityManager report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'security-manager-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits HTTP/2 rapid reset and stream settings with --audit-http2 and --http2-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_http2_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-http2',
    '--http2-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'HTTP/2 report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'http2-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Jakarta JSON parsing bombs with --audit-json and --json-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_json_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-json',
    '--json-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'JSON report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'json-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Cloud SDK credentials with --audit-cloud and --cloud-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_cloud_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-cloud',
    '--cloud-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Cloud report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'cloud-credential-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits GraphQL query depth & introspection with --audit-graphql and --graphql-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_graphql_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-graphql',
    '--graphql-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'GraphQL report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'graphql-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits R2DBC reactive database SQLi with --audit-r2dbc and --r2dbc-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_r2dbc_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-r2dbc',
    '--r2dbc-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'R2DBC report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'r2dbc-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Zipkin & Jaeger B3 trace context with --audit-b3 and --b3-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_b3_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-b3',
    '--b3-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'B3 report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'b3-trace-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits AMQP & Pulsar message routing with --audit-amqp and --amqp-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_amqp_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-amqp',
    '--amqp-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'AMQP report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'amqp-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits KeyStore PKCS12 & JKS tampering with --audit-keystore and --keystore-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_keystore_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-keystore',
    '--keystore-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'KeyStore report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'keystore-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits gRPC & Protobuf DoS with --audit-grpc and --grpc-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_grpc_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-grpc',
    '--grpc-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'gRPC report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'grpc-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Spring Boot Actuator with --audit-actuator and --actuator-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_actuator_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-actuator',
    '--actuator-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Actuator report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'actuator-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Redis with --audit-redis and --redis-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_redis_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-redis',
    '--redis-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Redis report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'redis-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Dubbo RPC with --audit-dubbo and --dubbo-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_dubbo_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-dubbo',
    '--dubbo-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Dubbo report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'dubbo-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits HashiCorp Vault with --audit-vault and --vault-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_vault_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-vault',
    '--vault-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Vault report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'vault-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Cassandra CQL with --audit-cassandra and --cassandra-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_cassandra_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-cassandra',
    '--cassandra-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Cassandra report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'cassandra-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Shiro with --audit-shiro and --shiro-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_shiro_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-shiro',
    '--shiro-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Shiro report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'shiro-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Eureka & Consul with --audit-eureka and --eureka-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_eureka_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-eureka',
    '--eureka-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Eureka report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'eureka-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Resilience4j with --audit-resilience and --resilience-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_resil_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-resilience',
    '--resilience-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Resilience report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'resilience-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Velocity & FreeMarker with --audit-template and --template-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_template_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-template',
    '--template-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Template report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'template-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Camel with --audit-camel and --camel-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_camel_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-camel',
    '--camel-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Camel report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'camel-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Micronaut Security & Keycloak OIDC with --audit-oidc and --oidc-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_oidc_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-oidc',
    '--oidc-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'OIDC report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'oidc-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Solr & Elasticsearch with --audit-search and --search-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_search_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-search',
    '--search-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Search report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'search-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Temporal & Camunda BPMN with --audit-workflow and --workflow-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_workflow_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-workflow',
    '--workflow-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Workflow report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'workflow-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Ignite & Hazelcast with --audit-imdg and --imdg-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_imdg_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-imdg',
    '--imdg-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'IMDG report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'imdg-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Neo4j & TinkerPop Gremlin with --audit-graph and --graph-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_graph_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-graph',
    '--graph-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Graph report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'graph-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Flink & Spark Streaming with --audit-stream and --stream-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_stream_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-stream',
    '--stream-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Stream report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'stream-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits MinIO & AWS S3 with --audit-s3 and --s3-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_s3_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-s3',
    '--s3-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'S3 report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 's3-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Pulsar & RabbitMQ DLQ with --audit-queue and --queue-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_queue_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-queue',
    '--queue-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Queue report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'queue-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Envoy & Spring Cloud Gateway with --audit-gateway and --gateway-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_gateway_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-gateway',
    '--gateway-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Gateway report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'gateway-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits MicroProfile Fault Tolerance with --audit-fault and --fault-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_fault_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-fault',
    '--fault-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Fault Tolerance report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'fault-tolerance-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Geode & GemFire with --audit-geode and --geode-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_geode_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-geode',
    '--geode-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Geode report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'geode-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Kafka Streams with --audit-kafka and --kafka-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_kafka_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-kafka',
    '--kafka-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Kafka report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'kafka-stream-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Spring & Jakarta Batch with --audit-batch and --batch-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_batch_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-batch',
    '--batch-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Batch report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'batch-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Iceberg & Delta Lake with --audit-lake and --lake-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_lake_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-lake',
    '--lake-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Lake report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'lake-table-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Airflow & Dagster with --audit-dag and --dag-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_dag_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-dag',
    '--dag-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'DAG report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'dag-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Druid & ClickHouse OLAP with --audit-olap and --olap-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_olap_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-olap',
    '--olap-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'OLAP report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'olap-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits OpenSearch & Lucene Tokenizer with --audit-tokenizer and --tokenizer-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_tokenizer_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-tokenizer',
    '--tokenizer-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Tokenizer report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'tokenizer-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Apache Pinpoint & SkyWalking APM with --audit-apm and --apm-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_apm_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-apm',
    '--apm-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'APM report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'apm-security-auditor');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Presto & Trino with --audit-trino and --trino-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_trino_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-trino',
    '--trino-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'Trino report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'trino-security-verifier');
  fs.unlinkSync(tmpReport);
});

test('CLI audits Eclipse Mosquitto & HiveMQ MQTT with --audit-mqtt and --mqtt-report', () => {
  const tmpReport = path.join(ROOT_DIR, 'tests', 'temp_cli_mqtt_report.json');
  const res = spawnSync(process.execPath, [
    CLI_PATH,
    path.join(ROOT_DIR, 'tests', 'fixtures', 'vulnerable'),
    '--audit-mqtt',
    '--mqtt-report', tmpReport
  ], { encoding: 'utf8' });

  assert.equal(res.status, 0);
  assert.ok(fs.existsSync(tmpReport), 'MQTT report should be created');
  const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8'));
  assert.equal(parsed.subsystem, 'mqtt-security-verifier');
  fs.unlinkSync(tmpReport);
});
