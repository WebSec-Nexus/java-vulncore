import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { MonorepoGraph } from '../src/core/monorepo_graph.mjs';

test('MonorepoGraph discovers Maven multi-modules from pom.xml', () => {
  const rootDir = path.resolve('tests/fixtures/monorepo');
  const graph = new MonorepoGraph({ rootDir });
  const modules = graph.discoverModules();

  assert.equal(modules.length, 2);
  const names = modules.map(m => m.name).sort();
  assert.deepEqual(names, ['core-module', 'web-module']);

  const webMod = modules.find(m => m.name === 'web-module');
  assert.equal(webMod.buildType, 'maven');
  assert.ok(webMod.buildFile.endsWith('pom.xml'));
});

test('MonorepoGraph discovers Gradle multi-projects from settings.gradle', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gradle-monorepo-'));
  try {
    const settingsContent = `
      rootProject.name = 'sample-monorepo'
      include 'api-gateway', 'auth-service'
      include ':common:utils'
    `;
    fs.writeFileSync(path.join(tmpDir, 'settings.gradle'), settingsContent, 'utf8');

    // Create subdirs
    fs.mkdirSync(path.join(tmpDir, 'api-gateway'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'api-gateway', 'build.gradle'), '// api build', 'utf8');
    fs.mkdirSync(path.join(tmpDir, 'auth-service'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'auth-service', 'build.gradle.kts'), '// auth build kts', 'utf8');
    fs.mkdirSync(path.join(tmpDir, 'common', 'utils'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'common', 'utils', 'build.gradle'), '// utils build', 'utf8');

    const graph = new MonorepoGraph({ rootDir: tmpDir });
    const modules = graph.discoverModules();

    assert.equal(modules.length, 3);
    const names = modules.map(m => m.name).sort();
    assert.deepEqual(names, ['api-gateway', 'auth-service', 'utils']);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('MonorepoGraph indexes modules, parses ASTs and registers classes', () => {
  const rootDir = path.resolve('tests/fixtures/monorepo');
  const graph = new MonorepoGraph({ rootDir });
  const coreMod = graph.indexModule('core-module');

  assert.equal(coreMod.name, 'core-module');
  assert.equal(coreMod.compilationUnits.length, 1);
  assert.ok(coreMod.classes.has('OrderService'));

  const classRecord = coreMod.classes.get('OrderService');
  assert.equal(classRecord.module, 'core-module');
  assert.equal(classRecord.packageName, 'com.example.core');
});

test('MonorepoGraph builds cross-module call graph linking web and core modules', () => {
  const rootDir = path.resolve('tests/fixtures/monorepo');
  const graph = new MonorepoGraph({ rootDir });
  const edges = graph.buildCrossModuleCallGraph();

  assert.ok(edges.length >= 1, `Expected at least 1 cross-module edge, found ${edges.length}`);

  const maintenanceEdge = edges.find(e =>
    e.callerClass === 'OrderController' &&
    e.callerMethod === 'runMaintenance' &&
    e.calleeClass === 'OrderService' &&
    e.calleeMethod === 'executeMaintenance'
  );

  assert.ok(maintenanceEdge, 'Cross-module edge from OrderController to OrderService not found');
  assert.equal(maintenanceEdge.callerModule, 'web-module');
  assert.equal(maintenanceEdge.calleeModule, 'core-module');
});

test('MonorepoGraph traces inter-module taint flow from controller to dangerous sink', () => {
  const rootDir = path.resolve('tests/fixtures/monorepo');
  const graph = new MonorepoGraph({ rootDir });
  const findings = graph.traceCrossModuleTaint();

  assert.ok(findings.length >= 1, `Expected at least 1 cross-module finding, got ${findings.length}`);

  const cmdFinding = findings.find(f => f.ruleId === 'JAVA-SEC-003');
  assert.ok(cmdFinding, 'Expected JAVA-SEC-003 Command Injection finding');
  assert.equal(cmdFinding.severity, 'CRITICAL');
  assert.equal(cmdFinding.cwe, 'CWE-78');
  assert.equal(cmdFinding.source.module, 'web-module');
  assert.equal(cmdFinding.source.class, 'OrderController');
  assert.equal(cmdFinding.source.method, 'runMaintenance');
  assert.equal(cmdFinding.source.parameter, 'userCmd');

  assert.equal(cmdFinding.sink.module, 'core-module');
  assert.equal(cmdFinding.sink.class, 'OrderService');
  assert.equal(cmdFinding.sink.sinkCall, 'Runtime.getRuntime().exec');

  // Verify hop points
  assert.equal(cmdFinding.hopPoints.length, 3);
  assert.equal(cmdFinding.hopPoints[0].type, 'SOURCE');
  assert.equal(cmdFinding.hopPoints[1].type, 'CROSS_MODULE_CALL');
  assert.equal(cmdFinding.hopPoints[2].type, 'SINK');

  assert.ok(cmdFinding.trace.includes('OrderController.runMaintenance'));
  assert.ok(cmdFinding.trace.includes('OrderService.executeMaintenance'));
  assert.ok(cmdFinding.trace.includes('Runtime.getRuntime().exec'));
});
