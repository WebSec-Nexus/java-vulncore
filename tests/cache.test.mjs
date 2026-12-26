import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { AstCache } from '../src/core/ast_cache.mjs';
import { JavaParser } from '../src/core/java_ast_parser.mjs';

test('AstCache computes SHA-256 hash deterministically', () => {
  const hash1 = AstCache.computeHash('public class A {}');
  const hash2 = AstCache.computeHash('public class A {}');
  const hash3 = AstCache.computeHash('public class B {}');

  assert.equal(typeof hash1, 'string');
  assert.equal(hash1.length, 64);
  assert.equal(hash1, hash2);
  assert.notEqual(hash1, hash3);
});

test('AstCache stores, retrieves, and reports hits and misses', () => {
  const cache = new AstCache();
  const filePath = 'com/example/TestService.java';
  const contentV1 = 'package com.example; public class TestService {}';
  const astV1 = JavaParser.parse(contentV1, filePath);
  const findingsV1 = [{ id: 'JAVA-SEC-001', severity: 'HIGH' }];

  // Initial lookup should miss
  const miss = cache.get(filePath, contentV1);
  assert.equal(miss, null);

  // Set entry
  cache.set(filePath, contentV1, astV1, findingsV1);

  // Retrieve entry with same content (hit)
  const hit = cache.get(filePath, contentV1);
  assert(hit !== null);
  assert.equal(hit.ast.file, filePath);
  assert.equal(hit.findings.length, 1);
  assert.equal(hit.findings[0].id, 'JAVA-SEC-001');

  // Modified content should miss
  const contentV2 = 'package com.example; public class TestService { int x; }';
  const missModified = cache.get(filePath, contentV2);
  assert.equal(missModified, null);

  // Verify statistics
  const stats = cache.getStats();
  assert.equal(stats.hits, 1);
  assert.equal(stats.misses, 2);
  assert.equal(stats.size, 1);
  assert(stats.hitRatio > 0 && stats.hitRatio < 1);
});

test('AstCache persists to disk and reloads correctly', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cache-test-'));
  const cacheFile = path.join(tmpDir, 'ast-cache.json');

  try {
    const cache1 = new AstCache({ cacheFile });
    const file = 'App.java';
    const code = 'public class App {}';
    const ast = JavaParser.parse(code, file);
    cache1.set(file, code, ast, [{ id: 'JAVA-SEC-002' }]);

    const saved = cache1.save();
    assert.equal(saved, true);
    assert(fs.existsSync(cacheFile));

    // Reload in separate instance
    const cache2 = new AstCache({ cacheFile });
    const cached = cache2.get(file, code);
    assert(cached !== null);
    assert.equal(cached.findings.length, 1);
    assert.equal(cached.findings[0].id, 'JAVA-SEC-002');
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  }
});

test('AstCache clear resets all internal entries and counters', () => {
  const cache = new AstCache();
  cache.set('Foo.java', 'class Foo {}', {}, []);
  cache.get('Foo.java', 'class Foo {}');
  assert.equal(cache.entries.size, 1);
  assert.equal(cache.hits, 1);

  cache.clear();
  assert.equal(cache.entries.size, 0);
  assert.equal(cache.hits, 0);
  assert.equal(cache.misses, 0);
});