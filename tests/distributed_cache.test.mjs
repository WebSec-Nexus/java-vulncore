import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { DistributedCache, LocalCacheAdapter, HttpCacheAdapter, S3CacheAdapter } from '../src/index.mjs';

test('DistributedCache.computeCacheKey is deterministic across inputs', () => {
  const key1 = DistributedCache.computeCacheKey({
    gitCommit: 'abc1234',
    lockfiles: ['pom.xml', 'build.gradle'],
    rulesHash: 'hash-v1',
    engineVersion: '2.2.0'
  });

  const key2 = DistributedCache.computeCacheKey({
    gitCommit: 'abc1234',
    lockfiles: ['pom.xml', 'build.gradle'],
    rulesHash: 'hash-v1',
    engineVersion: '2.2.0'
  });

  assert.strictEqual(key1, key2);
  assert.strictEqual(key1.length, 64); // SHA-256 hex length
});

test('DistributedCache Gzip compression and decompression preserves raw bytes', () => {
  const original = Buffer.from('{"findings": [{"ruleId": "JAVA-SEC-004", "line": 42}], "cacheTime": 12345}');
  const compressed = DistributedCache.compressPayload(original);
  assert.ok(compressed.length > 0);

  const decompressed = DistributedCache.decompressPayload(compressed);
  assert.strictEqual(decompressed.toString('utf8'), original.toString('utf8'));
});

test('LocalCacheAdapter stores, retrieves, and prunes cached artifacts', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulncore-cache-test-'));
  try {
    const adapter = new LocalCacheAdapter({ cacheDir: tmpDir, maxEntries: 2, ttlMs: 10000 });
    const key1 = 'test-key-1';
    const buf1 = Buffer.from('data-1');

    adapter.put(key1, buf1, { customMeta: 'val1' });
    assert.strictEqual(adapter.has(key1), true);

    const hit = adapter.get(key1);
    assert.ok(hit);
    assert.strictEqual(hit.buffer.toString('utf8'), 'data-1');
    assert.strictEqual(hit.metadata.customMeta, 'val1');

    // Add key 2 and key 3 to trigger maxEntries pruning
    adapter.put('test-key-2', Buffer.from('data-2'));
    adapter.put('test-key-3', Buffer.from('data-3'));

    const remainingFiles = fs.readdirSync(tmpDir).filter(f => f.endsWith('.cache'));
    assert.ok(remainingFiles.length <= 2, 'Should prune older entries beyond maxEntries');

    adapter.delete('test-key-3');
    assert.strictEqual(adapter.has('test-key-3'), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('DistributedCache push and pull synchronizes files with atomic integrity', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulncore-dist-test-'));
  try {
    const cacheDir = path.join(tmpDir, 'cache');
    const distCache = new DistributedCache({ localCacheDir: cacheDir });

    const sourceFile = path.join(tmpDir, 'scan_cache.json');
    const targetFile = path.join(tmpDir, 'pulled_cache.json');
    fs.writeFileSync(sourceFile, JSON.stringify({ version: '2.2.0', files: 42 }));

    const cacheKey = 'ci-build-hash-99';
    const pushed = await distCache.push(cacheKey, sourceFile);
    assert.strictEqual(pushed, true);

    const pulled = await distCache.pull(cacheKey, targetFile);
    assert.strictEqual(pulled, true);
    assert.ok(fs.existsSync(targetFile));

    const reloaded = JSON.parse(fs.readFileSync(targetFile, 'utf8'));
    assert.strictEqual(reloaded.version, '2.2.0');
    assert.strictEqual(reloaded.files, 42);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('S3CacheAdapter calculates standard AWS SigV4 authentication headers', () => {
  const s3 = new S3CacheAdapter({
    bucket: 'test-bucket',
    region: 'us-east-1',
    accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
    secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
  });

  const headers = s3.signRequest({
    method: 'GET',
    pathUrl: '/test-key.cache',
    payloadBuffer: Buffer.alloc(0)
  });

  assert.ok(headers.Authorization);
  assert.ok(headers.Authorization.startsWith('AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/'));
  assert.ok(headers.Authorization.includes('SignedHeaders=host;x-amz-content-sha256;x-amz-date'));
  assert.ok(headers['x-amz-date']);
  assert.ok(headers['x-amz-content-sha256']);
});

test('HttpCacheAdapter initializes with custom options and endpoints', () => {
  const http = new HttpCacheAdapter({
    endpointUrl: 'https://cache.example.com/api',
    token: 'secret-ci-token',
    timeoutMs: 5000
  });

  assert.strictEqual(http.endpointUrl, 'https://cache.example.com/api');
  assert.strictEqual(http.token, 'secret-ci-token');
  assert.strictEqual(http.timeoutMs, 5000);
});
