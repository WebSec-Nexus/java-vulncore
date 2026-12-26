// Role: High-Performance SHA-256 Incremental AST & Findings Cache
// Flow: Compute content SHA-256 -> query in-memory / persistent cache -> skip re-parsing on cache hit -> persist cache
// Boundary: Pure JavaScript ESM, zero external dependencies

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export class AstCache {
  constructor(options = {}) {
    this.cacheFile = options.cacheFile || null;
    this.entries = new Map(); // normalizedPath -> { hash, ast, findings, timestamp }
    this.hits = 0;
    this.misses = 0;

    if (this.cacheFile && fs.existsSync(this.cacheFile)) {
      this.load(this.cacheFile);
    }
  }

  static computeHash(content) {
    return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
  }

  normalizePath(filePath) {
    return path.resolve(filePath).replace(/\\/g, '/');
  }

  get(filePath, content) {
    const key = this.normalizePath(filePath);
    const cached = this.entries.get(key);
    if (!cached) {
      this.misses++;
      return null;
    }

    const currentHash = AstCache.computeHash(content);
    if (cached.hash === currentHash) {
      this.hits++;
      return {
        ast: cached.ast,
        findings: cached.findings || []
      };
    }

    this.misses++;
    return null;
  }

  set(filePath, content, ast, findings = []) {
    const key = this.normalizePath(filePath);
    const hash = AstCache.computeHash(content);

    this.entries.set(key, {
      hash,
      ast,
      findings,
      timestamp: Date.now()
    });
  }

  clear() {
    this.entries.clear();
    this.hits = 0;
    this.misses = 0;
  }

  getStats() {
    const total = this.hits + this.misses;
    const hitRatio = total > 0 ? (this.hits / total) : 0;
    return {
      hits: this.hits,
      misses: this.misses,
      hitRatio: Number(hitRatio.toFixed(4)),
      size: this.entries.size
    };
  }

  save(cachePath = this.cacheFile) {
    if (!cachePath) return false;
    try {
      const data = {
        version: '1.1.0',
        savedAt: new Date().toISOString(),
        entries: Object.fromEntries(this.entries)
      };
      fs.writeFileSync(path.resolve(cachePath), JSON.stringify(data), 'utf8');
      return true;
    } catch {
      return false;
    }
  }

  load(cachePath = this.cacheFile) {
    if (!cachePath || !fs.existsSync(cachePath)) return false;
    try {
      const text = fs.readFileSync(path.resolve(cachePath), 'utf8');
      const data = JSON.parse(text);
      if (data && data.entries) {
        this.entries = new Map(Object.entries(data.entries));
        return true;
      }
    } catch {}
    return false;
  }
}
