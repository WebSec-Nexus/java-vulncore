// Role: Distributed CI Cache & Remote S3/GCS Snapshot Synchronization Engine
// Flow: Generate multi-factor key -> check remote/local cache -> pull/verify/decompress -> push/compress/upload
// Boundary: Pure JavaScript ESM, zero external dependencies, SigV4 AWS S3 / GCS compatibility

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';

/**
 * Local filesystem cache storage adapter with atomic writes and LRU/TTL eviction.
 */
export class LocalCacheAdapter {
  constructor(options = {}) {
    this.cacheDir = options.cacheDir || path.resolve(process.cwd(), '.java-vulncore-cache-dir');
    this.ttlMs = options.ttlMs || 7 * 24 * 60 * 60 * 1000; // default 7 days
    this.maxEntries = options.maxEntries || 500;
    this.ensureDir(this.cacheDir);
  }

  ensureDir(dir) {
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }

  getFilePath(key) {
    const safeKey = crypto.createHash('sha256').update(key).digest('hex');
    return path.join(this.cacheDir, `${safeKey}.cache`);
  }

  getMetaPath(key) {
    const safeKey = crypto.createHash('sha256').update(key).digest('hex');
    return path.join(this.cacheDir, `${safeKey}.meta.json`);
  }

  has(key) {
    const fp = this.getFilePath(key);
    if (!fs.existsSync(fp)) return false;
    const mp = this.getMetaPath(key);
    if (fs.existsSync(mp)) {
      try {
        const meta = JSON.parse(fs.readFileSync(mp, 'utf8'));
        if (meta.expiresAt && Date.now() > meta.expiresAt) {
          this.delete(key);
          return false;
        }
      } catch {
        return false;
      }
    }
    return true;
  }

  get(key) {
    if (!this.has(key)) return null;
    const fp = this.getFilePath(key);
    const mp = this.getMetaPath(key);
    try {
      const buffer = fs.readFileSync(fp);
      let metadata = {};
      if (fs.existsSync(mp)) {
        metadata = JSON.parse(fs.readFileSync(mp, 'utf8'));
      }
      // Update access time for LRU tracking
      const now = new Date();
      fs.utimesSync(fp, now, now);
      return { buffer, metadata };
    } catch {
      return null;
    }
  }

  put(key, buffer, metadata = {}) {
    this.ensureDir(this.cacheDir);
    const fp = this.getFilePath(key);
    const mp = this.getMetaPath(key);
    const tmpFp = `${fp}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`;
    const tmpMp = `${mp}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`;

    const meta = {
      ...metadata,
      key,
      sizeBytes: buffer.length,
      createdAt: Date.now(),
      expiresAt: Date.now() + (metadata.ttlMs || this.ttlMs),
      sha256: crypto.createHash('sha256').update(buffer).digest('hex')
    };

    try {
      fs.writeFileSync(tmpFp, buffer);
      fs.writeFileSync(tmpMp, JSON.stringify(meta, null, 2), 'utf8');
      fs.renameSync(tmpFp, fp);
      fs.renameSync(tmpMp, mp);
      this.prune();
      return true;
    } catch (err) {
      try { if (fs.existsSync(tmpFp)) fs.unlinkSync(tmpFp); } catch {}
      try { if (fs.existsSync(tmpMp)) fs.unlinkSync(tmpMp); } catch {}
      return false;
    }
  }

  delete(key) {
    const fp = this.getFilePath(key);
    const mp = this.getMetaPath(key);
    try { if (fs.existsSync(fp)) fs.unlinkSync(fp); } catch {}
    try { if (fs.existsSync(mp)) fs.unlinkSync(mp); } catch {}
    return true;
  }

  prune() {
    try {
      const files = fs.readdirSync(this.cacheDir);
      const cacheFiles = files.filter(f => f.endsWith('.cache'));
      if (cacheFiles.length <= this.maxEntries) return;

      const fileStats = cacheFiles.map(f => {
        const full = path.join(this.cacheDir, f);
        return { name: f, path: full, mtime: fs.statSync(full).mtimeMs };
      });

      fileStats.sort((a, b) => a.mtime - b.mtime);
      const excess = fileStats.length - this.maxEntries;
      for (let i = 0; i < excess; i++) {
        const target = fileStats[i];
        const base = target.name.replace(/\.cache$/, '');
        try { fs.unlinkSync(target.path); } catch {}
        try {
          const metaPath = path.join(this.cacheDir, `${base}.meta.json`);
          if (fs.existsSync(metaPath)) fs.unlinkSync(metaPath);
        } catch {}
      }
    } catch {}
  }
}

/**
 * Standard HTTP/HTTPS REST cache adapter supporting Bearer token authorization.
 */
export class HttpCacheAdapter {
  constructor(options = {}) {
    this.endpointUrl = (options.endpointUrl || '').replace(/\/+$/, '');
    this.token = options.token || null;
    this.timeoutMs = options.timeoutMs || 10000;
    this.customHeaders = options.customHeaders || {};
  }

  _makeRequest(method, pathUrl, bodyBuffer = null, additionalHeaders = {}) {
    return new Promise((resolve, reject) => {
      if (!this.endpointUrl) {
        return reject(new Error('HttpCacheAdapter: endpointUrl is not configured'));
      }

      const fullUrl = new URL(pathUrl.startsWith('http') ? pathUrl : `${this.endpointUrl}/${pathUrl.replace(/^\/+/, '')}`);
      const isHttps = fullUrl.protocol === 'https:';
      const transport = isHttps ? https : http;

      const headers = {
        'User-Agent': 'java-vulncore-cache-client/2.2.0',
        ...this.customHeaders,
        ...additionalHeaders
      };

      if (this.token) {
        headers['Authorization'] = `Bearer ${this.token}`;
      }

      if (bodyBuffer) {
        headers['Content-Length'] = bodyBuffer.length;
        if (!headers['Content-Type']) {
          headers['Content-Type'] = 'application/octet-stream';
        }
      }

      const reqOptions = {
        method,
        protocol: fullUrl.protocol,
        hostname: fullUrl.hostname,
        port: fullUrl.port || (isHttps ? 443 : 80),
        path: `${fullUrl.pathname}${fullUrl.search}`,
        headers,
        timeout: this.timeoutMs
      };

      const req = transport.request(reqOptions, res => {
        const chunks = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('end', () => {
          const resBuffer = Buffer.concat(chunks);
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            body: resBuffer
          });
        });
      });

      req.on('timeout', () => {
        req.destroy(new Error(`HttpCacheAdapter request timeout after ${this.timeoutMs}ms`));
      });

      req.on('error', err => reject(err));

      if (bodyBuffer) {
        req.write(bodyBuffer);
      }
      req.end();
    });
  }

  async has(key) {
    try {
      const res = await this._makeRequest('HEAD', encodeURIComponent(key));
      return res.statusCode >= 200 && res.statusCode < 300;
    } catch {
      return false;
    }
  }

  async get(key) {
    try {
      const res = await this._makeRequest('GET', encodeURIComponent(key));
      if (res.statusCode < 200 || res.statusCode >= 300) {
        return null;
      }
      return {
        buffer: res.body,
        metadata: {
          etag: res.headers['etag'] || null,
          contentType: res.headers['content-type'] || 'application/octet-stream',
          sha256: res.headers['x-checksum-sha256'] || null
        }
      };
    } catch {
      return null;
    }
  }

  async put(key, buffer, metadata = {}) {
    try {
      const headers = {
        'x-checksum-sha256': crypto.createHash('sha256').update(buffer).digest('hex')
      };
      if (metadata.contentType) {
        headers['Content-Type'] = metadata.contentType;
      }
      const res = await this._makeRequest('PUT', encodeURIComponent(key), buffer, headers);
      return res.statusCode >= 200 && res.statusCode < 300;
    } catch {
      return false;
    }
  }
}

/**
 * Native zero-dependency AWS S3 & Google Cloud Storage compatible object store adapter.
 * Computes pure AWS Signature Version 4 (SigV4) headers.
 */
export class S3CacheAdapter {
  constructor(options = {}) {
    this.bucket = options.bucket || process.env.AWS_S3_BUCKET || '';
    this.region = options.region || process.env.AWS_REGION || 'us-east-1';
    this.accessKeyId = options.accessKeyId || process.env.AWS_ACCESS_KEY_ID || '';
    this.secretAccessKey = options.secretAccessKey || process.env.AWS_SECRET_ACCESS_KEY || '';
    this.sessionToken = options.sessionToken || process.env.AWS_SESSION_TOKEN || null;
    this.endpointUrl = options.endpointUrl || process.env.AWS_ENDPOINT_URL || `https://${this.bucket ? `${this.bucket}.` : ''}s3.${this.region}.amazonaws.com`;
    this.timeoutMs = options.timeoutMs || 15000;
  }

  static hmacSha256(key, data) {
    return crypto.createHmac('sha256', key).update(data).digest();
  }

  static sha256Hex(data) {
    return crypto.createHash('sha256').update(data).digest('hex');
  }

  getSignatureKey(key, dateStamp, regionName, serviceName) {
    const kDate = S3CacheAdapter.hmacSha256(`AWS4${key}`, dateStamp);
    const kRegion = S3CacheAdapter.hmacSha256(kDate, regionName);
    const kService = S3CacheAdapter.hmacSha256(kRegion, serviceName);
    return S3CacheAdapter.hmacSha256(kService, 'aws4_request');
  }

  signRequest({ method, pathUrl, payloadBuffer = Buffer.alloc(0), headers = {} }) {
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const host = new URL(this.endpointUrl).host;

    const payloadHash = S3CacheAdapter.sha256Hex(payloadBuffer);

    const signedHeadersList = ['host', 'x-amz-content-sha256', 'x-amz-date'];
    if (this.sessionToken) {
      signedHeadersList.push('x-amz-security-token');
    }
    signedHeadersList.sort();

    const canonicalHeadersMap = {
      host: host.toLowerCase(),
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate
    };
    if (this.sessionToken) {
      canonicalHeadersMap['x-amz-security-token'] = this.sessionToken;
    }

    const canonicalHeadersStr = signedHeadersList.map(h => `${h}:${canonicalHeadersMap[h]}\n`).join('');
    const signedHeadersStr = signedHeadersList.join(';');

    const canonicalRequest = [
      method,
      pathUrl,
      '', // query string
      canonicalHeadersStr,
      signedHeadersStr,
      payloadHash
    ].join('\n');

    const algorithm = 'AWS4-HMAC-SHA256';
    const credentialScope = `${dateStamp}/${this.region}/s3/aws4_request`;
    const stringToSign = [
      algorithm,
      amzDate,
      credentialScope,
      S3CacheAdapter.sha256Hex(canonicalRequest)
    ].join('\n');

    const signingKey = this.getSignatureKey(this.secretAccessKey, dateStamp, this.region, 's3');
    const signature = crypto.createHmac('sha256', signingKey).update(stringToSign).digest('hex');

    const authHeader = `${algorithm} Credential=${this.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeadersStr}, Signature=${signature}`;

    const finalHeaders = {
      ...headers,
      Host: host,
      'x-amz-date': amzDate,
      'x-amz-content-sha256': payloadHash,
      Authorization: authHeader
    };

    if (this.sessionToken) {
      finalHeaders['x-amz-security-token'] = this.sessionToken;
    }

    return finalHeaders;
  }

  async _send(method, objectKey, payloadBuffer = null) {
    if (!this.accessKeyId || !this.secretAccessKey) {
      return { statusCode: 401, error: 'Missing AWS credentials' };
    }

    return new Promise((resolve) => {
      try {
        const parsedEndpoint = new URL(this.endpointUrl);
        const encodedKey = objectKey.split('/').map(encodeURIComponent).join('/');
        const requestPath = `/${encodedKey}`;
        const isHttps = parsedEndpoint.protocol === 'https:';
        const transport = isHttps ? https : http;

        const body = payloadBuffer || Buffer.alloc(0);
        const headers = this.signRequest({
          method,
          pathUrl: requestPath,
          payloadBuffer: body,
          headers: payloadBuffer ? { 'Content-Length': body.length, 'Content-Type': 'application/octet-stream' } : {}
        });

        const req = transport.request({
          method,
          protocol: parsedEndpoint.protocol,
          hostname: parsedEndpoint.hostname,
          port: parsedEndpoint.port || (isHttps ? 443 : 80),
          path: requestPath,
          headers,
          timeout: this.timeoutMs
        }, res => {
          const chunks = [];
          res.on('data', c => chunks.push(c));
          res.on('end', () => {
            resolve({
              statusCode: res.statusCode,
              headers: res.headers,
              body: Buffer.concat(chunks)
            });
          });
        });

        req.on('timeout', () => {
          req.destroy();
          resolve({ statusCode: 408, error: 'S3 timeout' });
        });

        req.on('error', err => {
          resolve({ statusCode: 500, error: err.message });
        });

        if (payloadBuffer) {
          req.write(payloadBuffer);
        }
        req.end();
      } catch (err) {
        resolve({ statusCode: 500, error: err.message });
      }
    });
  }

  async has(key) {
    const res = await this._send('HEAD', key);
    return res.statusCode >= 200 && res.statusCode < 300;
  }

  async get(key) {
    const res = await this._send('GET', key);
    if (res.statusCode < 200 || res.statusCode >= 300) {
      return null;
    }
    return {
      buffer: res.body,
      metadata: {
        etag: res.headers['etag'],
        sha256: res.headers['x-amz-meta-sha256'] || null
      }
    };
  }

  async put(key, buffer, metadata = {}) {
    const res = await this._send('PUT', key, buffer);
    return res.statusCode >= 200 && res.statusCode < 300;
  }
}

/**
 * Main Distributed CI Cache Orchestrator.
 * Seamlessly manages local, HTTP REST, and S3/GCS object backends.
 */
export class DistributedCache {
  constructor(options = {}) {
    this.localCacheDir = options.localCacheDir || path.resolve(process.cwd(), '.java-vulncore-cache-dir');
    this.localAdapter = new LocalCacheAdapter({ cacheDir: this.localCacheDir });

    const backendType = (options.backend || process.env.JAVA_VULNCORE_CACHE_BACKEND || 'local').toLowerCase();
    const remoteUrl = options.remoteUrl || process.env.JAVA_VULNCORE_CACHE_URL || null;
    const remoteToken = options.token || process.env.JAVA_VULNCORE_CACHE_TOKEN || null;

    this.remoteAdapter = null;
    if (backendType === 's3' || (remoteUrl && (remoteUrl.includes('.amazonaws.com') || remoteUrl.startsWith('s3://')))) {
      this.remoteAdapter = new S3CacheAdapter({
        endpointUrl: remoteUrl ? remoteUrl.replace('s3://', 'https://') : undefined,
        bucket: options.bucket,
        region: options.region,
        accessKeyId: options.accessKeyId,
        secretAccessKey: options.secretAccessKey,
        sessionToken: options.sessionToken
      });
      this.activeBackend = 's3';
    } else if (backendType === 'http' || remoteUrl) {
      this.remoteAdapter = new HttpCacheAdapter({
        endpointUrl: remoteUrl,
        token: remoteToken,
        timeoutMs: options.timeoutMs || 10000
      });
      this.activeBackend = 'http';
    } else {
      this.activeBackend = 'local';
    }
  }

  /**
   * Generates a deterministic multi-factor cache key.
   */
  static computeCacheKey({ gitCommit = '', lockfiles = [], rulesHash = '2026-v2.2.0', engineVersion = '2.2.0', customSalt = '' }) {
    const hasher = crypto.createHash('sha256');
    hasher.update(`commit:${gitCommit}|engine:${engineVersion}|rules:${rulesHash}|salt:${customSalt}`);

    for (const lf of lockfiles) {
      if (typeof lf === 'string') {
        hasher.update(`|file:${lf}`);
      } else if (lf && lf.path && lf.content) {
        hasher.update(`|${lf.path}:${crypto.createHash('sha256').update(lf.content).digest('hex')}`);
      }
    }

    return hasher.digest('hex');
  }

  /**
   * Compresses cache buffer with native Gzip.
   */
  static compressPayload(buffer) {
    return zlib.gzipSync(buffer, { level: 6 });
  }

  /**
   * Decompresses Gzip buffer.
   */
  static decompressPayload(compressedBuffer) {
    return zlib.gunzipSync(compressedBuffer);
  }

  /**
   * Pulls cache artifact from remote or local storage, decompresses, and writes to target file.
   */
  async pull(cacheKey, targetFilePath) {
    if (!cacheKey) return false;

    // 1. Check local cache first
    const localHit = this.localAdapter.get(cacheKey);
    if (localHit && localHit.buffer) {
      try {
        const decompressed = DistributedCache.decompressPayload(localHit.buffer);
        this._atomicWrite(targetFilePath, decompressed);
        return true;
      } catch {
        // Corrupt local payload, proceed to remote
      }
    }

    // 2. Query remote adapter if configured
    if (this.remoteAdapter) {
      try {
        const remoteHit = await this.remoteAdapter.get(cacheKey);
        if (remoteHit && remoteHit.buffer) {
          // Verify SHA-256 integrity if checksum is provided
          if (remoteHit.metadata?.sha256) {
            const actualSha = crypto.createHash('sha256').update(remoteHit.buffer).digest('hex');
            if (actualSha !== remoteHit.metadata.sha256) {
              return false;
            }
          }

          // Populate local cache for fast sub-second future hits
          this.localAdapter.put(cacheKey, remoteHit.buffer, remoteHit.metadata);

          const decompressed = DistributedCache.decompressPayload(remoteHit.buffer);
          this._atomicWrite(targetFilePath, decompressed);
          return true;
        }
      } catch {
        // Fall back gracefully on remote network error
        return false;
      }
    }

    return false;
  }

  /**
   * Compresses local cache file and synchronizes with local and remote adapters.
   */
  async push(cacheKey, sourceFilePath, metadata = {}) {
    if (!cacheKey || !fs.existsSync(sourceFilePath)) return false;

    try {
      const rawContent = fs.readFileSync(sourceFilePath);
      const compressed = DistributedCache.compressPayload(rawContent);
      const sha256 = crypto.createHash('sha256').update(compressed).digest('hex');

      const meta = {
        ...metadata,
        key: cacheKey,
        originalSizeBytes: rawContent.length,
        compressedSizeBytes: compressed.length,
        sha256,
        syncedAt: new Date().toISOString()
      };

      // 1. Store in local adapter
      this.localAdapter.put(cacheKey, compressed, meta);

      // 2. Upload to remote adapter if present
      if (this.remoteAdapter) {
        try {
          await this.remoteAdapter.put(cacheKey, compressed, meta);
        } catch {
          // Graceful warning on remote upload failure
        }
      }

      return true;
    } catch {
      return false;
    }
  }

  _atomicWrite(filePath, buffer) {
    const dir = path.dirname(filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmp = `${filePath}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`;
    fs.writeFileSync(tmp, buffer);
    fs.renameSync(tmp, filePath);
  }
}
